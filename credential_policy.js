'use strict';

const TRUSTED_RESOURCE = Object.freeze({
    id: '5eda7efa529ab419cc850874',
    hostname: 'ga1.brainlife.io',
    username: 'brlife',
    workdir: '/mnt/export/prod-ga/workdir',
});
const ACTIVE_STATUSES = Object.freeze(['requested', 'running']);
const OBJECT_ID = /^[a-f0-9]{24}$/;
const WRITE_ACTIONS = Object.freeze([
    's3:PutObject',
    's3:DeleteObject',
    's3:AbortMultipartUpload',
    's3:ListMultipartUploadParts',
]);

function deny(code) {
    const error = new Error(code);
    error.code = code;
    throw error;
}

function requireId(value, code = 'INVALID_ID') {
    if (typeof value !== 'string' || !OBJECT_ID.test(value)) deny(code);
    return value;
}

function validateResource(resource) {
    if (
        resource?._id !== TRUSTED_RESOURCE.id ||
        resource.active !== true ||
        resource.status !== 'ok' ||
        resource.config?.hostname !== TRUSTED_RESOURCE.hostname ||
        resource.config?.username !== TRUSTED_RESOURCE.username ||
        resource.config?.workdir !== TRUSTED_RESOURCE.workdir
    )
        deny('UNTRUSTED_RESOURCE');
}

function taskIdentity(task) {
    if (!task || task.service !== 'brainlife/ga-launcher') deny('INVALID_TASK');
    const taskId = requireId(task._id, 'INVALID_TASK_ID');
    const instanceId = requireId(task.instance_id, 'INVALID_INSTANCE_ID');
    const projectId = requireId(task.config?.project?._id, 'INVALID_PROJECT_ID');
    if (!ACTIVE_STATUSES.includes(task.status) || task.removed === true) deny('INACTIVE_TASK');
    if (task.resource_id !== TRUSTED_RESOURCE.id) deny('WRONG_RESOURCE');
    if (typeof task.user_id !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(task.user_id)) {
        deny('INVALID_OWNER');
    }
    if (!Number.isSafeInteger(task._group_id) || task._group_id <= 0 || task.config?.group !== task._group_id) {
        deny('INVALID_TASK_GROUP');
    }
    return { taskId, instanceId, projectId, userId: task.user_id, groupId: task._group_id };
}

function authorizeTask({ task, resource, project, readableProjectIds, ownerGroupIds, userAgreements }) {
    validateResource(resource);
    const identity = taskIdentity(task);
    if (!project || project.removed === true) deny('PROJECT_UNAVAILABLE');
    if (project._id !== identity.projectId || project.group_id !== identity.groupId) deny('PROJECT_MISMATCH');
    if (!Array.isArray(readableProjectIds) || !readableProjectIds.includes(identity.projectId)) {
        deny('PROJECT_ACCESS_DENIED');
    }
    if (!Array.isArray(ownerGroupIds) || !ownerGroupIds.includes(identity.groupId)) deny('GROUP_ACCESS_DENIED');
    if (project.validationEnginePrivate === true && project.user_id !== identity.userId) {
        deny('PRIVATE_PROJECT_ACCESS_DENIED');
    }
    const agreements = project.agreements ?? [];
    if (!Array.isArray(agreements)) deny('INVALID_PROJECT_AGREEMENTS');
    for (const agreement of agreements) {
        const id = requireId(agreement?._id, 'INVALID_PROJECT_AGREEMENTS');
        if (!userAgreements || !Object.prototype.hasOwnProperty.call(userAgreements, id) || !userAgreements[id]) {
            deny('PROJECT_AGREEMENTS_REQUIRED');
        }
    }
    return identity;
}

function buildPolicy({ taskId, projectId }) {
    requireId(taskId, 'INVALID_TASK_ID');
    requireId(projectId, 'INVALID_PROJECT_ID');
    const bucket = 'arn:aws:s3:::brainlife';
    const prefixes = [`archive/${projectId}/*`, `tasks/${taskId}/*`];
    const objects = prefixes.map((prefix) => `${bucket}/${prefix}`);
    const actions = ['s3:GetBucketLocation', 's3:ListBucket', 's3:GetObject', ...WRITE_ACTIONS];
    return {
        Version: '2012-10-17',
        Statement: [
            { Effect: 'Allow', Action: 's3:GetBucketLocation', Resource: bucket },
            {
                Effect: 'Allow',
                Action: 's3:ListBucket',
                Resource: bucket,
                Condition: { StringLike: { 's3:prefix': prefixes } },
            },
            { Effect: 'Allow', Action: 's3:GetObject', Resource: objects },
            { Effect: 'Allow', Action: WRITE_ACTIONS, Resource: objects[1] },
            // Explicit denies also constrain permissions supplied by bucket policies.
            { Effect: 'Deny', NotAction: actions, Resource: '*' },
            { Effect: 'Deny', Action: 's3:*', NotResource: [bucket, ...objects] },
            { Effect: 'Deny', Action: WRITE_ACTIONS, NotResource: objects[1] },
            {
                Effect: 'Deny',
                Action: 's3:ListBucket',
                Resource: bucket,
                Condition: { StringNotLike: { 's3:prefix': prefixes } },
            },
        ],
    };
}

function federationRequest(identity) {
    const Policy = JSON.stringify(buildPolicy(identity));
    if (Policy.length > 2048) deny('POLICY_TOO_LARGE');
    return { Name: `ga-${identity.taskId}`, DurationSeconds: 7200, Policy };
}

module.exports = {
    TRUSTED_RESOURCE,
    ACTIVE_STATUSES,
    requireId,
    validateResource,
    taskIdentity,
    authorizeTask,
    buildPolicy,
    federationRequest,
};
