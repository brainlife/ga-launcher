#!/usr/bin/env node
'use strict';

const { createRequire } = require('node:module');
const { issueDatasetToken } = require('./dataset_capability');
const {
    TRUSTED_RESOURCE,
    ACTIVE_STATUSES,
    requireId,
    validateResource,
    taskIdentity,
    authorizeTask,
    federationRequest,
} = require('./credential_policy');

function safeCode(error) {
    const codes = [
        'INVALID_ID',
        'UNTRUSTED_RESOURCE',
        'INVALID_TASK',
        'INVALID_TASK_ID',
        'INVALID_INSTANCE_ID',
        'INVALID_PROJECT_ID',
        'INACTIVE_TASK',
        'WRONG_RESOURCE',
        'INVALID_OWNER',
        'INVALID_TASK_GROUP',
        'PROJECT_UNAVAILABLE',
        'PROJECT_MISMATCH',
        'PROJECT_ACCESS_DENIED',
        'GROUP_ACCESS_DENIED',
        'PRIVATE_PROJECT_ACCESS_DENIED',
        'INVALID_PROJECT_AGREEMENTS',
        'PROJECT_AGREEMENTS_REQUIRED',
        'POLICY_TOO_LARGE',
        'TASK_MISMATCH',
        'INVALID_STS_RESPONSE',
        'UNSUPPORTED_ISSUER_CREDENTIALS',
        'OUTPUT_PREFIX_INITIALIZATION_FAILED',
        'ARCHIVE_PREFIX_INITIALIZATION_FAILED',
        'INVALID_ARGUMENTS',
        'INVALID_DATASET_CAPABILITY',
    ];
    return codes.includes(error?.code) ? error.code : 'ISSUANCE_FAILED';
}

async function loadAuthorization(task, resource, runtime) {
    const identity = taskIdentity(task);
    const project = await runtime.getProjectByGroup(identity.groupId);
    const [readableProjectIds, ownerGroupIds] = await Promise.all([
        runtime.getReadableProjects(identity.userId),
        runtime.getOwnerGroups(identity.userId),
    ]);
    const userAgreements = project?.agreements?.length ? await runtime.getUserAgreements(identity.userId) : {};
    return authorizeTask({ task, resource, project, readableProjectIds, ownerGroupIds, userAgreements });
}

async function issueCredentials(taskId, runtime) {
    requireId(taskId, 'INVALID_TASK_ID');
    const [task, resource] = await Promise.all([runtime.getTask(taskId), runtime.getResource()]);
    if (task?._id !== taskId) throw Object.assign(new Error('TASK_MISMATCH'), { code: 'TASK_MISMATCH' });
    const identity = await loadAuthorization(task, resource, runtime);
    const { credentials, region } = await runtime.getFederationToken(federationRequest(identity));
    const expiration = new Date(credentials?.Expiration);
    if (
        !credentials?.AccessKeyId ||
        !credentials.SecretAccessKey ||
        !credentials.SessionToken ||
        !Number.isFinite(expiration.getTime()) ||
        expiration.getTime() <= Date.now()
    )
        throw Object.assign(new Error('INVALID_STS_RESPONSE'), { code: 'INVALID_STS_RESPONSE' });
    await runtime.ensureOutputPrefix(identity.taskId, credentials, region);
    await runtime.ensureArchivePrefix(identity.projectId, credentials, region);
    const datasetToken = await runtime.issueDatasetToken(identity, expiration);
    return {
        Version: 1,
        AccessKeyId: credentials.AccessKeyId,
        SecretAccessKey: credentials.SecretAccessKey,
        SessionToken: credentials.SessionToken,
        Expiration: expiration.toISOString(),
        TaskId: identity.taskId,
        InstanceId: identity.instanceId,
        ResourceId: TRUSTED_RESOURCE.id,
        ProjectId: identity.projectId,
        Region: region,
        DatasetToken: datasetToken,
    };
}

async function ensureOutputPrefix(taskId, credentials, region, createClient) {
    requireId(taskId, 'INVALID_TASK_ID');
    const client = createClient({
        accessKeyId: credentials.AccessKeyId,
        secretAccessKey: credentials.SecretAccessKey,
        sessionToken: credentials.SessionToken,
        region,
        signatureVersion: 'v4',
        httpOptions: { connectTimeout: 5000, timeout: 15000 },
        maxRetries: 0,
    });
    await createDirectoryMarker(client, `tasks/${taskId}/`, 'OUTPUT_PREFIX_INITIALIZATION_FAILED');
}

async function createDirectoryMarker(client, key, errorCode) {
    const request = client.putObject({
        Bucket: 'brainlife',
        Key: key,
        Body: '',
        ContentLength: 0,
        ContentType: 'application/x-directory',
    });
    // Older SDK v2 models reject an IfNoneMatch parameter. The build event runs
    // before signing and attaches the supported S3 precondition directly.
    request.on('build', () => {
        request.httpRequest.headers['If-None-Match'] = '*';
    });
    try {
        await request.promise();
    } catch (error) {
        // A pre-existing marker (including a concurrent create) stays untouched.
        if (error.statusCode === 412 || (!error.statusCode && error.code === 'PreconditionFailed')) return;
        throw Object.assign(new Error(errorCode), { code: errorCode });
    }
}

async function ensureArchivePrefix(projectId, credentials, region, createClient, getStorageCredentials) {
    requireId(projectId, 'INVALID_PROJECT_ID');
    const prefix = `archive/${projectId}/`;
    try {
        const reader = createClient({
            accessKeyId: credentials.AccessKeyId,
            secretAccessKey: credentials.SecretAccessKey,
            sessionToken: credentials.SessionToken,
            region,
            signatureVersion: 'v4',
            httpOptions: { connectTimeout: 5000, timeout: 15000 },
            maxRetries: 0,
        });
        const listing = await reader.listObjectsV2({ Bucket: 'brainlife', Prefix: prefix, MaxKeys: 1 }).promise();
        if (Array.isArray(listing?.Contents) && listing.Contents.length > 0) return;
        // Only a confirmed empty listing permits server-side directory initialization.
        if (
            listing?.KeyCount !== 0 ||
            listing.IsTruncated !== false ||
            (listing.Contents !== undefined && !Array.isArray(listing.Contents))
        ) {
            throw new Error('Invalid archive listing');
        }
        const source = getStorageCredentials();
        if (!source?.accessKeyId || !source.secretAccessKey || source.sessionToken) {
            throw new Error('Unsupported storage credentials');
        }
        // This marker is initialized by the API, after project authorization.
        // The job session remains read-only for its project archive.
        const writer = createClient({
            accessKeyId: source.accessKeyId,
            secretAccessKey: source.secretAccessKey,
            region,
            signatureVersion: 'v4',
            httpOptions: { connectTimeout: 5000, timeout: 15000 },
            maxRetries: 0,
        });
        await createDirectoryMarker(writer, prefix, 'ARCHIVE_PREFIX_INITIALIZATION_FAILED');
    } catch {
        throw Object.assign(new Error('ARCHIVE_PREFIX_INITIALIZATION_FAILED'), {
            code: 'ARCHIVE_PREFIX_INITIALIZATION_FAILED',
        });
    }
}

async function listEligibleTasks(runtime) {
    const resource = await runtime.getResource();
    validateResource(resource);
    const tasks = await runtime.listTasks();
    const ids = [];
    for (const task of tasks) {
        try {
            const identity = await loadAuthorization(task, resource, runtime);
            ids.push(identity.taskId);
        } catch (error) {
            const code = safeCode(error);
            // A partial scan must never masquerade as a complete revocation list.
            if (code === 'ISSUANCE_FAILED') throw error;
            runtime.reportDenied?.(task?._id, code);
        }
    }
    return [...new Set(ids)].sort();
}

async function productionRuntime({ reuseDatabase = false } = {}) {
    const requireApp = createRequire('/app/package.json');
    const axios = requireApp('axios');
    const AWS = requireApp('aws-sdk');
    const jwt = requireApp('jsonwebtoken');
    const config = require('/app/api/config');
    const db = require('/app/api/models');
    const common = require('/app/api/common');
    const s3 = require('/app/api/lib/s3');
    const mongoose = requireApp('mongoose');
    mongoose.set('debug', false);
    const headers = { authorization: `Bearer ${config.warehouse.jwt}` };
    const amaretti = config.amaretti.api.replace(/\/+$/, '');
    const auth = config.auth.api.replace(/\/+$/, '');
    const get = async (url, params) => (await axios.get(url, { headers, params, timeout: 15000 })).data;
    if (!reuseDatabase) {
        try {
            await new Promise((resolve, reject) => db.init((error) => (error ? reject(error) : resolve())));
        } catch (error) {
            await new Promise((resolve) => db.disconnect(resolve));
            throw error;
        }
    }
    return {
        close: () => (reuseDatabase ? Promise.resolve() : new Promise((resolve) => db.disconnect(resolve))),
        getTask: (id) => get(`${amaretti}/task/${id}`),
        getResource: async () => {
            const response = await get(`${amaretti}/resource`, {
                find: JSON.stringify({ _id: TRUSTED_RESOURCE.id }),
                select: '_id active status config.hostname config.username config.workdir',
                limit: 1,
            });
            return response.resources?.[0];
        },
        listTasks: async () => {
            const tasks = [];
            for (let skip = 0; ; skip += 100) {
                const response = await get(`${amaretti}/task`, {
                    find: JSON.stringify({
                        service: 'brainlife/ga-launcher',
                        resource_id: TRUSTED_RESOURCE.id,
                        status: { $in: ACTIVE_STATUSES },
                    }),
                    select: '_id instance_id service status resource_id user_id _group_id config.project config.group private_task',
                    limit: 100,
                    skip,
                    sort: '_id',
                });
                if (!Array.isArray(response.tasks)) throw new Error('Unexpected task response');
                tasks.push(...response.tasks);
                if (response.tasks.length < 100) return tasks;
            }
        },
        getProjectByGroup: async (groupId) => {
            const project = await db.Projects.findOne({ group_id: groupId })
                .select('_id group_id removed user_id validationEnginePrivate agreements')
                .lean()
                .exec();
            return project ? JSON.parse(JSON.stringify(project)) : null;
        },
        getReadableProjects: (owner) =>
            new Promise((resolve, reject) => {
                // Pass the actual owner, never the privileged service-account identity.
                common.getprojects(owner, (error, ids) => {
                    if (error) return reject(error);
                    if (!Array.isArray(ids)) return reject(new Error('Invalid project authorization response'));
                    resolve(ids.map(String));
                });
            }),
        // Same authoritative endpoint as common.get_user_gids, with a bounded request.
        getOwnerGroups: async (owner) => {
            const groups = await get(`${auth}/user/groups/${encodeURIComponent(owner)}`);
            if (!Array.isArray(groups) || !groups.every(Number.isSafeInteger)) {
                throw new Error('Invalid group authorization response');
            }
            return groups;
        },
        getUserAgreements: async (owner) => {
            const profile = await get(`${auth}/profile/${encodeURIComponent(owner)}`);
            return profile?.profile?.private?.agreements || {};
        },
        getFederationToken: async (request) => {
            const source = s3.getCredentials('brainlife');
            if (!source.accessKeyId || !source.secretAccessKey || source.sessionToken) {
                throw Object.assign(new Error('UNSUPPORTED_ISSUER_CREDENTIALS'), {
                    code: 'UNSUPPORTED_ISSUER_CREDENTIALS',
                });
            }
            const region = source.region || 'us-east-2';
            const client = new AWS.STS({
                accessKeyId: source.accessKeyId,
                secretAccessKey: source.secretAccessKey,
                region,
                httpOptions: { connectTimeout: 5000, timeout: 15000 },
                maxRetries: 1,
            });
            const response = await client.getFederationToken(request).promise();
            return { credentials: response.Credentials, region };
        },
        ensureOutputPrefix: (taskId, credentials, region) =>
            ensureOutputPrefix(taskId, credentials, region, (options) => new AWS.S3(options)),
        ensureArchivePrefix: (projectId, credentials, region) =>
            ensureArchivePrefix(
                projectId,
                credentials,
                region,
                (options) => new AWS.S3(options),
                () => s3.getCredentials('brainlife')
            ),
        issueDatasetToken: (identity, expiration) =>
            issueDatasetToken(identity, expiration, config.warehouse.private_key, jwt),
        reportDenied: (id, code) => {
            if (typeof id === 'string' && /^[a-f0-9]{24}$/.test(id)) {
                process.stderr.write(`credential refresh skipped ${id}: ${code}\n`);
            }
        },
    };
}

async function main(args) {
    // Imported services may log HTTP errors containing credential-bearing configs.
    // Reserve stdout exclusively for the machine-readable credential payload.
    for (const name of ['log', 'info', 'debug', 'warn', 'error']) console[name] = () => {};
    let runtime;
    try {
        if (args.length !== 1 || (args[0] !== '--list' && !/^[a-f0-9]{24}$/.test(args[0]))) {
            throw Object.assign(new Error('INVALID_ARGUMENTS'), { code: 'INVALID_ARGUMENTS' });
        }
        runtime = await productionRuntime();
        const result =
            args[0] === '--list' ? await listEligibleTasks(runtime) : await issueCredentials(args[0], runtime);
        process.stdout.write(JSON.stringify(result) + '\n');
    } catch (error) {
        process.stderr.write(`credential issuance failed: ${safeCode(error)}\n`);
        process.exitCode = 1;
    } finally {
        if (runtime) {
            try {
                await runtime.close();
            } catch {
                process.stderr.write('credential issuer cleanup failed\n');
                process.exitCode = 1;
            }
        }
    }
}

if (require.main === module) main(process.argv.slice(2));
module.exports = {
    issueCredentials,
    listEligibleTasks,
    safeCode,
    ensureOutputPrefix,
    ensureArchivePrefix,
    loadAuthorization,
    productionRuntime,
};
