'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { TRUSTED_RESOURCE, authorizeTask, buildPolicy, federationRequest } = require('./credential_policy');
const { issueCredentials, listEligibleTasks, safeCode } = require('./issue_credentials');

const TASK = '6aeb6b44ec3e8eb8acc81afc';
const PROJECT = '688283f46caee47c0483e9ca';
const INSTANCE = '6892618f4900537cdf8e5164';
const OTHER = 'aaaaaaaaaaaaaaaaaaaaaaaa';
const AGREEMENT = 'bbbbbbbbbbbbbbbbbbbbbbbb';

function fixture() {
    return {
        task: {
            _id: TASK,
            instance_id: INSTANCE,
            service: 'brainlife/ga-launcher',
            status: 'running',
            resource_id: TRUSTED_RESOURCE.id,
            user_id: '1234',
            _group_id: 23219,
            config: { group: 23219, project: { _id: PROJECT } },
        },
        resource: {
            _id: TRUSTED_RESOURCE.id,
            active: true,
            status: 'ok',
            config: {
                hostname: TRUSTED_RESOURCE.hostname,
                username: TRUSTED_RESOURCE.username,
                workdir: TRUSTED_RESOURCE.workdir,
            },
        },
        project: { _id: PROJECT, group_id: 23219, removed: false, agreements: [], user_id: '1234' },
        readableProjectIds: [PROJECT],
        ownerGroupIds: [23219],
        userAgreements: {},
    };
}

function rejects(change, code) {
    const data = fixture();
    change(data);
    assert.throws(
        () => authorizeTask(data),
        (error) => error.code === code
    );
}

test('running and requested GA jobs obtain only authoritative owner/project identities', () => {
    for (const status of ['running', 'requested']) {
        const data = fixture();
        data.task.status = status;
        data.task.private_task = true;
        assert.deepEqual(authorizeTask(data), {
            taskId: TASK,
            instanceId: INSTANCE,
            projectId: PROJECT,
            userId: '1234',
            groupId: 23219,
        });
    }
});

test('removed, finished, failed, and stopped tasks cannot renew credentials', () => {
    for (const status of ['removed', 'finished', 'failed', 'stopped', 'running_sync', '']) {
        rejects((data) => {
            data.task.status = status;
        }, 'INACTIVE_TASK');
    }
    rejects((data) => {
        data.task.removed = true;
    }, 'INACTIVE_TASK');
});

test('task identifiers, owner and group cannot inject paths or policy wildcards', () => {
    for (const value of ['', '../tasks/x', '*', PROJECT + '/', PROJECT.toUpperCase(), { $ne: null }]) {
        rejects((data) => {
            data.task._id = value;
        }, 'INVALID_TASK_ID');
        rejects((data) => {
            data.task.instance_id = value;
        }, 'INVALID_INSTANCE_ID');
        rejects((data) => {
            data.task.config.project._id = value;
        }, 'INVALID_PROJECT_ID');
    }
    rejects((data) => {
        data.task.user_id = '../admin';
    }, 'INVALID_OWNER');
    rejects((data) => {
        data.task.user_id = 1234;
    }, 'INVALID_OWNER');
    rejects((data) => {
        data.task._group_id = '23219';
    }, 'INVALID_TASK_GROUP');
    rejects((data) => {
        data.task.config.group = 1;
    }, 'INVALID_TASK_GROUP');
    rejects((data) => {
        data.task.service = 'some/other-app';
    }, 'INVALID_TASK');
});

test('credentials cannot follow a task or resource configuration to another host', () => {
    rejects((data) => {
        data.task.resource_id = OTHER;
    }, 'WRONG_RESOURCE');
    for (const [key, value] of [
        ['hostname', 'other-host'],
        ['username', 'root'],
        ['workdir', '/tmp'],
    ]) {
        rejects((data) => {
            data.resource.config[key] = value;
        }, 'UNTRUSTED_RESOURCE');
    }
    rejects((data) => {
        data.resource._id = OTHER;
    }, 'UNTRUSTED_RESOURCE');
    rejects((data) => {
        data.resource.active = false;
    }, 'UNTRUSTED_RESOURCE');
    rejects((data) => {
        data.resource.status = 'failed';
    }, 'UNTRUSTED_RESOURCE');
});

test('project configuration cannot substitute an unrelated or removed project', () => {
    rejects((data) => {
        data.task.config.project._id = OTHER;
    }, 'PROJECT_MISMATCH');
    rejects((data) => {
        data.project.group_id = 7;
    }, 'PROJECT_MISMATCH');
    rejects((data) => {
        data.project.removed = true;
    }, 'PROJECT_UNAVAILABLE');
    rejects((data) => {
        data.project = null;
    }, 'PROJECT_UNAVAILABLE');
});

test('both current Warehouse project permission and current Auth group membership are required', () => {
    rejects((data) => {
        data.readableProjectIds = [];
    }, 'PROJECT_ACCESS_DENIED');
    rejects((data) => {
        data.ownerGroupIds = [];
    }, 'GROUP_ACCESS_DENIED');
    rejects((data) => {
        data.ownerGroupIds = ['23219'];
    }, 'GROUP_ACCESS_DENIED');
    rejects((data) => {
        data.readableProjectIds = [OTHER];
    }, 'PROJECT_ACCESS_DENIED');
    rejects((data) => {
        data.task.user_id = 'another-owner';
        data.readableProjectIds = [];
    }, 'PROJECT_ACCESS_DENIED');
});

test('private engine project access cannot inherit the issuer service account privileges', () => {
    const data = fixture();
    data.project.validationEnginePrivate = true;
    assert.equal(authorizeTask(data).userId, '1234');
    data.project.user_id = 'another-owner';
    assert.throws(() => authorizeTask(data), { code: 'PRIVATE_PROJECT_ACCESS_DENIED' });
});

test('project data agreements are checked before granting raw archive access', () => {
    const data = fixture();
    data.project.agreements = [{ _id: AGREEMENT }];
    assert.throws(() => authorizeTask(data), { code: 'PROJECT_AGREEMENTS_REQUIRED' });
    data.userAgreements[AGREEMENT] = false;
    assert.throws(() => authorizeTask(data), { code: 'PROJECT_AGREEMENTS_REQUIRED' });
    data.userAgreements[AGREEMENT] = { accepted: '2026-01-01' };
    assert.equal(authorizeTask(data).projectId, PROJECT);
    rejects((record) => {
        record.project.agreements = [{ _id: '*' }];
    }, 'INVALID_PROJECT_AGREEMENTS');
});

// Evaluate the policy forms this issuer emits, including external bucket grants.
// Scope tests exercise concrete requests rather than matching serialized snapshots.
function matches(patterns, value) {
    return [].concat(patterns).some((pattern) => {
        const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
        return new RegExp(`^${escaped}$`).test(value);
    });
}

function permitted(policy, action, resource, prefix, bucketGrants = false) {
    const relevant = policy.Statement.filter((statement) => {
        if (statement.Action && !matches(statement.Action, action)) return false;
        if (statement.NotAction && matches(statement.NotAction, action)) return false;
        if (statement.Resource && !matches(statement.Resource, resource)) return false;
        if (statement.NotResource && matches(statement.NotResource, resource)) return false;
        const like = statement.Condition?.StringLike?.['s3:prefix'];
        const unlike = statement.Condition?.StringNotLike?.['s3:prefix'];
        if (like && (prefix === undefined || !matches(like, prefix))) return false;
        if (unlike && prefix !== undefined && matches(unlike, prefix)) return false;
        return true;
    });
    return (
        !relevant.some((statement) => statement.Effect === 'Deny') &&
        (bucketGrants || relevant.some((statement) => statement.Effect === 'Allow'))
    );
}

test('archive is readable, task output is writable, unrelated resources remain denied', () => {
    const policy = buildPolicy({ taskId: TASK, projectId: PROJECT });
    const bucket = 'arn:aws:s3:::brainlife';
    const archive = `${bucket}/archive/${PROJECT}/dataset/file.nii.gz`;
    const output = `${bucket}/tasks/${TASK}/result.txt`;
    assert.equal(permitted(policy, 's3:GetObject', archive), true);
    assert.equal(permitted(policy, 's3:GetObject', output), true);
    for (const action of [
        's3:PutObject',
        's3:DeleteObject',
        's3:AbortMultipartUpload',
        's3:ListMultipartUploadParts',
    ]) {
        assert.equal(permitted(policy, action, output), true);
        assert.equal(permitted(policy, action, archive, undefined, true), false);
    }
    for (const path of [`archive/${OTHER}/x`, `tasks/${OTHER}/x`, `archive/${PROJECT}-extra/x`, 'auth/key']) {
        for (const action of ['s3:GetObject', 's3:PutObject']) {
            assert.equal(permitted(policy, action, `${bucket}/${path}`, undefined, true), false, path);
        }
    }
    assert.equal(permitted(policy, 's3:GetObject', 'arn:aws:s3:::apex-connects/CMC/x', undefined, true), false);
    assert.equal(permitted(policy, 's3:PutObjectAcl', output, undefined, true), false);
    assert.equal(permitted(policy, 'sts:GetFederationToken', '*', undefined, true), false);
});

test('listing is constrained to exact project and task directory prefixes', () => {
    const policy = buildPolicy({ taskId: TASK, projectId: PROJECT });
    const bucket = 'arn:aws:s3:::brainlife';
    for (const prefix of [`archive/${PROJECT}/`, `archive/${PROJECT}/dataset/`, `tasks/${TASK}/`]) {
        assert.equal(permitted(policy, 's3:ListBucket', bucket, prefix), true);
    }
    for (const prefix of [
        undefined,
        '',
        'archive/',
        `archive/${PROJECT}`,
        `archive/${PROJECT}-other/`,
        `tasks/${OTHER}/`,
    ]) {
        assert.equal(permitted(policy, 's3:ListBucket', bucket, prefix, true), false, prefix);
    }
    assert.equal(permitted(policy, 's3:ListBucketVersions', bucket, `archive/${PROJECT}/`, true), false);
    assert.equal(permitted(policy, 's3:GetBucketLocation', bucket), true);
    assert.equal(permitted(policy, 's3:GetBucketLocation', 'arn:aws:s3:::another', undefined, true), false);
});

test('federated sessions last two hours with a bounded inline policy and no unrestricted credentials', () => {
    const request = federationRequest({ taskId: TASK, projectId: PROJECT });
    assert.equal(request.DurationSeconds, 7200);
    assert.equal(request.Name, `ga-${TASK}`);
    assert.ok(request.Name.length <= 32);
    assert.ok(request.Policy.length <= 2048);
    assert.equal(JSON.parse(request.Policy).Version, '2012-10-17');
    assert.throws(() => federationRequest({ taskId: '*', projectId: PROJECT }), { code: 'INVALID_TASK_ID' });
});

function mockRuntime(data = fixture()) {
    const requests = [];
    const initializedProjects = [];
    return {
        requests,
        initializedProjects,
        getTask: async () => data.task,
        getResource: async () => data.resource,
        getProjectByGroup: async (group) => {
            assert.equal(group, data.task._group_id);
            return data.project;
        },
        getReadableProjects: async (owner) => {
            assert.equal(owner, data.task.user_id);
            return data.readableProjectIds;
        },
        getOwnerGroups: async () => data.ownerGroupIds,
        getUserAgreements: async () => data.userAgreements,
        listTasks: async () => [data.task],
        getFederationToken: async (request) => {
            requests.push(request);
            return {
                region: 'us-east-2',
                credentials: {
                    AccessKeyId: 'test-access',
                    SecretAccessKey: 'test-secret',
                    SessionToken: 'test-session',
                    Expiration: new Date(Date.now() + 7200000),
                },
            };
        },
        ensureOutputPrefix: async (taskId, credentials, region) => {
            assert.equal(taskId, data.task._id);
            assert.equal(credentials.AccessKeyId, 'test-access');
            assert.equal(credentials.SecretAccessKey, 'test-secret');
            assert.equal(credentials.SessionToken, 'test-session');
            assert.equal(region, 'us-east-2');
        },
        ensureArchivePrefix: async (projectId, credentials, region) => {
            assert.equal(projectId, data.project._id);
            assert.equal(credentials.AccessKeyId, 'test-access');
            assert.equal(credentials.SecretAccessKey, 'test-secret');
            assert.equal(credentials.SessionToken, 'test-session');
            assert.equal(region, 'us-east-2');
            initializedProjects.push(projectId);
        },
        issueDatasetToken: async (identity, expiration) => {
            assert.equal(identity.taskId, data.task._id);
            assert.equal(identity.projectId, data.project._id);
            assert.equal(identity.userId, data.task.user_id);
            assert.ok(expiration instanceof Date);
            return 'header.datasetCapability.signature';
        },
    };
}

test('issuer validates authorization before STS and produces only short-lived credentials plus verified IDs', async () => {
    const runtime = mockRuntime();
    const result = await issueCredentials(TASK, runtime);
    assert.equal(runtime.requests.length, 1);
    assert.equal(result.Version, 1);
    assert.equal(result.TaskId, TASK);
    assert.equal(result.InstanceId, INSTANCE);
    assert.equal(result.ResourceId, TRUSTED_RESOURCE.id);
    assert.equal(result.ProjectId, PROJECT);
    assert.equal(result.Region, 'us-east-2');
    assert.equal(result.SessionToken, 'test-session');
    assert.ok(Date.parse(result.Expiration) > Date.now());
    assert.equal(result.DatasetToken, 'header.datasetCapability.signature');
    assert.deepEqual(runtime.initializedProjects, [PROJECT]);
});

test('a new requested launch initializes only its authoritative project without granting archive writes', async () => {
    const data = fixture();
    data.task.status = 'requested';
    const runtime = mockRuntime(data);
    const result = await issueCredentials(TASK, runtime);
    assert.deepEqual(runtime.initializedProjects, [PROJECT]);
    const policy = JSON.parse(runtime.requests[0].Policy);
    assert.equal(
        permitted(policy, 's3:PutObject', `arn:aws:s3:::brainlife/archive/${PROJECT}/`, undefined, true),
        false
    );
    assert.equal(result.AccessKeyId, 'test-access');
    assert.equal(result.SecretAccessKey, 'test-secret');
});

test('untrusted project substitution and revoked access cannot initialize any archive prefix', async () => {
    for (const change of [
        (data) => {
            data.task.config.project._id = OTHER;
        },
        (data) => {
            data.ownerGroupIds = [];
        },
        (data) => {
            data.readableProjectIds = [];
        },
        (data) => {
            data.project.removed = true;
        },
    ]) {
        const data = fixture();
        change(data);
        const runtime = mockRuntime(data);
        await assert.rejects(issueCredentials(TASK, runtime));
        assert.deepEqual(runtime.initializedProjects, []);
        assert.deepEqual(runtime.requests, []);
    }
});

test('each renewal reevaluates membership and does not call STS following revocation', async () => {
    const data = fixture();
    const runtime = mockRuntime(data);
    await issueCredentials(TASK, runtime);
    data.ownerGroupIds = [];
    await assert.rejects(issueCredentials(TASK, runtime), { code: 'GROUP_ACCESS_DENIED' });
    assert.equal(runtime.requests.length, 1);
});

test('issuer does not return a credential envelope if output marker initialization is denied', async () => {
    const runtime = mockRuntime();
    runtime.ensureOutputPrefix = async () => {
        throw Object.assign(new Error('OUTPUT_PREFIX_INITIALIZATION_FAILED'), {
            code: 'OUTPUT_PREFIX_INITIALIZATION_FAILED',
        });
    };
    await assert.rejects(issueCredentials(TASK, runtime), { code: 'OUTPUT_PREFIX_INITIALIZATION_FAILED' });
    assert.equal(runtime.requests.length, 1);
});

test('issuer does not return credentials if authorized archive initialization fails', async () => {
    const runtime = mockRuntime();
    runtime.ensureArchivePrefix = async () => {
        throw Object.assign(new Error('ARCHIVE_PREFIX_INITIALIZATION_FAILED'), {
            code: 'ARCHIVE_PREFIX_INITIALIZATION_FAILED',
        });
    };
    await assert.rejects(issueCredentials(TASK, runtime), { code: 'ARCHIVE_PREFIX_INITIALIZATION_FAILED' });
    assert.equal(runtime.requests.length, 1);
});

test('dataset capability signing failure aborts the credential envelope without exposing a key', async () => {
    const runtime = mockRuntime();
    runtime.issueDatasetToken = async () => {
        throw Object.assign(new Error('INVALID_DATASET_CAPABILITY'), { code: 'INVALID_DATASET_CAPABILITY' });
    };
    await assert.rejects(issueCredentials(TASK, runtime), { code: 'INVALID_DATASET_CAPABILITY' });
    assert.equal(runtime.requests.length, 1);
});

test('mismatched or malformed requested task IDs never reach STS', async () => {
    const runtime = mockRuntime();
    await assert.rejects(issueCredentials('../task', runtime), { code: 'INVALID_TASK_ID' });
    await assert.rejects(issueCredentials(OTHER, runtime), { code: 'TASK_MISMATCH' });
    assert.equal(runtime.requests.length, 0);
});

test('list emits only eligible IDs without issuing credentials', async () => {
    const data = fixture();
    const runtime = mockRuntime(data);
    const stopped = { ...data.task, _id: OTHER, status: 'stopped' };
    runtime.listTasks = async () => [stopped, data.task, data.task];
    assert.deepEqual(await listEligibleTasks(runtime), [TASK]);
    assert.equal(runtime.requests.length, 0);
    data.readableProjectIds = [];
    assert.deepEqual(await listEligibleTasks(runtime), []);
});

test('an authorization-service failure aborts the complete scan instead of returning a partial revocation list', async () => {
    const data = fixture();
    const runtime = mockRuntime(data);
    runtime.listTasks = async () => [data.task, { ...data.task, _id: OTHER }];
    let calls = 0;
    runtime.getOwnerGroups = async () => {
        if (++calls === 2) throw new Error('service unavailable with sensitive context');
        return data.ownerGroupIds;
    };
    await assert.rejects(listEligibleTasks(runtime));
    assert.equal(runtime.requests.length, 0);
});

test('external error messages and arbitrary error codes never enter sanitized diagnostics', () => {
    assert.equal(safeCode(new Error('Authorization: Bearer secret')), 'ISSUANCE_FAILED');
    assert.equal(safeCode({ code: 'error with secret' }), 'ISSUANCE_FAILED');
    assert.equal(safeCode({ code: 'SECRET' }), 'ISSUANCE_FAILED');
    assert.equal(safeCode({ code: 'PROJECT_ACCESS_DENIED' }), 'PROJECT_ACCESS_DENIED');
});
