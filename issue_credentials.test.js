'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { ensureOutputPrefix, ensureArchivePrefix } = require('./issue_credentials');

const TASK = '6aeb6b44ec3e8eb8acc81afc';
const PROJECT = '6aa9558916d2ef0408f48587';
const session = { AccessKeyId: 'session-access', SecretAccessKey: 'session-secret', SessionToken: 'session-token' };

function mockS3(error) {
    const calls = [];
    let clientOptions;
    let build;
    const request = {
        httpRequest: { headers: {} },
        on: (event, callback) => {
            assert.equal(event, 'build');
            build = callback;
        },
        promise: async () => {
            build();
            assert.equal(request.httpRequest.headers['If-None-Match'], '*');
            if (error) throw error;
        },
    };
    return {
        calls,
        request,
        options: () => clientOptions,
        create: (options) => {
            clientOptions = options;
            return {
                putObject: (params) => {
                    calls.push(params);
                    return request;
                },
            };
        },
    };
}

test('missing output directory gets a conventional zero-byte marker using only the issued session', async () => {
    const mock = mockS3();
    await ensureOutputPrefix(TASK, session, 'us-east-2', mock.create);
    assert.deepEqual(mock.calls, [
        {
            Bucket: 'brainlife',
            Key: `tasks/${TASK}/`,
            Body: '',
            ContentLength: 0,
            ContentType: 'application/x-directory',
        },
    ]);
    assert.equal(mock.options().accessKeyId, session.AccessKeyId);
    assert.equal(mock.options().secretAccessKey, session.SecretAccessKey);
    assert.equal(mock.options().sessionToken, session.SessionToken);
    assert.equal(mock.options().signatureVersion, 'v4');
    assert.equal(mock.options().maxRetries, 0);
    assert.equal(mock.request.httpRequest.headers['If-None-Match'], '*');
    assert.equal(Object.hasOwn(mock.calls[0], 'IfNoneMatch'), false);
});

test('existing or concurrently created output object remains unchanged without an unconditional retry', async () => {
    for (const error of [{ statusCode: 412 }, { code: 'PreconditionFailed' }]) {
        const mock = mockS3(error);
        await ensureOutputPrefix(TASK, session, 'us-east-2', mock.create);
        assert.equal(mock.calls.length, 1);
        assert.equal(mock.request.httpRequest.headers['If-None-Match'], '*');
    }
});

test('access denial, concurrent deletion, and transport failure abort initialization without widening credentials', async () => {
    for (const error of [
        { statusCode: 403, code: 'AccessDenied' },
        { statusCode: 409, code: 'ConditionalRequestConflict' },
        { code: 'NetworkingError', message: 'sensitive session-token context' },
    ]) {
        const mock = mockS3(error);
        await assert.rejects(ensureOutputPrefix(TASK, session, 'us-east-2', mock.create), {
            code: 'OUTPUT_PREFIX_INITIALIZATION_FAILED',
            message: 'OUTPUT_PREFIX_INITIALIZATION_FAILED',
        });
        assert.equal(mock.calls.length, 1);
        assert.equal(mock.options().accessKeyId, session.AccessKeyId);
    }
});

test('invalid task paths are rejected before an S3 client is constructed', async () => {
    let created = false;
    await assert.rejects(
        ensureOutputPrefix('../archive/project', session, 'us-east-2', () => {
            created = true;
        }),
        {
            code: 'INVALID_TASK_ID',
        }
    );
    assert.equal(created, false);
});

function mockArchive({ listing = { KeyCount: 0, IsTruncated: false }, listError, putError } = {}) {
    const writer = mockS3(putError);
    const options = [];
    const reads = [];
    let sourceReads = 0;
    const source = { accessKeyId: 'server-access', secretAccessKey: 'server-secret' };
    return {
        writer,
        options,
        reads,
        sourceReads: () => sourceReads,
        getSource: () => {
            sourceReads++;
            return source;
        },
        create: (configuration) => {
            options.push(configuration);
            if (options.length === 1) {
                return {
                    listObjectsV2: (parameters) => {
                        reads.push(parameters);
                        return {
                            promise: async () => {
                                if (listError) throw listError;
                                return listing;
                            },
                        };
                    },
                };
            }
            return writer.create(configuration);
        },
    };
}

test('an empty project archive gets only its conventional marker using server credentials kept in the API', async () => {
    const mock = mockArchive();
    await ensureArchivePrefix(PROJECT, session, 'us-east-2', mock.create, mock.getSource);
    assert.deepEqual(mock.reads, [{ Bucket: 'brainlife', Prefix: `archive/${PROJECT}/`, MaxKeys: 1 }]);
    assert.equal(mock.options[0].accessKeyId, session.AccessKeyId);
    assert.equal(mock.options[0].sessionToken, session.SessionToken);
    assert.equal(mock.options[1].accessKeyId, 'server-access');
    assert.equal(mock.options[1].secretAccessKey, 'server-secret');
    assert.equal(Object.hasOwn(mock.options[1], 'sessionToken'), false);
    assert.equal(mock.sourceReads(), 1);
    assert.deepEqual(mock.writer.calls, [
        {
            Bucket: 'brainlife',
            Key: `archive/${PROJECT}/`,
            Body: '',
            ContentLength: 0,
            ContentType: 'application/x-directory',
        },
    ]);
    assert.equal(mock.writer.request.httpRequest.headers['If-None-Match'], '*');
});

test('an existing project archive is checked with the scoped session and never written', async () => {
    for (const key of [`archive/${PROJECT}/`, `archive/${PROJECT}/dataset/file.nii.gz`]) {
        const mock = mockArchive({ listing: { KeyCount: 1, IsTruncated: false, Contents: [{ Key: key }] } });
        await ensureArchivePrefix(PROJECT, session, 'us-east-2', mock.create, mock.getSource);
        assert.equal(mock.sourceReads(), 0);
        assert.equal(mock.options.length, 1);
        assert.equal(mock.writer.calls.length, 0);
    }
});

test('concurrent archive marker creation cannot overwrite an existing object', async () => {
    for (const putError of [{ statusCode: 412 }, { code: 'PreconditionFailed' }]) {
        const mock = mockArchive({ putError });
        await ensureArchivePrefix(PROJECT, session, 'us-east-2', mock.create, mock.getSource);
        assert.equal(mock.writer.calls.length, 1);
        assert.equal(mock.writer.request.httpRequest.headers['If-None-Match'], '*');
    }
});

test('archive listing denial or malformed metadata never falls back to a privileged read or write', async () => {
    const cases = [
        { listError: { statusCode: 403, message: 'session-token' } },
        { listing: {} },
        { listing: { KeyCount: 0, IsTruncated: true } },
        { listing: { KeyCount: 0, IsTruncated: false, Contents: {} } },
    ];
    for (const options of cases) {
        const mock = mockArchive(options);
        await assert.rejects(ensureArchivePrefix(PROJECT, session, 'us-east-2', mock.create, mock.getSource), {
            code: 'ARCHIVE_PREFIX_INITIALIZATION_FAILED',
            message: 'ARCHIVE_PREFIX_INITIALIZATION_FAILED',
        });
        assert.equal(mock.sourceReads(), 0);
        assert.equal(mock.writer.calls.length, 0);
    }
});

test('archive marker denial aborts without an unconditional write or exposing server credentials', async () => {
    for (const putError of [{ statusCode: 403 }, { statusCode: 409 }, { message: 'server-secret' }]) {
        const mock = mockArchive({ putError });
        await assert.rejects(ensureArchivePrefix(PROJECT, session, 'us-east-2', mock.create, mock.getSource), {
            code: 'ARCHIVE_PREFIX_INITIALIZATION_FAILED',
            message: 'ARCHIVE_PREFIX_INITIALIZATION_FAILED',
        });
        assert.equal(mock.writer.calls.length, 1);
    }
});

test('invalid project paths never construct a client or load server storage credentials', async () => {
    const mock = mockArchive();
    await assert.rejects(ensureArchivePrefix('../tasks/x', session, 'us-east-2', mock.create, mock.getSource), {
        code: 'INVALID_PROJECT_ID',
    });
    assert.equal(mock.options.length, 0);
    assert.equal(mock.sourceReads(), 0);
});

test('the Warehouse route reuses its database without initializing or disconnecting the server connection', async () => {
    let initialized = 0;
    let disconnected = 0;
    const modules = {
        './credential_policy': require('./credential_policy'),
        './dataset_capability': require('./dataset_capability'),
        '/app/api/config': {
            warehouse: { jwt: 'test-service-token' },
            amaretti: { api: 'http://amaretti' },
            auth: { api: 'http://auth' },
        },
        '/app/api/models': {
            init: (callback) => {
                initialized++;
                callback();
            },
            disconnect: (callback) => {
                disconnected++;
                callback();
            },
        },
        '/app/api/common': {},
        '/app/api/lib/s3': {},
        axios: {},
        'aws-sdk': {},
        jsonwebtoken: {},
        mongoose: { set: () => {} },
    };
    const load = (name) => {
        if (name === 'node:module') return { createRequire: () => load };
        if (!Object.hasOwn(modules, name)) throw new Error('Unexpected dependency: ' + name);
        return modules[name];
    };
    const module = { exports: {} };
    vm.runInNewContext(fs.readFileSync(require.resolve('./issue_credentials'), 'utf8'), { require: load, module });
    const runtime = await module.exports.productionRuntime({ reuseDatabase: true });
    assert.equal(initialized, 0);
    await runtime.close();
    assert.equal(disconnected, 0);
    const standalone = await module.exports.productionRuntime();
    assert.equal(initialized, 1);
    await standalone.close();
    assert.equal(disconnected, 1);
});
