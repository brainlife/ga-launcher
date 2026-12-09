'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { ensureOutputPrefix } = require('./issue_credentials');

const TASK = '6aeb6b44ec3e8eb8acc81afc';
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
