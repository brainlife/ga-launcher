'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const jwt = require('jsonwebtoken');
const { issueDatasetToken, verifyDatasetToken } = require('./dataset_capability');
const { TRUSTED_RESOURCE } = require('./credential_policy');

const warehouse = generateKeyPairSync('rsa', { modulusLength: 2048 });
const auth = generateKeyPairSync('rsa', { modulusLength: 2048 });
const NOW = 1796832000;
const identity = {
    userId: '1234',
    taskId: '6aeb6b44ec3e8eb8acc81afc',
    projectId: '688283f46caee47c0483e9ca',
    instanceId: '6892618f4900537cdf8e5164',
};

function issue(expiration = NOW + 7200, data = identity) {
    return issueDatasetToken(data, new Date(expiration * 1000), warehouse.privateKey, jwt, NOW);
}

function claims() {
    return jwt.decode(issue());
}

function signed(changes) {
    return jwt.sign({ ...claims(), ...changes }, warehouse.privateKey, { algorithm: 'RS256' });
}

test('Warehouse RSA capability grants only one active-job identity to the distinct dataset audience', () => {
    const token = issue();
    assert.equal(jwt.decode(token, { complete: true }).header.alg, 'RS256');
    assert.deepEqual(verifyDatasetToken(token, warehouse.publicKey, jwt, NOW), {
        ...identity,
        resourceId: TRUSTED_RESOURCE.id,
        expiresAt: NOW + 7200,
    });
    assert.deepEqual(Object.keys(claims()).sort(), [
        'aud',
        'exp',
        'ga_instance',
        'ga_project',
        'ga_resource',
        'ga_task',
        'iat',
        'iss',
        'purpose',
        'sub',
    ]);
    assert.equal(claims().iss, 'brainlife-warehouse');
    assert.equal(claims().aud, 'brainlife-ga-datasets');
    assert.equal(claims().purpose, 'ga-datasets');
    assert.equal(claims().scopes, undefined);
    assert.equal(claims().gids, undefined);
});

test('capability lifetime is bounded by both the STS expiration and two hours', () => {
    for (const [expiry, expected] of [
        [NOW + 600, NOW + 600],
        [NOW + 99999, NOW + 7200],
    ]) {
        assert.equal(jwt.decode(issue(expiry)).exp, expected);
    }
    const fractional = issueDatasetToken(identity, new Date((NOW + 600) * 1000 + 999), warehouse.privateKey, jwt, NOW);
    assert.equal(jwt.decode(fractional).exp, NOW + 600);
    for (const expiry of [NOW - 1, NOW, NaN])
        assert.throws(() => issue(expiry), { code: 'INVALID_DATASET_CAPABILITY' });
});

test('capability cannot authenticate to Auth or general Warehouse routes, and Auth tokens cannot authenticate here', () => {
    assert.throws(() => jwt.verify(issue(), auth.publicKey, { algorithms: ['RS256'], clockTimestamp: NOW }));
    const owner = jwt.sign({ sub: identity.userId, scopes: { warehouse: ['admin'] } }, auth.privateKey, {
        algorithm: 'RS256',
    });
    assert.throws(() => verifyDatasetToken(owner, warehouse.publicKey, jwt, NOW), {
        code: 'INVALID_DATASET_CAPABILITY',
    });
});

test('wrong purpose, audience, issuer, resource, extra privileges, and malformed identities are rejected', () => {
    for (const change of [
        { purpose: 'stage' },
        { aud: 'other-service' },
        { iss: 'auth' },
        { ga_resource: 'aaaaaaaaaaaaaaaaaaaaaaaa' },
        { scopes: { datasets: ['*'] } },
        { scopes: { warehouse: ['stage'] } },
        { gids: [23219] },
        { ga_task: '../task' },
        { ga_project: '*' },
        { ga_instance: '' },
        { sub: 1234 },
        { sub: '../owner' },
    ]) {
        assert.throws(() => verifyDatasetToken(signed(change), warehouse.publicKey, jwt, NOW), {
            code: 'INVALID_DATASET_CAPABILITY',
        });
    }
    const missing = claims();
    delete missing.ga_project;
    const token = jwt.sign(missing, warehouse.privateKey, { algorithm: 'RS256' });
    assert.throws(() => verifyDatasetToken(token, warehouse.publicKey, jwt, NOW), {
        code: 'INVALID_DATASET_CAPABILITY',
    });
});

test('expired, future-issued, overlong, and nonintegral lifetimes are rejected', () => {
    for (const change of [
        { exp: NOW },
        { exp: NOW - 1 },
        { iat: NOW + 1 },
        { exp: NOW + 7201 },
        { iat: NOW - 1, exp: NOW + 7200 },
        { exp: NOW + 0.5 },
        { iat: NOW - 0.5 },
    ]) {
        assert.throws(() => verifyDatasetToken(signed(change), warehouse.publicKey, jwt, NOW), {
            code: 'INVALID_DATASET_CAPABILITY',
        });
    }
});

test('algorithm substitution, tampering, malformed and oversized tokens have only sanitized errors', () => {
    const hmac = jwt.sign(claims(), 'test-only-secret', { algorithm: 'HS256' });
    const none = jwt.sign(claims(), '', { algorithm: 'none' });
    const token = issue();
    const parts = token.split('.');
    parts[1] = Buffer.from(JSON.stringify({ ...claims(), ga_project: 'aaaaaaaaaaaaaaaaaaaaaaaa' })).toString(
        'base64url'
    );
    for (const invalid of [hmac, none, parts.join('.'), '', 'TOKEN', 'a.b.c.d', 'a'.repeat(8193), null]) {
        assert.throws(() => verifyDatasetToken(invalid, warehouse.publicKey, jwt, NOW), {
            code: 'INVALID_DATASET_CAPABILITY',
            message: 'INVALID_DATASET_CAPABILITY',
            status: 401,
        });
    }
});

test('invalid identities cannot be signed and renewal preserves fixed identity bounds', () => {
    for (const change of [
        { userId: '*' },
        { taskId: '../task' },
        { projectId: '*' },
        { instanceId: 'bad' },
        { resourceId: 'aaaaaaaaaaaaaaaaaaaaaaaa' },
    ]) {
        assert.throws(() => issue(NOW + 7200, { ...identity, ...change }), { code: 'INVALID_DATASET_CAPABILITY' });
    }
    const renewed = issueDatasetToken(identity, new Date((NOW + 9000) * 1000), warehouse.privateKey, jwt, NOW + 1800);
    assert.deepEqual(verifyDatasetToken(renewed, warehouse.publicKey, jwt, NOW + 1800), {
        ...identity,
        resourceId: TRUSTED_RESOURCE.id,
        expiresAt: NOW + 9000,
    });
});
