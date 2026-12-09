'use strict';

const { TRUSTED_RESOURCE, requireId } = require('./credential_policy');

const ISSUER = 'brainlife-warehouse';
const AUDIENCE = 'brainlife-ga-datasets';
const PURPOSE = 'ga-datasets';
const MAX_SECONDS = 7200;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const CLAIMS = new Set([
    'iss',
    'aud',
    'purpose',
    'sub',
    'ga_task',
    'ga_project',
    'ga_instance',
    'ga_resource',
    'iat',
    'exp',
]);

function invalid() {
    return Object.assign(new Error('INVALID_DATASET_CAPABILITY'), { code: 'INVALID_DATASET_CAPABILITY', status: 401 });
}

function identityFromClaims(claims, now) {
    if (
        !claims ||
        typeof claims !== 'object' ||
        Array.isArray(claims) ||
        Object.keys(claims).length !== CLAIMS.size ||
        Object.keys(claims).some((key) => !CLAIMS.has(key)) ||
        claims.iss !== ISSUER ||
        claims.aud !== AUDIENCE ||
        claims.purpose !== PURPOSE ||
        typeof claims.sub !== 'string' ||
        !/^[A-Za-z0-9:_-]{1,128}$/.test(claims.sub) ||
        claims.ga_resource !== TRUSTED_RESOURCE.id ||
        !Number.isSafeInteger(now) ||
        !Number.isSafeInteger(claims.iat) ||
        !Number.isSafeInteger(claims.exp) ||
        claims.iat > now ||
        claims.exp <= now ||
        claims.exp <= claims.iat ||
        claims.exp - claims.iat > MAX_SECONDS
    ) {
        throw invalid();
    }
    return {
        userId: claims.sub,
        taskId: requireId(claims.ga_task),
        projectId: requireId(claims.ga_project),
        instanceId: requireId(claims.ga_instance),
        resourceId: claims.ga_resource,
        expiresAt: claims.exp,
    };
}

function issueDatasetToken(identity, expiration, privateKey, jwt, now = Math.floor(Date.now() / 1000)) {
    try {
        const claims = {
            iss: ISSUER,
            aud: AUDIENCE,
            purpose: PURPOSE,
            sub: identity.userId,
            ga_task: identity.taskId,
            ga_project: identity.projectId,
            ga_instance: identity.instanceId,
            ga_resource: TRUSTED_RESOURCE.id,
            iat: now,
            exp: Math.min(Math.floor(new Date(expiration).getTime() / 1000), now + MAX_SECONDS),
        };
        if (identity.resourceId !== undefined && identity.resourceId !== TRUSTED_RESOURCE.id) throw invalid();
        identityFromClaims(claims, now);
        const token = jwt.sign(claims, privateKey, { algorithm: 'RS256' });
        if (typeof token !== 'string' || token.length > 8192 || !TOKEN_SHAPE.test(token)) throw invalid();
        return token;
    } catch {
        throw invalid();
    }
}

function verifyDatasetToken(token, publicKey, jwt, now = Math.floor(Date.now() / 1000)) {
    try {
        if (typeof token !== 'string' || token.length > 8192 || !TOKEN_SHAPE.test(token)) throw invalid();
        const claims = jwt.verify(token, publicKey, {
            algorithms: ['RS256'],
            issuer: ISSUER,
            audience: AUDIENCE,
            clockTimestamp: now,
        });
        return identityFromClaims(claims, now);
    } catch {
        throw invalid();
    }
}

module.exports = { issueDatasetToken, verifyDatasetToken };
