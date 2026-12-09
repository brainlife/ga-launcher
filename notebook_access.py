"""Store only the renewable Warehouse capability in a notebook-visible directory."""

import base64
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time


LIBRARY = Path('/usr/local/lib/brainlife-ga/notebook')
TOKEN = re.compile(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z')
OBJECT_ID = re.compile(r'[a-f0-9]{24}\Z')
CLAIMS = {'iss', 'aud', 'purpose', 'sub', 'ga_task', 'ga_project', 'ga_instance', 'ga_resource', 'iat', 'exp'}
ACCESS_FIELDS = {'token', 'project_id', 'task_id', 'expires_at'}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate notebook access field')
        result[key] = value
    return result


def decode_segment(value):
    return json.loads(base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)), object_pairs_hook=unique_object)


def validate(token, metadata):
    # The API verifies the RSA signature. Here we check the trusted relay's
    # envelope binding before making its capability visible to this notebook.
    try:
        if not isinstance(token, str) or len(token) > 8192 or not TOKEN.fullmatch(token):
            raise ValueError()
        header, payload, _ = token.split('.')
        if decode_segment(header) != {'alg': 'RS256', 'typ': 'JWT'}:
            raise ValueError()
        claims = decode_segment(payload)
        expected = {
            'ga_task': metadata['TaskId'], 'ga_project': metadata['ProjectId'],
            'ga_instance': metadata['InstanceId'], 'ga_resource': metadata['ResourceId'],
            'iss': 'brainlife-warehouse', 'aud': 'brainlife-ga-datasets', 'purpose': 'ga-datasets',
        }
        now = time.time()
        if (not isinstance(claims, dict) or set(claims) != CLAIMS
                or any(claims.get(key) != value for key, value in expected.items())
                or any(not isinstance(claims.get(key), str) or not OBJECT_ID.fullmatch(claims[key])
                       for key in ['ga_task', 'ga_project', 'ga_instance'])
                or claims['ga_resource'] != '5eda7efa529ab419cc850874'
                or type(claims.get('exp')) is not int or type(claims.get('iat')) is not int
                or not claims['iat'] <= now < claims['exp'] <= metadata['Expiration']
                or not 0 < claims['exp'] - claims['iat'] <= 7200
                or not isinstance(claims.get('sub'), str) or not re.fullmatch(r'[A-Za-z0-9:_-]{1,128}', claims['sub'])):
            raise ValueError()
        return {'token': token, 'project_id': metadata['ProjectId'], 'task_id': metadata['TaskId'],
                'expires_at': claims['exp']}
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise ValueError('invalid notebook access capability') from None


def inspect(directory, owner):
    try:
        descriptor = os.open('access.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_size > 12288):
            raise ValueError('unsafe notebook access file')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            value = json.loads(stream.read(12289), object_pairs_hook=unique_object)
        if not isinstance(value, dict) or set(value) != ACCESS_FIELDS:
            raise ValueError('invalid notebook access file')
        return value
    finally:
        os.close(descriptor)


def receive(store, metadata, access):
    if (not isinstance(access, dict) or set(access) != ACCESS_FIELDS
            or validate(access.get('token'), metadata) != access):
        raise ValueError('invalid notebook access capability')
    with store.directory('notebooks', metadata['TaskId']) as directory:
        inspect(directory, store.owner)
        # The ancestor directory remains 0700. Only this per-task directory is
        # bound into its notebook; no STS credentials are present here.
        os.fchmod(directory, 0o755)
        name = '.access-' + secrets.token_hex(16)
        descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, 'wb', closefd=False) as stream:
                stream.write(json.dumps(access, separators=(',', ':')).encode())
                stream.flush()
                os.fchmod(descriptor, 0o644)
                os.fsync(descriptor)
            os.replace(name, 'access.json', src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(descriptor)
            try:
                os.unlink(name, dir_fd=directory)
            except FileNotFoundError:
                pass


def revoke(store, task_id):
    with store.directory('notebooks', task_id) as directory:
        if inspect(directory, store.owner) is not None:
            os.unlink('access.json', dir_fd=directory)
            os.fsync(directory)


def specifications(store, metadata):
    with store.directory('notebooks', metadata['TaskId']) as directory:
        access = inspect(directory, store.owner)
    if access is None:
        return []  # Transitional support for sessions issued before this feature.
    if (set(access) != ACCESS_FIELDS
            or validate(access.get('token'), metadata) != access
            or access['expires_at'] - time.time() < 60):
        raise ValueError('notebook access must be renewed')
    info = LIBRARY.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != store.owner or info.st_mode & 0o022:
        raise ValueError('unsafe notebook helper directory')
    return [
        {'source': str(LIBRARY), 'mountpoint': '/opt/brainlife', 'readonly': True},
        {'source': str(store.root / 'notebooks' / metadata['TaskId']),
         'mountpoint': '/run/brainlife', 'readonly': True},
    ]
