"""Check notebook capability storage without real credentials, mounts, or network."""

import base64
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import ga_mounts as storage
import notebook_access as access


TASK = '6aeb6b44ec3e8eb8acc81afc'
PROJECT = '688283f46caee47c0483e9ca'
INSTANCE = '6892618f4900537cdf8e5164'
OTHER = 'aaaaaaaaaaaaaaaaaaaaaaaa'
NOW = 1796832000
SECRET = 'dummySecret000000000000000000000000000001'
SESSION = 'dummySession00000000000000000000000000001+/='


def metadata(**changes):
    return {
        'Version': 1, 'TaskId': TASK, 'ProjectId': PROJECT, 'InstanceId': INSTANCE,
        'ResourceId': storage.RESOURCE_ID, 'Region': storage.REGION,
        'Expiration': NOW + 7200, **changes,
    }


def claims(**changes):
    return {
        'iss': 'brainlife-warehouse', 'aud': 'brainlife-ga-datasets', 'purpose': 'ga-datasets',
        'sub': '1234', 'ga_task': TASK, 'ga_project': PROJECT, 'ga_instance': INSTANCE,
        'ga_resource': storage.RESOURCE_ID, 'iat': NOW, 'exp': NOW + 7200, **changes,
    }


def segment(value):
    raw = value if isinstance(value, bytes) else json.dumps(value, separators=(',', ':')).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def token(payload=None, header=None):
    # Signature checking is performed by Warehouse; this root receiver accepts
    # only the existing authenticated API relay and validates envelope binding.
    return '.'.join([segment(header or {'alg': 'RS256', 'typ': 'JWT'}),
                     segment(claims() if payload is None else payload), 'testSignature'])


def envelope(capability=None, **changes):
    result = {
        **metadata(), 'AccessKeyId': 'ASIATEST000000000001',
        'SecretAccessKey': SECRET, 'SessionToken': SESSION,
        'DatasetToken': token() if capability is None else capability,
    }
    result.update(changes)
    return result


class NotebookAccessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.root.chmod(0o700)
        self.store = storage.Store(self.root / 'storage', owner=os.geteuid())
        self.library = self.root / 'library'
        self.library.mkdir(mode=0o755)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(access, 'LIBRARY', self.library).start()
        mock.patch.object(access.time, 'time', return_value=NOW).start()

    @property
    def access_file(self):
        return self.store.root / 'notebooks' / TASK / 'access.json'

    def test_capability_binds_exact_task_project_instance_resource_and_purpose(self):
        result = access.validate(token(), metadata())
        self.assertEqual(result, {
            'token': token(), 'task_id': TASK, 'project_id': PROJECT, 'expires_at': NOW + 7200,
        })
        for change in [
            {'ga_task': OTHER}, {'ga_project': OTHER}, {'ga_instance': OTHER}, {'ga_resource': OTHER},
            {'purpose': 'stage'}, {'aud': 'other-service'}, {'iss': 'auth'},
            {'sub': '../owner'}, {'sub': 1234}, {'sub': ''}, {'ga_project': '*'},
            {'scopes': {'datasets': ['*']}}, {'gids': [23219]}, {'extra': 'value'},
        ]:
            with self.subTest(fields=list(change)):
                with self.assertRaisesRegex(ValueError, '^invalid notebook access capability$'):
                    access.validate(token(claims(**change)), metadata())

    def test_expiry_may_be_shorter_than_sts_but_never_longer_expired_or_over_two_hours(self):
        self.assertEqual(access.validate(token(claims(exp=NOW + 600)), metadata())['expires_at'], NOW + 600)
        for change in [
            {'exp': NOW + 7201}, {'exp': NOW}, {'exp': NOW - 1}, {'exp': True},
            {'exp': NOW + 0.5}, {'iat': NOW + 1}, {'iat': NOW - 1}, {'iat': False},
        ]:
            with self.subTest(fields=list(change)):
                with self.assertRaises(ValueError):
                    access.validate(token(claims(**change)), metadata())
        missing = claims()
        del missing['iat']
        with self.assertRaises(ValueError):
            access.validate(token(missing), metadata())

    def test_malformed_header_payload_duplicates_and_size_fail_without_token_echo(self):
        duplicate = ('{"ga_task":"' + TASK + '","ga_task":"' + OTHER + '"}').encode()
        cases = [
            '', 'TOKEN', 'a.b.c.d', 'a.b.c\n', 'a.' + 'b' * 8192 + '.c', None,
            token(header={'alg': 'HS256', 'typ': 'JWT'}), token(header={'alg': 'none', 'typ': 'JWT'}),
            token(header={'alg': 'RS256', 'typ': 'JWT', 'kid': 'unexpected'}),
            token(payload=[]), token(payload=duplicate), token(payload=b'\xff'),
        ]
        for value in cases:
            with self.subTest(value_type=type(value).__name__):
                with self.assertRaisesRegex(ValueError, '^invalid notebook access capability$'):
                    access.validate(value, metadata())

    def test_receiver_exposes_only_api_capability_and_preserves_private_credential_permissions(self):
        result = self.store.receive(envelope())
        document = json.loads(self.access_file.read_text())
        self.assertEqual(set(document), access.ACCESS_FIELDS)
        self.assertEqual(document['token'], token())
        self.assertEqual(stat.S_IMODE(self.access_file.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.access_file.parent.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(self.access_file.parent.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.store.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.store.root / 'credentials' / TASK).stat().st_mode), 0o600)
        visible = self.access_file.read_text() + json.dumps(result) + json.dumps(self.store.status())
        for secret in [SECRET, SESSION, 'ASIATEST000000000001', 'AccessKeyId', 'SecretAccessKey', 'SessionToken']:
            self.assertNotIn(secret, visible)
        self.assertEqual(list(self.access_file.parent.iterdir()), [self.access_file])

    def test_duplicate_fields_are_rejected_even_when_their_values_agree(self):
        raw_claims = json.dumps(claims())[:-1] + ',"ga_task":"' + TASK + '"}'
        with self.assertRaises(ValueError):
            access.validate(token(raw_claims.encode()), metadata())
        duplicated_header = b'{"alg":"RS256","typ":"JWT","alg":"RS256"}'
        with self.assertRaises(ValueError):
            access.validate(token(header=duplicated_header), metadata())
        self.store.receive(envelope())
        document = self.access_file.read_text()[:-1] + ',"task_id":"' + TASK + '"}'
        self.access_file.write_text(document)
        with self.assertRaisesRegex(ValueError, 'duplicate notebook access field'):
            access.specifications(self.store, metadata())

    def test_access_rotation_changes_file_inode_preserves_bind_directory_and_revokes(self):
        self.store.receive(envelope())
        file_inode, directory_inode = self.access_file.stat().st_ino, self.access_file.parent.stat().st_ino
        with self.access_file.open() as old_stream:
            renewed = token(claims(iat=NOW - 1, exp=NOW + 600))
            self.store.receive(envelope(renewed))
            self.assertEqual(json.load(old_stream)['token'], token())
        self.assertNotEqual(self.access_file.stat().st_ino, file_inode)
        self.assertEqual(self.access_file.parent.stat().st_ino, directory_inode)
        self.assertEqual(json.loads(self.access_file.read_text())['token'], renewed)
        self.assertEqual(list(self.access_file.parent.iterdir()), [self.access_file])
        self.assertEqual(self.store.sync_active([]), {'revoked': [TASK]})
        self.assertFalse(self.access_file.exists())
        self.assertFalse((self.store.root / 'credentials' / TASK).exists())
        self.assertEqual(access.specifications(self.store, metadata()), [])

    def test_orphaned_notebook_capability_is_revoked_even_without_provider_metadata(self):
        capability = access.validate(token(), metadata())
        access.receive(self.store, metadata(), capability)
        self.assertEqual(self.store.sync_active([]), {'revoked': [TASK]})
        self.assertFalse(self.access_file.exists())

    def test_mounts_are_exactly_two_readonly_binds_and_never_expose_sts_directory(self):
        self.store.receive(envelope())
        mounts = access.specifications(self.store, metadata())
        self.assertEqual(mounts, [
            {'source': str(self.library), 'mountpoint': '/opt/brainlife', 'readonly': True},
            {'source': str(self.access_file.parent), 'mountpoint': '/run/brainlife', 'readonly': True},
        ])
        self.assertNotIn('credentials', json.dumps(mounts))
        self.assertEqual(len(storage.all_specifications(metadata(), self.store)), 5)
        self.library.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'unsafe notebook helper directory'):
            access.specifications(self.store, metadata())

    def test_symlinked_or_writable_helper_library_is_rejected(self):
        self.store.receive(envelope())
        target = self.root / 'other-library'
        target.mkdir()
        self.library.rmdir()
        self.library.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'unsafe notebook helper directory'):
            access.specifications(self.store, metadata())

    def test_invalid_receiver_token_cannot_change_existing_credentials_or_access(self):
        self.store.receive(envelope())
        previous_access = self.access_file.read_bytes()
        credential = self.store.root / 'credentials' / TASK
        previous_credentials = credential.read_bytes()
        with self.assertRaises(ValueError):
            self.store.receive(envelope(token(claims(ga_project=OTHER))))
        self.assertEqual(self.access_file.read_bytes(), previous_access)
        self.assertEqual(credential.read_bytes(), previous_credentials)
        with self.assertRaises(ValueError):
            access.receive(self.store, metadata(), {**access.validate(token(), metadata()), 'SecretAccessKey': SECRET})
        self.assertEqual(self.access_file.read_bytes(), previous_access)

    def test_existing_symlink_hardlink_or_writable_access_file_is_never_replaced(self):
        self.store.receive(envelope())
        self.access_file.chmod(0o666)
        with self.assertRaisesRegex(ValueError, 'unsafe notebook access file'):
            self.store.receive(envelope())
        self.access_file.chmod(0o644)
        hardlink = self.root / 'linked-access'
        os.link(self.access_file, hardlink)
        with self.assertRaisesRegex(ValueError, 'unsafe notebook access file'):
            self.store.receive(envelope())
        hardlink.unlink()
        self.access_file.unlink()
        target = self.root / 'outside'
        target.write_text('unchanged')
        self.access_file.symlink_to(target)
        with self.assertRaises(OSError):
            self.store.receive(envelope())
        self.assertEqual(target.read_text(), 'unchanged')

    def test_near_expiry_or_tampered_stored_access_is_not_mounted(self):
        self.store.receive(envelope(token(claims(exp=NOW + 59))))
        with self.assertRaisesRegex(ValueError, 'must be renewed'):
            access.specifications(self.store, metadata())
        self.access_file.write_text(json.dumps({**access.validate(token(), metadata()), 'project_id': OTHER}))
        with self.assertRaisesRegex(ValueError, 'must be renewed'):
            access.specifications(self.store, metadata())


if __name__ == '__main__':
    unittest.main()
