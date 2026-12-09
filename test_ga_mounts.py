"""Exercise the privileged storage boundary without real mounts or AWS access."""

import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import ga_mounts as storage


TASK = "6aeb6b44ec3e8eb8acc81afc"
INSTANCE = "6892618f4900537cdf8e5164"
PROJECT = "688283f46caee47c0483e9ca"
OTHER_TASK = "6aeb6b44ec3e8eb8acc81afd"
ACCESS = "ASIATEST000000000001"
SECRET = "dummySecret000000000000000000000000000001"
TOKEN = "dummySession00000000000000000000000000001+/="


def envelope(**changes):
    value = {
        "Version": 1, "AccessKeyId": ACCESS, "SecretAccessKey": SECRET, "SessionToken": TOKEN,
        "Expiration": int(time.time()) + 7200, "TaskId": TASK, "InstanceId": INSTANCE,
        "ResourceId": storage.RESOURCE_ID, "ProjectId": PROJECT, "Region": storage.REGION,
    }
    value.update(changes)
    return value


class FakeMounts:
    def __init__(self):
        self.entries = {}
        self.calls = []
        self.mount_exit = 0
        self.probe_exit = 0
        self.probe_output = "directory\n"
        self.probe_timeout = False
        self.disappear_after_probe = False

    def __call__(self, command, **options):
        self.calls.append((command, options))
        if command[0] == "/usr/bin/findmnt":
            target = command[command.index("--mountpoint") + 1]
            entry = self.entries.get(target)
            return subprocess.CompletedProcess(command, 0 if entry else 1,
                                               json.dumps({"filesystems": [entry]}) if entry else "", "")
        if command[0] == storage.S3FS:
            if self.mount_exit:
                return subprocess.CompletedProcess(command, self.mount_exit, TOKEN, SECRET)
            target, mount_options = command[2], command[4::2]
            self.entries[target] = {
                "target": target, "source": command[1], "fstype": "fuse.s3fs",
                "options": "user_id=0," + ("ro" if "ro" in mount_options else "rw"),
            }
            return subprocess.CompletedProcess(command, 0, "", "")
        if command[0] == "/usr/bin/stat":
            if self.probe_timeout:
                raise subprocess.TimeoutExpired(command, options["timeout"], output=TOKEN, stderr=SECRET)
            if self.disappear_after_probe:
                self.entries.pop(command[-1], None)
            return subprocess.CompletedProcess(command, self.probe_exit, self.probe_output, SECRET)
        raise AssertionError("unexpected command")

    def s3fs_commands(self):
        return [command for command, _ in self.calls if command[0] == storage.S3FS]


class StorageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name).resolve()
        self.directory.chmod(0o700)
        self.store = storage.Store(self.directory / "storage", owner=os.geteuid())
        self.work_root = self.directory / "workdir"
        self.workdir = self.work_root / INSTANCE / TASK
        self.workdir.mkdir(parents=True)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(storage, "WORK_ROOT", self.work_root).start()
        self.fake = FakeMounts()
        self.helper = storage.MountHelper(self.store, self.fake)

    @property
    def credential(self):
        return self.store.root / "credentials" / TASK

    @property
    def metadata(self):
        return self.store.root / "credentials" / (TASK + ".json")

    def receive(self, **changes):
        value = envelope(**changes)
        result = self.store.receive(value)
        return value, result

    def test_receive_writes_secure_provider_format_and_public_metadata(self):
        value, result = self.receive()
        self.assertEqual(self.credential.read_text(), f"{ACCESS}\n{SECRET}\n{TOKEN}\n{value['Expiration']}\n")
        self.assertEqual(stat.S_IMODE(self.credential.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.metadata.stat().st_mode), 0o600)
        public = json.loads(self.metadata.read_text())
        self.assertEqual(set(public), storage.PUBLIC_FIELDS)
        self.assertEqual(result, {"task_id": TASK, "expiration": storage.iso_expiration(value["Expiration"])})
        for secret in [ACCESS, SECRET, TOKEN]:
            self.assertNotIn(secret, json.dumps(public) + json.dumps(result) + json.dumps(self.store.status()))

    def test_receive_accepts_iso_expiration_and_rotates_atomically(self):
        self.receive()
        inode = self.credential.stat().st_ino
        expiration = int(time.time()) + 7500
        self.receive(SessionToken=TOKEN + "updated", Expiration=storage.iso_expiration(expiration))
        self.assertNotEqual(self.credential.stat().st_ino, inode)
        self.assertIn(TOKEN + "updated", self.credential.read_text())
        self.assertEqual(self.store.status(), {TASK: storage.iso_expiration(expiration)})
        self.assertFalse(list(self.credential.parent.glob(".receive-*")))

    def test_rejects_invalid_scope_version_keyfields_and_expiration(self):
        invalid = [
            {"ResourceId": "0" * 24}, {"Region": "us-east-1"}, {"TaskId": "../escape"},
            {"ProjectId": None}, {"InstanceId": "invalid"}, {"Version": True}, {"Version": 2},
            {"AccessKeyId": "AKIA" + ACCESS[4:]}, {"SecretAccessKey": ""},
            {"SessionToken": TOKEN + "\n"}, {"SessionToken": "x" * 12289},
            {"Expiration": True}, {"Expiration": int(time.time()) + 30},
            {"Expiration": int(time.time()) + 10860}, {"Expiration": "tomorrow"}, {"Extra": "bad"},
        ]
        for changes in invalid:
            with self.subTest(fields=list(changes)):
                with self.assertRaises(storage.StorageError):
                    self.store.receive(envelope(**changes))
                self.assertFalse(self.credential.exists())

    def test_existing_scope_cannot_be_rebound_during_renewal(self):
        self.receive()
        previous = self.credential.read_bytes()
        for changes in [{"ProjectId": "0" * 24}, {"InstanceId": "1" * 24}]:
            with self.subTest(changes=changes):
                with self.assertRaises(storage.StorageError):
                    self.receive(**changes)
                self.assertEqual(self.credential.read_bytes(), previous)

    def test_receiver_rejects_existing_symlink_and_unsafe_file(self):
        self.receive()
        target = self.directory / "outside"
        target.write_text("unchanged")
        self.credential.unlink()
        self.credential.symlink_to(target)
        with self.assertRaises((storage.StorageError, OSError)):
            self.receive()
        self.assertEqual(target.read_text(), "unchanged")
        self.credential.unlink()
        self.credential.write_text("unsafe")
        self.credential.chmod(0o644)
        with self.assertRaises(storage.StorageError):
            self.receive()

    def test_receiver_rejects_hardlinks_and_writable_directories(self):
        self.receive()
        link = self.directory / "hardlink"
        os.link(self.credential, link)
        with self.assertRaises(storage.StorageError):
            self.receive()
        link.unlink()
        self.credential.parent.chmod(0o770)
        self.addCleanup(self.credential.parent.chmod, 0o700)
        with self.assertRaises(storage.StorageError):
            self.store.status()

    def test_root_directory_symlink_is_rejected(self):
        actual = self.directory / "actual"
        actual.mkdir(mode=0o700)
        self.store.root.symlink_to(actual, target_is_directory=True)
        with self.assertRaises((storage.StorageError, OSError)):
            self.receive()
        self.assertEqual(list(actual.iterdir()), [])

    def test_status_skips_missing_credentials_and_rejects_wrong_identity(self):
        self.receive()
        self.credential.unlink()
        self.assertEqual(self.store.status(), {})
        value = json.loads(self.metadata.read_text())
        value["TaskId"] = OTHER_TASK
        self.metadata.write_text(json.dumps(value))
        with self.assertRaises(storage.StorageError):
            self.store.status()

    def test_sync_active_removes_only_revoked_credentials_without_touching_mounts(self):
        self.receive()
        self.store.receive(envelope(TaskId=OTHER_TASK))
        with self.store.directory("mounts", TASK) as directory:
            os.mkdir("project", 0o700, dir_fd=directory)
        marker = self.store.root / "mounts" / TASK / "project" / "keep"
        marker.write_text("data remains")
        result = self.store.sync_active([OTHER_TASK])
        self.assertEqual(result, {"revoked": [TASK]})
        self.assertFalse(self.credential.exists())
        self.assertFalse(self.metadata.exists())
        self.assertTrue((self.credential.parent / OTHER_TASK).exists())
        self.assertEqual(marker.read_text(), "data remains")
        self.assertEqual(self.fake.calls, [])

    def test_invalid_sync_list_cannot_revoke(self):
        self.receive()
        for invalid in [None, {}, ["../escape"], [TASK] * 1001]:
            with self.subTest(kind=type(invalid).__name__):
                with self.assertRaises(storage.StorageError):
                    self.store.sync_active(invalid)
                self.assertTrue(self.credential.exists())

    def test_mounts_use_exact_authorized_prefixes_and_scoped_host_credentials(self):
        self.receive()
        result = self.helper.mount(TASK, str(self.workdir))
        commands = self.fake.s3fs_commands()
        self.assertEqual([command[1] for command in commands], [
            f"brainlife:/archive/{PROJECT}", f"brainlife:/tasks/{TASK}", "apex-connects:/CMC",
        ])
        for index, command in enumerate(commands):
            self.assertIn("compat_dir", command)
            self.assertIn("region=us-east-2", command)
            self.assertIn("allow_other", command)
            self.assertIn("uid=1000", command)
            self.assertIn("gid=1000", command)
            self.assertIn("rw" if index == 1 else "ro", command)
            if index < 2:
                self.assertIn(f"credlib={storage.PROVIDER}", command)
                self.assertIn(f"credlib_opts={self.credential}", command)
                self.assertNotIn("public_bucket=1", command)
            else:
                self.assertIn("public_bucket=1", command)
        self.assertEqual(result["mounts"], [
            {"source": str(self.store.root / "mounts" / TASK / "project"), "mountpoint": f"/mnt/s3/archive/{PROJECT}", "readonly": True},
            {"source": str(self.store.root / "mounts" / TASK / "output"), "mountpoint": f"/mnt/s3/tasks/{TASK}", "readonly": False},
            {"source": str(self.store.root / "mounts" / TASK / "cmc"), "mountpoint": "/mnt/s3/CMC", "readonly": True},
        ])
        for value in [ACCESS, SECRET, TOKEN]:
            self.assertNotIn(value, json.dumps(result) + json.dumps(self.fake.calls))
        for _, options in self.fake.calls:
            self.assertLessEqual(options["timeout"], 25)
            self.assertEqual(options["env"], storage.SAFE_ENV)
        probes = [command for command, _ in self.fake.calls if command[0] == "/usr/bin/stat"]
        self.assertEqual(probes, [["/usr/bin/stat", "--format=%F", "--", item["source"]]
                                  for item in result["mounts"]])

    def test_verified_existing_mounts_are_reused(self):
        self.receive()
        self.helper.mount(TASK, str(self.workdir))
        self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(len(self.fake.s3fs_commands()), 3)
        self.assertEqual(sum(command[0] == "/usr/bin/stat" for command, _ in self.fake.calls), 6)

    def test_daemon_startup_failure_is_rejected_after_mount_appears(self):
        self.receive()
        self.fake.probe_exit = 1
        self.fake.probe_output = TOKEN
        with self.assertRaisesRegex(storage.StorageError, "^S3 mount is not responding; check storage initialization$"):
            self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(len(self.fake.s3fs_commands()), 1)

    def test_stale_existing_mount_is_probed_before_inprocess_stat(self):
        self.receive()
        self.helper.mount(TASK, str(self.workdir))
        self.fake.probe_exit = 1
        original_stat = os.stat
        def stat_without_mount_request(path, *arguments, **options):
            if path == "project":
                raise AssertionError("stale FUSE must only be accessed in a bounded child")
            return original_stat(path, *arguments, **options)
        with mock.patch.object(storage.os, "stat", side_effect=stat_without_mount_request):
            with self.assertRaisesRegex(storage.StorageError, "S3 mount is not responding"):
                self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(len(self.fake.s3fs_commands()), 3)

    def test_mount_disappearing_after_directory_probe_is_rejected(self):
        self.receive()
        self.fake.disappear_after_probe = True
        with self.assertRaisesRegex(storage.StorageError, "disappeared during storage initialization"):
            self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(len(self.fake.s3fs_commands()), 1)

    def test_readiness_probe_timeout_is_bounded_and_sanitized(self):
        self.fake.probe_timeout = True
        specification = storage.mount_specifications(envelope(), self.store.root)[0]
        with self.assertRaisesRegex(storage.StorageError, "^S3 mount did not respond before the storage deadline$"):
            self.helper.ready(specification, time.monotonic() + 3)
        self.assertEqual(len(self.fake.calls), 1)
        self.assertLessEqual(self.fake.calls[0][1]["timeout"], 3)

    def test_readiness_probe_must_report_a_directory(self):
        self.receive()
        self.fake.probe_output = "regular file\n"
        with self.assertRaisesRegex(storage.StorageError, "S3 mount is not responding"):
            self.helper.mount(TASK, str(self.workdir))

    def test_foreign_existing_mounts_and_permissions_are_rejected(self):
        self.receive()
        self.helper.mount(TASK, str(self.workdir))
        target = str(self.store.root / "mounts" / TASK / "project")
        original = dict(self.fake.entries[target])
        for changes in [{"source": "another-bucket:/other"}, {"fstype": "tmpfs"},
                        {"options": "rw,user_id=0"}, {"options": "ro,user_id=1000"},
                        {"options": "ro,rw,user_id=0"}]:
            with self.subTest(changes=changes):
                self.fake.entries[target] = {**original, **changes}
                with self.assertRaises(storage.StorageError):
                    self.helper.mount(TASK, str(self.workdir))

    def test_workdir_identity_and_symlinks_are_rejected(self):
        self.receive()
        for wrong in [str(self.workdir) + "/", str(self.workdir.parent / OTHER_TASK), "/tmp/anything"]:
            with self.subTest(path=wrong):
                with self.assertRaises(storage.StorageError):
                    self.helper.mount(TASK, wrong)
        actual = self.workdir.with_name("real")
        self.workdir.rename(actual)
        self.workdir.symlink_to(actual, target_is_directory=True)
        with self.assertRaises(storage.StorageError):
            self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(self.fake.s3fs_commands(), [])

    def test_mountpoint_symlink_or_existing_contents_are_rejected(self):
        self.receive()
        with self.store.directory("mounts", TASK):
            pass
        source = self.store.root / "mounts" / TASK / "project"
        source.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(storage.StorageError):
            self.helper.mount(TASK, str(self.workdir))
        source.unlink()
        source.mkdir(mode=0o700)
        (source / "existing").write_text("must not hide this")
        with self.assertRaises(storage.StorageError):
            self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(self.fake.s3fs_commands(), [])

    def test_missing_credentials_wait_is_bounded(self):
        tick = [0]
        def sleep(seconds):
            tick[0] += 60
        with mock.patch.object(storage.time, "monotonic", side_effect=lambda: tick[0]), mock.patch.object(storage.time, "sleep", side_effect=sleep):
            with self.assertRaisesRegex(storage.StorageError, "timed out waiting"):
                self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(tick[0], 120)
        self.assertEqual(self.fake.calls, [])

    def test_credential_and_metadata_generation_mismatch_is_rejected(self):
        self.receive()
        lines = self.credential.read_text().splitlines()
        lines[3] = str(int(lines[3]) + 30)
        self.credential.write_text("\n".join(lines) + "\n")
        with self.assertRaisesRegex(storage.StorageError, "disagree"):
            self.helper.mount(TASK, str(self.workdir))
        self.assertEqual(self.fake.calls, [])

    def test_command_timeout_does_not_expose_captured_output(self):
        runner = mock.Mock(side_effect=subprocess.TimeoutExpired(["command"], 25, output=TOKEN, stderr=SECRET))
        helper = storage.MountHelper(self.store, runner)
        with self.assertRaisesRegex(storage.StorageError, "^storage operation timed out$"):
            helper.run(["command"], time.monotonic() + 120)

    def test_cli_sanitizes_subprocess_errors(self):
        self.receive()
        self.fake.mount_exit = 1
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(storage.os, "geteuid", return_value=0), mock.patch.object(storage, "Store", return_value=self.store), \
                mock.patch.object(storage, "MountHelper", return_value=self.helper), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = storage.main(["mount", TASK, str(self.workdir)], io.BytesIO())
        self.assertEqual(result, 1)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "S3 mount could not be established\n")
        self.assertNotIn(TOKEN, errors.getvalue())
        self.assertNotIn(SECRET, errors.getvalue())

    def test_brlife_cannot_receive_revoke_or_read_credential_status(self):
        for command in ["receive", "status", "sync-active"]:
            with self.subTest(command=command):
                output, errors = io.StringIO(), io.StringIO()
                with mock.patch.object(storage.os, "geteuid", return_value=0), \
                        mock.patch.dict(os.environ, {"SUDO_USER": "brlife"}), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    result = storage.main([command], io.BytesIO(b"[]"))
                self.assertEqual(result, 1)
                self.assertEqual(output.getvalue(), "")
                self.assertIn("requires an administrator", errors.getvalue())
                self.assertFalse(self.store.root.exists())

    def test_nonroot_cli_is_denied(self):
        errors = io.StringIO()
        with mock.patch.object(storage.os, "geteuid", return_value=1000), contextlib.redirect_stderr(errors):
            self.assertEqual(storage.main(["status"], io.BytesIO()), 1)
        self.assertEqual(errors.getvalue(), "administrator access is required\n")

    def test_bounded_input_rejects_oversize_or_malformed_json(self):
        for value in [b"x" * (storage.MAX_INPUT + 1), b"{", b"\xff"]:
            with self.subTest(length=len(value)):
                with self.assertRaises(storage.StorageError):
                    storage.bounded_json(io.BytesIO(value))


if __name__ == "__main__":
    unittest.main()
