"""Test live-attachment decisions with fake Docker/kernel operations."""

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import attach_mounts as attachment
import ga_mounts as storage


TASK = "6aeb6b44ec3e8eb8acc81afc"
PROJECT = "688283f46caee47c0483e9ca"
INSTANCE = "6892618f4900537cdf8e5164"
IDENTIFIER = "a" * 64


def container(**changes):
    value = {"Id": IDENTIFIER, "Name": "23219." + TASK, "Image": "brainlife/ga-python:test",
             "Pid": 12345, "Running": True, "Mounts": []}
    value.update(changes)
    return value


def info(device=11, inode=1, owner=0, mode=0o755):
    return SimpleNamespace(st_dev=device, st_ino=inode, st_uid=owner, st_mode=stat.S_IFDIR | mode)


class ContainerTests(unittest.TestCase):
    def test_only_exact_running_notebook_identity_is_accepted(self):
        result = attachment.container_details(container(Name="/23219." + TASK), TASK)
        self.assertEqual(result["id"], IDENTIFIER)
        self.assertEqual(result["pid"], 12345)
        for changes in [
            {"Name": "23219." + TASK + ".other"}, {"Name": "prefix23219." + TASK},
            {"Name": "23219." + "b" * 24}, {"Image": "ubuntu:latest"},
            {"Running": False}, {"Running": "true"}, {"Pid": True}, {"Pid": 0},
            {"Id": "--other"}, {"Mounts": {}},
        ]:
            with self.subTest(changes=changes), self.assertRaises(attachment.AttachmentError):
                attachment.container_details(container(**changes), TASK)

    def test_docker_listing_only_recognizes_exact_task_names(self):
        response = subprocess.CompletedProcess([], 0, "\n".join([
            IDENTIFIER + " 23219." + TASK,
            "b" * 64 + " unrelated",
            "c" * 64 + " prefix23219." + TASK,
        ]), "")
        runner = mock.Mock(return_value=response)
        self.assertEqual(attachment.Docker(runner).running(), {TASK: IDENTIFIER})
        self.assertEqual(runner.call_args.kwargs["env"], storage.SAFE_ENV)
        self.assertEqual(runner.call_args.kwargs["timeout"], 10)

    def test_multiple_containers_for_one_task_are_not_chosen_arbitrarily(self):
        response = subprocess.CompletedProcess([], 0,
            IDENTIFIER + " 1." + TASK + "\n" + "b" * 64 + " 2." + TASK, "")
        with self.assertRaises(attachment.AttachmentError):
            attachment.Docker(mock.Mock(return_value=response)).running()

    def test_inspection_requests_only_required_fields_not_environment(self):
        response = subprocess.CompletedProcess([], 0, json.dumps(container()), "")
        runner = mock.Mock(return_value=response)
        attachment.Docker(runner).inspect(IDENTIFIER, TASK)
        arguments = runner.call_args.args[0]
        self.assertIn("--format", arguments)
        self.assertIn(".State.Pid", attachment.INSPECT)
        self.assertNotIn(".Config.Env", attachment.INSPECT)


class AttachmentDecisions(unittest.TestCase):
    def setUp(self):
        self.spec = {"source": f"/var/lib/brainlife-ga/mounts/{TASK}/project",
                     "mountpoint": f"/mnt/s3/archive/{PROJECT}", "readonly": True}
        self.source = info(device=15)

    def decide(self, destination=None, mounted=False, readonly=False, docker_mount=None, empty=True):
        return attachment.attachment_action(self.spec, self.source, destination or info(),
                                            mounted, readonly, docker_mount, empty)

    def test_exact_same_filesystem_root_and_mode_are_skipped(self):
        self.assertEqual(self.decide(info(device=15), mounted=True, readonly=True), "skip")

    def test_same_device_but_different_directory_is_not_assumed_correct(self):
        with self.assertRaises(attachment.AttachmentError):
            self.decide(info(device=15, inode=2), mounted=True, readonly=True)

    def test_correct_source_with_wrong_readonly_mode_is_repaired(self):
        self.assertEqual(self.decide(info(device=15), mounted=True, readonly=False), "replace")

    def test_stale_docker_bind_can_be_replaced_only_for_exact_managed_source(self):
        mount = {"Type": "bind", "Source": self.spec["source"], "Destination": self.spec["mountpoint"]}
        self.assertEqual(self.decide(mounted=True, docker_mount=mount, empty=False), "replace")
        for changes in [{"Source": "/mnt/s3/old"}, {"Type": "volume"}, {"Destination": "/input"}]:
            with self.subTest(changes=changes), self.assertRaises(attachment.AttachmentError):
                self.decide(mounted=True, docker_mount={**mount, **changes}, empty=False)

    def test_unknown_mount_and_nonempty_or_unowned_directory_are_preserved(self):
        for options in [{"mounted": True}, {"empty": False},
                        {"destination": info(owner=1000)}, {"destination": info(mode=0o777)}]:
            with self.subTest(options=options), self.assertRaises(attachment.AttachmentError):
                self.decide(**options)

    def test_empty_root_owned_directory_is_eligible(self):
        self.assertEqual(self.decide(), "attach")

    def test_parent_directory_checks_reject_writable_and_nonroot_parents(self):
        for properties in [info(owner=1000), info(mode=0o775)]:
            with mock.patch.object(attachment.os, "fstat", return_value=properties), \
                    self.assertRaises(attachment.AttachmentError):
                attachment.checked_directory(7)

    def test_destination_traversal_rejects_symlink_inside_container(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "mnt").mkdir()
            (root / "elsewhere").mkdir()
            (root / "mnt" / "s3").symlink_to(root / "elsewhere", target_is_directory=True)
            pinned = attachment.PinnedContainer({})
            pinned.root = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            pinned.descriptors.append(pinned.root)
            try:
                with mock.patch.object(attachment.os, "O_PATH", os.O_RDONLY, create=True), \
                        mock.patch.object(attachment, "checked_directory"), self.assertRaises(OSError):
                    pinned.destination(self.spec["mountpoint"])
            finally:
                pinned.__exit__(None, None, None)


class KernelPlanTests(unittest.TestCase):
    def test_attachment_child_dies_if_parent_exits(self):
        kernel = attachment.LinuxMounts.__new__(attachment.LinuxMounts)
        kernel.library = mock.Mock()
        kernel.library.prctl.return_value = 0
        with mock.patch.object(attachment.os, "getppid", return_value=123):
            kernel.die_with_parent(123)
        kernel.library.prctl.assert_called_once_with(1, signal.SIGKILL, 0, 0, 0)
        with mock.patch.object(attachment.os, "getppid", return_value=1), \
                self.assertRaises(attachment.AttachmentError):
            kernel.die_with_parent(123)

    def test_parent_death_protection_failure_prevents_attachment(self):
        kernel = attachment.LinuxMounts.__new__(attachment.LinuxMounts)
        kernel.library = mock.Mock()
        kernel.library.prctl.return_value = -1
        with self.assertRaises(OSError):
            kernel.die_with_parent(123)

    def test_completed_child_is_reaped_without_signalling(self):
        with mock.patch.object(attachment.os, "waitpid", side_effect=[(0, 0), (987, 256)]) as wait, \
                mock.patch.object(attachment.os, "kill") as kill, mock.patch.object(attachment.time, "sleep"):
            self.assertEqual(attachment.wait_for_child(987), 256)
        self.assertEqual(wait.call_args_list, [mock.call(987, os.WNOHANG), mock.call(987, os.WNOHANG)])
        kill.assert_not_called()

    def test_timed_out_child_is_killed_and_reaped(self):
        with mock.patch.object(attachment.os, "waitpid", side_effect=[(0, 0), (987, 9)]), \
                mock.patch.object(attachment.os, "kill") as kill, \
                mock.patch.object(attachment.time, "monotonic", side_effect=[0, 16, 16, 16]), \
                self.assertRaisesRegex(attachment.AttachmentError, "timed out"):
            attachment.wait_for_child(987)
        kill.assert_called_once_with(987, signal.SIGKILL)

    def test_uninterruptible_child_does_not_block_parent_forever(self):
        with mock.patch.object(attachment.os, "waitpid", return_value=(0, 0)) as wait, \
                mock.patch.object(attachment.os, "kill") as kill, \
                mock.patch.object(attachment.time, "monotonic", side_effect=[0, 16, 16, 19]), \
                self.assertRaisesRegex(attachment.AttachmentError, "timed out"):
            attachment.wait_for_child(987)
        kill.assert_called_once_with(987, signal.SIGKILL)
        wait.assert_called_once_with(987, os.WNOHANG)

    def test_clones_are_private_prepared_before_namespace_entry_and_only_child_attaches(self):
        kernel = mock.Mock()
        kernel.clone.side_effect = [80, 81]
        plans = [{"source": 10, "destination": 20, "readonly": True, "action": "attach"},
                 {"source": 11, "destination": 21, "readonly": False, "action": "replace"},
                 {"source": 12, "destination": 22, "readonly": True, "action": "skip"}]
        with mock.patch.object(attachment.os, "close") as close:
            self.assertEqual(attachment.execute_plan(30, plans, kernel), 2)
        self.assertEqual(kernel.mock_calls, [mock.call.clone(10, True), mock.call.clone(11, False),
                                            mock.call.enter(30), mock.call.attach(80, 20), mock.call.attach(81, 21)])
        self.assertEqual(close.call_args_list, [mock.call(80), mock.call(81)])

    def test_clone_failure_never_enters_target_namespace(self):
        kernel = mock.Mock()
        kernel.clone.side_effect = OSError("not available")
        with self.assertRaises(OSError):
            attachment.execute_plan(30, [{"source": 10, "destination": 20, "readonly": True,
                                          "action": "attach"}], kernel)
        kernel.enter.assert_not_called()
        kernel.attach.assert_not_called()

    def test_parent_only_waits_and_does_not_run_mount_syscalls(self):
        plans = [{"action": "attach"}]
        with mock.patch.object(attachment.os, "fork", return_value=987), \
                mock.patch.object(attachment.os, "waitpid", return_value=(987, 0)), \
                mock.patch.object(attachment, "LinuxMounts") as kernel:
            self.assertEqual(attachment.attach_in_child(30, plans), 1)
        kernel.assert_not_called()


class AuthorizedAttachmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.store = storage.Store(self.root / "storage", owner=os.geteuid())
        self.envelope = {"Version": 1, "TaskId": TASK, "InstanceId": INSTANCE, "ProjectId": PROJECT,
                         "ResourceId": storage.RESOURCE_ID, "Region": storage.REGION,
                         "Expiration": int(time.time()) + 7200,
                         "AccessKeyId": "ASIATEST000000000001", "SecretAccessKey": "dummySecret000000000000000000001",
                         "SessionToken": "dummySession00000000000000000000001+/="}
        self.store.receive(self.envelope)
        metadata = attachment.authorized_metadata(self.store, TASK)
        self.mounts = {"mounts": [{key: value[key] for key in ("source", "mountpoint", "readonly")}
                                  for value in storage.mount_specifications(metadata, self.store.root)]}
        self.helper = mock.Mock()
        self.helper.mount.return_value = self.mounts
        self.docker = mock.Mock()
        self.docker.running.return_value = {TASK: IDENTIFIER}
        self.docker.inspect.return_value = attachment.container_details(container(), TASK)
        self.pinned = mock.Mock(namespace=30)
        self.pinned.plan.return_value = [{"action": "attach"}] * 3
        self.pin = mock.Mock(return_value=contextlib.nullcontext(self.pinned))
        self.attach = mock.Mock(return_value=3)
        self.manager = attachment.Attacher(self.store, self.helper, self.docker, self.pin, self.attach)

    def test_attaches_authorized_running_task_with_canonical_workdir(self):
        result = self.manager.task(TASK)
        self.assertEqual(result, {"task_id": TASK, "status": "attached", "attached": 3})
        self.helper.mount.assert_called_once_with(TASK, str(storage.WORK_ROOT / INSTANCE / TASK))
        self.attach.assert_called_once_with(30, self.pinned.plan.return_value)

    def test_no_running_container_does_not_prepare_mounts(self):
        self.docker.running.return_value = {}
        self.assertEqual(self.manager.task(TASK)["status"], "not-running")
        self.helper.mount.assert_not_called()

    def test_revocation_during_preparation_prevents_attachment(self):
        def prepare(*_):
            self.store.sync_active([])
            return self.mounts
        self.helper.mount.side_effect = prepare
        with self.assertRaises((FileNotFoundError, attachment.AttachmentError)):
            self.manager.task(TASK)
        self.pin.assert_not_called()
        self.attach.assert_not_called()

    def test_wrong_helper_mount_does_not_enter_container_namespace(self):
        self.helper.mount.return_value = copy.deepcopy(self.mounts)
        self.helper.mount.return_value["mounts"][0]["source"] = "/etc"
        with self.assertRaises(attachment.AttachmentError):
            self.manager.task(TASK)
        self.pin.assert_not_called()

    def test_container_restart_during_preparation_does_not_attach_to_stale_namespace(self):
        initial = attachment.container_details(container(), TASK)
        self.docker.inspect.side_effect = [initial, initial, {**initial, "pid": 67890}]
        with self.assertRaises(attachment.AttachmentError):
            self.manager.task(TASK)
        self.attach.assert_not_called()

    def test_all_mode_ignores_expired_missing_and_revoked_credentials(self):
        self.assertEqual(attachment.eligible_tasks(self.store), [TASK])
        with mock.patch.object(attachment.time, "time", return_value=self.envelope["Expiration"] + 1):
            self.assertEqual(attachment.eligible_tasks(self.store), [])
        self.store.sync_active([])
        self.assertEqual(attachment.eligible_tasks(self.store), [])

    def test_cli_errors_do_not_print_underlying_diagnostics_or_credentials(self):
        self.helper.mount.side_effect = storage.StorageError("must-not-appear")
        output, error = io.StringIO(), io.StringIO()
        with mock.patch.object(attachment.os, "geteuid", return_value=0), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            result = attachment.main([TASK], self.manager)
        self.assertEqual(result, 1)
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn("must-not-appear", error.getvalue())


@unittest.skipUnless(os.environ.get("BRAINLIFE_TEST_MOUNT_NAMESPACE") == "1" and sys.platform == "linux"
                     and os.geteuid() == 0, "explicit root-only isolated namespace integration test")
class IsolatedKernelIntegration(unittest.TestCase):
    def test_readonly_mount_crosses_namespaces_without_changing_parent(self):
        # Opt-in only: the complete test first enters its own private mount
        # namespace. It never inspects or modifies a real notebook or host mount.
        program = r'''
import ctypes, errno, os, subprocess, tempfile
from pathlib import Path
import attach_mounts

with tempfile.TemporaryDirectory(prefix="ga-attach-test-") as directory:
    root = Path(directory)
    source, target = root / "source", root / "target"
    source.mkdir(); target.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", str(source)], check=True)
    (source / "probe").write_text("isolated-test")
    ready_read, ready_write = os.pipe()
    done_read, done_write = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(ready_read); os.close(done_write)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.unshare(0x00020000) != 0: os._exit(2)
        subprocess.run(["mount", "--make-rprivate", "/"], check=True)
        os.write(ready_write, b"ready")
        os.close(ready_write)
        os.read(done_read, 1)
        os._exit(0)
    os.close(ready_write); os.close(done_read)
    descriptors = []
    try:
        assert os.read(ready_read, 5) == b"ready"
        before = os.stat("/proc/self/ns/mnt").st_ino
        namespace = os.open(f"/proc/{child}/ns/mnt", os.O_RDONLY)
        source_fd = os.open(source, os.O_PATH | os.O_DIRECTORY)
        target_fd = os.open(f"/proc/{child}/root{target}", os.O_PATH | os.O_DIRECTORY)
        descriptors.extend([namespace, source_fd, target_fd])
        plans = [{"source":source_fd,"destination":target_fd,"readonly":True,"action":"attach"}]
        assert attach_mounts.attach_in_child(namespace, plans) == 1
        assert os.stat("/proc/self/ns/mnt").st_ino == before
        assert list(target.iterdir()) == []
        visible = Path(f"/proc/{child}/root{target}")
        assert (visible / "probe").read_text() == "isolated-test"
        try:
            (visible / "forbidden-write").write_text("must-fail")
        except OSError as error:
            assert error.errno == errno.EROFS
        else:
            raise AssertionError("input mount was writable")
    finally:
        for descriptor in descriptors: os.close(descriptor)
        os.close(ready_read)
        try:
            os.write(done_write, b"x")
        except BrokenPipeError:
            pass
        os.close(done_write)
        os.waitpid(child, 0)
        subprocess.run(["umount", str(source)], check=True)
'''
        result = subprocess.run(["unshare", "--mount", "--propagation", "private", sys.executable, "-c", program],
                                cwd=Path(__file__).parent, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
