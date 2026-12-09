"""Test scoped helper requests and the exact mount boundary without sudo/network."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import mount_storage


TASK_ID = "6aeb6b44ec3e8eb8acc81afc"
PROJECT_ID = "688283f46caee47c0483e9ca"
INSTANCE_ID = "6892618f4900537cdf8e5164"


def metadata():
    root = f"/var/lib/brainlife-ga/mounts/{TASK_ID}"
    return {"mounts": [
        {"source": root + "/project", "mountpoint": f"/mnt/s3/archive/{PROJECT_ID}", "readonly": True},
        {"source": root + "/output", "mountpoint": f"/mnt/s3/tasks/{TASK_ID}", "readonly": False},
        {"source": root + "/cmc", "mountpoint": "/mnt/s3/CMC", "readonly": True},
    ]}


class MountStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workdir = Path(self.temp.name) / INSTANCE_ID / TASK_ID
        self.workdir.mkdir(parents=True)
        (self.workdir / "config.json").write_text(json.dumps({"project": {"_id": PROJECT_ID}}))

    def invoke(self, response):
        kwargs = {"side_effect": response} if isinstance(response, Exception) else {"return_value": response}
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"TASK_ID": TASK_ID}), \
                patch.object(mount_storage.Path, "cwd", return_value=self.workdir), \
                patch.object(mount_storage.subprocess, "run", **kwargs), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = mount_storage.main()
        return result, stdout.getvalue(), stderr.getvalue()

    def test_expected_mounts_produce_separate_safe_docker_arguments(self):
        arguments = mount_storage.docker_arguments(metadata(), TASK_ID, PROJECT_ID)
        self.assertEqual(arguments[::2], ["--volume"] * 3)
        self.assertEqual(arguments[1::2], [
            f"/var/lib/brainlife-ga/mounts/{TASK_ID}/project:/mnt/s3/archive/{PROJECT_ID}:ro,rprivate",
            f"/var/lib/brainlife-ga/mounts/{TASK_ID}/output:/mnt/s3/tasks/{TASK_ID}:rw,rprivate",
            f"/var/lib/brainlife-ga/mounts/{TASK_ID}/cmc:/mnt/s3/CMC:ro,rprivate",
        ])

    def test_incomplete_duplicate_or_extra_mounts_fail(self):
        for mounts in ([], metadata()["mounts"][:2], metadata()["mounts"] * 2, [None]):
            with self.subTest(mounts=mounts), self.assertRaises(ValueError):
                mount_storage.docker_arguments({"mounts": mounts}, TASK_ID, PROJECT_ID)

    def test_untrusted_sources_targets_and_permissions_fail(self):
        replacements = [
            ("source", "/etc"),
            ("source", f"/var/lib/brainlife-ga/credentials/{TASK_ID}"),
            ("source", f"/var/lib/brainlife-ga/mounts/{TASK_ID}/project/../output"),
            ("mountpoint", "/notebook"),
            ("mountpoint", "/mnt/s3/archive/other-project"),
            ("mountpoint", f"/mnt/s3/archive/{PROJECT_ID}:rw"),
            ("readonly", False), ("readonly", "true"), ("readonly", 1),
        ]
        for field, value in replacements:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                response = metadata()
                response["mounts"][0][field] = value
                mount_storage.docker_arguments(response, TASK_ID, PROJECT_ID)

    def test_readonly_output_is_not_misrepresented_as_writable(self):
        response = metadata()
        response["mounts"][1]["readonly"] = True
        with self.assertRaises(ValueError):
            mount_storage.docker_arguments(response, TASK_ID, PROJECT_ID)

    def test_prepare_only_passes_identity_and_workdir_to_fixed_helper(self):
        response = subprocess.CompletedProcess([], 0, json.dumps(metadata()), "")
        with patch.dict(os.environ, {"BRAINLIFE_API_JWT": "must-not-pass", "AWS_SECRET_ACCESS_KEY": "secret"}), \
                patch.object(mount_storage.subprocess, "run", return_value=response) as run:
            arguments = mount_storage.prepare(TASK_ID, self.workdir)
        self.assertEqual(len(arguments), 6)
        self.assertEqual(run.call_args.args[0], [
            "sudo", "-n", "/usr/local/sbin/brainlife-ga-mounts", TASK_ID, str(self.workdir.resolve()),
        ])
        self.assertEqual(run.call_args.kwargs["timeout"], 135)
        self.assertNotIn("BRAINLIFE_API_JWT", run.call_args.kwargs["env"])
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", run.call_args.kwargs["env"])

    def test_wrong_directory_or_ids_never_invoke_sudo(self):
        for task_id, directory in [("../escape", self.workdir), (TASK_ID, self.workdir.parent)]:
            with self.subTest(task_id=task_id), patch.object(mount_storage.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    mount_storage.prepare(task_id, directory)
                run.assert_not_called()

    def test_invalid_project_never_invokes_sudo(self):
        (self.workdir / "config.json").write_text('{"project":{"_id":"../../other"}}')
        with patch.object(mount_storage.subprocess, "run") as run, self.assertRaises(ValueError):
            mount_storage.prepare(TASK_ID, self.workdir)
        run.assert_not_called()

    def test_helper_failure_and_timeout_do_not_echo_credentials_or_output(self):
        secret = "sensitive-helper-output"
        failures = [
            subprocess.CompletedProcess([], 1, secret, secret),
            subprocess.CompletedProcess([], 0, secret, secret),
            subprocess.TimeoutExpired("helper", 135, output=secret, stderr=secret),
        ]
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                result, stdout, stderr = self.invoke(failure)
                self.assertEqual(result, 1)
                self.assertEqual(stdout, "")
                self.assertIn("authenticated storage setup failed", stderr)
                self.assertNotIn(secret, stderr)

    def test_exact_helper_failures_produce_specific_safe_reasons(self):
        cases = [
            ("timed out waiting for authorized task credentials", "timed out waiting for task credentials"),
            ("S3 mount could not be established", "could not mount S3 storage"),
            ("S3 mount did not become available", "S3 storage did not become ready"),
            ("S3 mount is not responding; check storage initialization", "S3 storage did not become ready"),
            ("S3 mount disappeared during storage initialization", "S3 storage did not become ready"),
            ("S3 mount did not respond before the storage deadline", "storage setup timed out"),
            ("storage setup timed out", "storage setup timed out"),
            ("storage operation timed out", "storage setup timed out"),
        ]
        for message, reason in cases:
            for ending in ["", "\n"]:
                with self.subTest(message=message, ending=ending):
                    result, stdout, stderr = self.invoke(subprocess.CompletedProcess([], 1, "", message + ending))
                    self.assertEqual(result, 1)
                    self.assertEqual(stdout, "")
                    self.assertEqual(stderr, f"authenticated storage setup failed: {reason}; contact the resource administrator\n")

    def test_known_message_with_extra_content_remains_generic(self):
        secret = "sensitive-session-token"
        for message in mount_storage.HELPER_FAILURES:
            for altered in [secret + message, message + secret, secret + "\n" + message,
                            message + "\n" + secret, " " + message, message + " \n", message + "\n\n"]:
                with self.subTest(message=message, altered=altered):
                    result, stdout, stderr = self.invoke(subprocess.CompletedProcess([], 1, "", altered))
                    self.assertEqual(result, 1)
                    self.assertEqual(stdout, "")
                    self.assertEqual(stderr, "authenticated storage setup failed; contact the resource administrator\n")
            result, stdout, stderr = self.invoke(subprocess.CompletedProcess([], 1, secret, message + "\n"))
            self.assertEqual(result, 1)
            self.assertEqual(stdout, "")
            self.assertEqual(stderr, "authenticated storage setup failed; contact the resource administrator\n")

    def test_captured_timeout_has_safe_timeout_reason(self):
        result, stdout, stderr = self.invoke(subprocess.TimeoutExpired(
            "helper", 135, output="sensitive-session-token", stderr="sensitive-access-key"))
        self.assertEqual(result, 1)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "authenticated storage setup failed: storage setup timed out; contact the resource administrator\n")


if __name__ == "__main__":
    unittest.main()
