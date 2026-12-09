"""Exercise detached startup, storage failure, and cancellation without Docker."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SOURCE = Path(__file__).parent
TASK_ID = "6aeb6b44ec3e8eb8acc81afc"
PROJECT_ID = "688283f46caee47c0483e9ca"


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.env = {**os.environ, "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
                    "TASK_ID": TASK_ID, "BRAINLIFE_SCOPED_S3": "1", "BRAINLIFE_API_URL": "",
                    "MOCK_STORAGE_FAILURE": "", "MOCK_CANCEL_STORAGE": "", "MOCK_STALE_STORAGE": "",
                    "MOCK_DOCKER_FAILURE": "", "MOCK_CANCEL_DOCKER": ""}
        self.write("config.json", json.dumps({"group": 23219, "container": "brainlife/ga-python:test",
                                             "project": {"_id": PROJECT_ID}}))
        self.write("container.json", '{"port":40953,"token":"not-for-logs"}')
        self.write("startup.generation", "generation-one\n")
        self.write("startup.pending", "preparing notebook startup\n")
        self.write("mount_storage.py", '''import os, sys
from pathlib import Path
if os.environ.get("MOCK_STORAGE_FAILURE"):
    print("storage unavailable", file=sys.stderr)
    sys.exit(1)
if os.environ.get("MOCK_CANCEL_STORAGE"): Path("startup.cancelled").touch()
if os.environ.get("MOCK_STALE_STORAGE"): Path("startup.generation").write_text("next-generation\\n")
print("--volume")
print("/var/lib/brainlife-ga/mounts/task/project:/mnt/s3/archive/project:ro,rprivate")
print("--volume")
print("/var/lib/brainlife-ga/mounts/task/output:/mnt/s3/tasks/task:rw,rprivate")
''')
        self.mock("docker", '''import json, os, sys
from pathlib import Path
with open("docker.calls", "a") as stream: stream.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1] == "inspect":
    if os.environ.get("MOCK_STALE_INSPECT"): Path("startup.generation").write_text("next-generation\\n")
    print("previous-container-id")
if sys.argv[1] == "run":
    if os.environ.get("MOCK_CANCEL_DOCKER"): Path("startup.cancelled").touch()
    if os.environ.get("MOCK_DOCKER_FAILURE"): sys.exit(1)
    print("new-container-id")
''')
        self.mock("fusermount", "")

    def write(self, name, content):
        path = self.directory / name
        path.write_text(content)
        return path

    def mock(self, name, content):
        path = self.bin / name
        path.write_text("#!" + sys.executable + "\n" + content)
        path.chmod(0o755)

    def run_script(self, name, *arguments):
        return subprocess.run(["bash", str(SOURCE / name), *arguments], cwd=self.directory,
                              env=self.env, capture_output=True, text=True, timeout=10)

    def calls(self):
        path = self.directory / "docker.calls"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_scoped_mounts_are_passed_as_arguments_before_container_starts(self):
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertEqual([call[0] for call in calls], ["inspect", "rm", "run"])
        self.assertEqual(calls[1], ["rm", "-f", "previous-container-id"])
        run = calls[-1]
        self.assertIn("/var/lib/brainlife-ga/mounts/task/output:/mnt/s3/tasks/task:rw,rprivate", run)
        self.assertIn("PROJECT_ID=" + PROJECT_ID, run)
        self.assertIn("40953:8080", run)
        self.assertEqual(run[-1], "brainlife/ga-python:test")
        self.assertNotIn("not-for-logs", result.stdout + result.stderr + json.dumps(calls))
        self.assertEqual((self.directory / "container.id").read_text().strip(), "new-container-id")
        self.assertFalse((self.directory / "startup.pending").exists())
        self.assertFalse((self.directory / "startup.failed").exists())

    def test_scoped_failure_never_launches_or_falls_back_anonymously(self):
        self.env["MOCK_STORAGE_FAILURE"] = "1"
        self.env["BRAINLIFE_API_URL"] = "https://must-not-be-used.invalid"
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertTrue((self.directory / "startup.failed").exists())
        self.assertFalse((self.directory / "startup.pending").exists())

    def test_unconfigured_legacy_resource_still_starts_without_scoped_helper(self):
        self.env["BRAINLIFE_SCOPED_S3"] = ""
        self.env["MOCK_STORAGE_FAILURE"] = "1"
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[-1][0], "run")

    def test_scoped_resource_keeps_dandi_but_ignores_bootstrap_s3(self):
        self.env["BRAINLIFE_API_URL"] = "https://example.invalid"
        mounts = {"mounts": [
            {"type": "s3", "mountpoint": "/should-not-be-created", "bucket": "untrusted", "readonly": False},
            {"type": "dandi", "mountpoint": "/mnt/dandi/000003/draft", "dandiset": "000003", "readonly": True},
        ]}
        fetch = self.write("fetch_bootstrap.sh", "#!" + sys.executable + "\nprint(" + repr(json.dumps(mounts)) + ")\n")
        fetch.chmod(0o755)
        self.mock("mkdir", '''import json, sys
from pathlib import Path
Path("mkdir.calls").write_text(json.dumps(sys.argv[1:]))
''')
        self.mock("mountpoint", "")
        self.mock("s3fs", 'raise SystemExit("anonymous S3 must not run")\n')
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertEqual(result.returncode, 0, result.stderr)
        run = self.calls()[-1]
        self.assertIn("/mnt/dandi/000003/draft:/mnt/dandi/000003/draft:ro,shared", run)
        self.assertNotIn("/should-not-be-created", json.dumps(run))
        self.assertEqual(json.loads((self.directory / "mkdir.calls").read_text()), ["-p", "/mnt/dandi/000003/draft"])

    def test_cancellation_while_waiting_for_storage_prevents_launch(self):
        self.env["MOCK_CANCEL_STORAGE"] = "1"
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.directory / "startup.failed").exists())
        self.assertFalse((self.directory / "startup.pending").exists())

    def test_superseded_worker_cannot_clear_new_startup_state_or_launch(self):
        self.env["MOCK_STALE_STORAGE"] = "1"
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertTrue((self.directory / "startup.pending").exists())

    def test_docker_failure_records_terminal_startup_error(self):
        self.env["MOCK_DOCKER_FAILURE"] = "1"
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.directory / "startup.failed").exists())
        self.assertFalse((self.directory / "startup.pending").exists())
        self.assertFalse((self.directory / "container.id").exists())

    def test_superseded_worker_never_removes_container_observed_after_new_startup(self):
        self.env["MOCK_STALE_INSPECT"] = "1"
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertEqual(result.returncode, 0)
        self.assertEqual([call[0] for call in self.calls()], ["inspect"])

    def test_stop_during_docker_creation_stops_new_container_after_creation(self):
        self.env["MOCK_CANCEL_DOCKER"] = "1"
        result = self.run_script("launch_container.sh", "generation-one")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.calls()[-2:], [["stop", "new-container-id"], ["rm", "new-container-id"]])
        self.assertFalse((self.directory / "container.id").exists())

    def test_stop_of_pending_startup_is_successful_without_a_container_id(self):
        result = self.run_script("stop.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.directory / "startup.cancelled").exists())
        self.assertEqual(self.calls(), [])

    def test_stop_existing_container_preserves_stop_and_remove(self):
        self.write("container.id", "existing-container\n")
        result = self.run_script("stop.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [["stop", "existing-container"], ["rm", "existing-container"]])

    def test_start_hook_returns_while_worker_is_pending(self):
        (self.directory / "notebook").mkdir()
        finder = self.write("find_open_port.py", "#!" + sys.executable + "\nprint(40953)\n")
        finder.chmod(0o755)
        self.mock("openssl", 'print("not-for-logs")\n')
        self.write("launch_container.sh", '''#!/bin/bash
for attempt in $(seq 1 100); do
    [ -e worker.release ] && exit 0
    sleep 0.05
done
''')
        try:
            result = subprocess.run(["bash", "-x", str(SOURCE / "start.sh")], cwd=self.directory,
                                    env=self.env, capture_output=True, text=True, timeout=2)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((self.directory / "startup.pending").exists())
            self.assertNotIn("not-for-logs", result.stdout + result.stderr)
        finally:
            (self.directory / "worker.release").touch()


if __name__ == "__main__":
    if not shutil.which("jq"):
        raise SystemExit("jq is required to run launcher tests")
    unittest.main()
