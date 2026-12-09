"""Exercise the status hook with real metadata parsing and mocked network/Docker calls."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("status.sh")


class StatusTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.environment = {
            **os.environ,
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "BRAINLIFE_API_URL": "https://brainlife.io/api/amaretti",
            "URL_PREFIX": "ipython",
            "MOCK_DOCKER_DATA": json.dumps([{"State": {"Running": True}}]),
            "MOCK_DOCKER_EXIT": "0",
            "MOCK_CURL_EXIT": "0",
        }
        (self.root / "container.id").write_text("container-123\n")
        self.metadata({"port": 40953, "token": "must-not-appear", "prefix": "ipython"})
        self.mock("docker", """
import os
import sys
print(os.environ["MOCK_DOCKER_DATA"])
sys.exit(int(os.environ["MOCK_DOCKER_EXIT"]))
""")
        self.mock("curl", """
import json
import os
import sys
from pathlib import Path
Path("curl-args.json").write_text(json.dumps(sys.argv[1:]))
if "--output" not in sys.argv or sys.argv[sys.argv.index("--output") + 1] != "/dev/null":
    print("notebook HTML must not become a status message")
sys.exit(int(os.environ["MOCK_CURL_EXIT"]))
""")

    def mock(self, name, body):
        path = self.bin / name
        path.write_text("#!" + sys.executable + "\n" + body)
        path.chmod(0o755)

    def metadata(self, metadata):
        (self.root / "container.json").write_text(json.dumps(metadata))

    def run_status(self):
        return subprocess.run(
            ["bash", str(SCRIPT)], cwd=self.root, env=self.environment,
            text=True, capture_output=True, timeout=10,
        )

    def curl_arguments(self):
        return json.loads((self.root / "curl-args.json").read_text())

    def test_path_prefix_checks_public_proxy_without_emitting_html_or_token(self):
        result = self.run_status()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "running\n")
        arguments = self.curl_arguments()
        self.assertEqual(arguments[-1], "https://brainlife.io/ipython/40953/")
        self.assertEqual(arguments[arguments.index("--output") + 1], "/dev/null")
        self.assertEqual(arguments[arguments.index("--max-time") + 1], "5")
        self.assertEqual(arguments[arguments.index("--connect-timeout") + 1], "2")
        self.assertNotIn("must-not-appear", " ".join(arguments) + result.stdout + result.stderr)

    def test_metadata_prefix_and_api_origin_are_used(self):
        self.environment["BRAINLIFE_API_URL"] = "https://test.brainlife.io:8443/api/amaretti/"
        self.environment["URL_PREFIX"] = "ignored"
        self.metadata({"port": 40953, "prefix": "/notebooks/"})
        result = self.run_status()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.curl_arguments()[-1], "https://test.brainlife.io:8443/notebooks/40953/")

    def test_full_url_prefix_retains_its_origin(self):
        self.metadata({"port": 40953, "prefix": "https://notebooks.example.org/ipython/"})
        result = self.run_status()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.curl_arguments()[-1], "https://notebooks.example.org/ipython/40953/")

    def test_root_prefix_does_not_add_duplicate_slashes(self):
        self.metadata({"port": 40953, "prefix": "/"})
        result = self.run_status()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.curl_arguments()[-1], "https://brainlife.io/40953/")

    def test_missing_prefix_uses_environment_then_default(self):
        self.metadata({"port": 40953})
        for value, expected in [("analysis", "analysis"), ("", "ipython")]:
            with self.subTest(prefix=value):
                self.environment["URL_PREFIX"] = value
                self.environment["BRAINLIFE_API_URL"] = ""
                result = self.run_status()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.curl_arguments()[-1], f"https://brainlife.io/{expected}/40953/")

    def test_stopped_container_is_failed_even_when_inspect_succeeds(self):
        self.environment["MOCK_DOCKER_DATA"] = json.dumps([{"State": {"Running": False}}])
        result = self.run_status()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "not running (container stopped)\n")
        self.assertFalse((self.root / "curl-args.json").exists())

    def test_missing_container_is_failed(self):
        self.environment["MOCK_DOCKER_EXIT"] = "1"
        result = self.run_status()
        self.assertEqual(result.returncode, 2)
        self.assertIn("container unavailable", result.stdout)
        self.assertFalse((self.root / "curl-args.json").exists())

    def test_invalid_inspection_is_retryable(self):
        self.environment["MOCK_DOCKER_DATA"] = "[]"
        result = self.run_status()
        self.assertEqual(result.returncode, 3)
        self.assertIn("unable to determine container state", result.stdout)

    def test_proxy_failure_retains_running_state_and_reports_readiness(self):
        for exit_code in [7, 22, 28]:
            with self.subTest(curl_exit=exit_code):
                self.environment["MOCK_CURL_EXIT"] = str(exit_code)
                result = self.run_status()
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "waiting for notebook proxy to respond\n")

    def test_invalid_metadata_does_not_make_network_request(self):
        for metadata in [
            {}, {"port": 0}, {"port": 65536}, {"port": True}, {"port": "40953"},
            {"port": 40953, "prefix": 123},
            {"port": 40953, "prefix": "https://host/ipython?token=secret"},
            {"port": 40953, "prefix": "https://user:secret@host/ipython"},
            {"port": 40953, "prefix": "ipython?token=secret"},
        ]:
            with self.subTest(metadata=metadata):
                self.metadata(metadata)
                result = self.run_status()
                self.assertEqual(result.returncode, 3)
                self.assertEqual(result.stdout, "invalid notebook connection metadata\n")
                self.assertFalse((self.root / "curl-args.json").exists())
                self.assertNotIn("secret", result.stdout + result.stderr)

    def test_malformed_json_is_retryable(self):
        (self.root / "container.json").write_text("{")
        result = self.run_status()
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, "invalid notebook connection metadata\n")

    def test_storage_preparation_is_reported_before_inspecting_old_container(self):
        (self.root / "startup.pending").write_text("preparing authenticated S3 storage\n")
        self.environment["MOCK_DOCKER_EXIT"] = "1"
        result = self.run_status()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "preparing authenticated S3 storage\n")
        self.assertFalse((self.root / "curl-args.json").exists())

    def test_startup_failure_is_terminal_and_does_not_echo_file_contents(self):
        (self.root / "startup.failed").write_text("must-not-appear\n")
        result = self.run_status()
        self.assertEqual(result.returncode, 2)
        self.assertIn("notebook startup failed", result.stdout)
        self.assertNotIn("must-not-appear", result.stdout)

    def test_cancelled_pending_startup_is_finished(self):
        (self.root / "startup.pending").write_text("preparing notebook startup\n")
        (self.root / "startup.cancelled").touch()
        result = self.run_status()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "notebook startup cancelled\n")

    def test_exited_startup_worker_is_reported_as_failure(self):
        (self.root / "startup.pending").write_text("preparing authenticated S3 storage\n")
        (self.root / "startup.generation").write_text("generation-one\n")
        (self.root / "startup.pid").write_text("generation-one 2147483647\n")
        result = self.run_status()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "notebook startup worker exited; see startup.log\n")


if __name__ == "__main__":
    if not shutil.which("jq"):
        raise SystemExit("jq is required to run status tests")
    unittest.main()
