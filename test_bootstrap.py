#!/usr/bin/env python3
"""Exercise bootstrap authentication and failure handling without network access."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("fetch_bootstrap.sh")
TEST_TOKEN = "test.header.signature"


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.calls = self.directory / "curl-calls.jsonl"
        curl = self.directory / "curl"
        curl.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "with open(os.environ['CURL_CALLS'], 'a') as output:\n"
            "    output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "print(os.environ.get('CURL_RESPONSE', '{\"mounts\":[]}'))\n"
            "sys.stderr.write(os.environ.get('CURL_ERROR', ''))\n"
            "sys.exit(int(os.environ.get('CURL_EXIT', '0')))\n"
        )
        curl.chmod(0o755)
        self.env = os.environ.copy()
        for key in ("BRAINLIFE_API_URL", "BRAINLIFE_API_JWT", "TASK_ID"):
            self.env.pop(key, None)
        self.env.update(
            {
                "PATH": str(self.directory) + os.pathsep + self.env["PATH"],
                "CURL_CALLS": str(self.calls),
                "BRAINLIFE_API_URL": "https://example.invalid/api/amaretti///",
                "TASK_ID": "test-task",
            }
        )

    def run_helper(self, **environment):
        result = subprocess.run(
            ["bash", str(SCRIPT)],
            env={**self.env, **environment},
            capture_output=True,
            text=True,
            timeout=5,
        )
        calls = []
        if self.calls.exists():
            calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        return result, calls

    def test_no_token_fetches_without_authorization(self):
        result, calls = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"mounts": []})
        self.assertEqual(len(calls), 1)
        self.assertNotIn("-H", calls[0])
        self.assertEqual(
            calls[0][-1],
            "https://example.invalid/api/amaretti/task/test-task/bootstrap",
        )
        self.assertIn("--connect-timeout", calls[0])
        self.assertEqual(calls[0][calls[0].index("--connect-timeout") + 1], "5")
        self.assertEqual(calls[0][calls[0].index("--max-time") + 1], "15")

    def test_empty_token_fetches_without_authorization(self):
        result, calls = self.run_helper(BRAINLIFE_API_JWT="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("-H", calls[0])

    def test_placeholder_token_is_not_sent(self):
        result, calls = self.run_helper(BRAINLIFE_API_JWT="TOKEN")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("-H", calls[0])
        self.assertNotIn("TOKEN", result.stdout + result.stderr)

    def test_real_token_is_used_without_being_logged(self):
        result, calls = self.run_helper(BRAINLIFE_API_JWT=TEST_TOKEN)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Authorization: Bearer " + TEST_TOKEN, calls[0])
        self.assertNotIn(TEST_TOKEN, result.stdout + result.stderr)

    def test_inherited_shell_tracing_does_not_expose_token(self):
        result = subprocess.run(
            ["bash", "-x", str(SCRIPT)],
            env={**self.env, "BRAINLIFE_API_JWT": TEST_TOKEN},
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(TEST_TOKEN, result.stdout + result.stderr)

    def test_credential_failure_is_not_retried_or_exposed(self):
        result, calls = self.run_helper(
            BRAINLIFE_API_JWT=TEST_TOKEN,
            CURL_EXIT="22",
            CURL_RESPONSE="",
            CURL_ERROR="request failed for credential " + TEST_TOKEN,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("failed to fetch bootstrap metadata", result.stderr)
        self.assertNotIn(TEST_TOKEN, result.stderr)

    def test_valid_mount_metadata_is_returned(self):
        metadata = {"mounts": [{"type": "s3", "mountpoint": "/mnt/s3/test"}]}
        result, _ = self.run_helper(CURL_RESPONSE=json.dumps(metadata))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), metadata)

    def test_invalid_metadata_is_rejected_without_being_echoed(self):
        for response in ("", "not json", "{}", '{"mounts":{}}', "[]", "null"):
            with self.subTest(response=response):
                result, _ = self.run_helper(CURL_RESPONSE=response)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("invalid bootstrap metadata", result.stderr)

    def test_missing_configuration_never_calls_curl(self):
        for key in ("BRAINLIFE_API_URL", "TASK_ID"):
            with self.subTest(key=key):
                result, calls = self.run_helper(**{key: ""})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
