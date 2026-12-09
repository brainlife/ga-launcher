#!/usr/bin/env python3
"""Relay tests mock commands; no SSH, Docker, AWS, or production files are used."""

import datetime
import fcntl
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import relay_credentials as relay


TASK = "6aeb6b44ec3e8eb8acc81afc"
OTHER = "aaaaaaaaaaaaaaaaaaaaaaaa"
PROJECT = "688283f46caee47c0483e9ca"
INSTANCE = "6892618f4900537cdf8e5164"
NOW = 1796832000
SECRET = "test-secret-value"
TOKEN = "test-session-token"


def timestamp(seconds):
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).isoformat()


def credentials(task=TASK):
    return {
        "Version": 1, "AccessKeyId": "ASIATESTACCESSKEY0000", "SecretAccessKey": SECRET,
        "SessionToken": TOKEN, "Expiration": timestamp(NOW + 7200), "TaskId": task,
        "ResourceId": relay.RESOURCE_ID, "ProjectId": PROJECT, "InstanceId": INSTANCE,
        "Region": "us-east-2",
    }


class FakeRunner:
    def __init__(self, tasks=None, status=None):
        self.tasks = [TASK] if tasks is None else tasks
        self.status = {} if status is None else status
        self.calls = []
        self.responses = {}
        self.fail = set()

    def __call__(self, command, payload=None, timeout=None):
        self.calls.append((list(command), payload, timeout))
        operation = command[-1]
        if operation in self.fail:
            raise RuntimeError("sensitive command output " + SECRET + " " + TOKEN)
        if operation in self.responses:
            return self.responses[operation]
        if operation == "--list":
            return json.dumps(self.tasks)
        if operation == relay.HELPER + "status":
            return json.dumps(self.status)
        if operation in (relay.HELPER + "sync-active", relay.HELPER + "receive"):
            return "{}"
        return json.dumps(credentials(operation))


class RelayTests(unittest.TestCase):
    def run_scan(self, runner, **options):
        messages = []
        result = relay.run_once(
            runner=runner, clock=lambda: NOW, monotonic=lambda: 0,
            report=messages.append, **options,
        )
        return result, messages

    def test_new_job_uses_fixed_commands_and_credentials_only_on_receive_stdin(self):
        runner = FakeRunner()
        result, messages = self.run_scan(runner)
        self.assertTrue(result)
        self.assertEqual(runner.calls[0][0], relay.ISSUER + ["--list"])
        self.assertEqual(runner.calls[1][0], relay.SSH + [relay.HELPER + "status"])
        self.assertEqual(runner.calls[2][0], relay.SSH + [relay.HELPER + "sync-active"])
        self.assertEqual(json.loads(runner.calls[2][1]), [TASK])
        self.assertEqual(runner.calls[3][0], relay.ISSUER + [TASK])
        self.assertEqual(runner.calls[4][0], relay.SSH + [relay.HELPER + "receive"])
        self.assertEqual(json.loads(runner.calls[4][1]), credentials())
        self.assertIn("BatchMode=yes", relay.SSH)
        self.assertIn("StrictHostKeyChecking=yes", relay.SSH)
        self.assertIn("ClearAllForwardings=yes", relay.SSH)
        self.assertIn("ForwardAgent=no", relay.SSH)
        self.assertIn("IdentitiesOnly=yes", relay.SSH)
        self.assertIn("IdentityAgent=none", relay.SSH)
        self.assertEqual(relay.SSH[relay.SSH.index("-i") + 1], "/var/lib/brainlife-ga-relay/id_ed25519")
        for command, _, timeout in runner.calls:
            self.assertNotIn(SECRET, repr(command))
            self.assertNotIn(TOKEN, repr(command))
            self.assertIn(timeout, (20, 30))
        self.assertNotIn(SECRET, " ".join(messages))
        self.assertNotIn(TOKEN, " ".join(messages))

    def test_refresh_threshold_and_expired_credentials(self):
        for remaining, expected in [(7200, False), (5400, False), (5399, True), (-1, True), (99999, True)]:
            with self.subTest(remaining=remaining):
                runner = FakeRunner(status={TASK: timestamp(NOW + remaining)})
                result, _ = self.run_scan(runner)
                self.assertTrue(result)
                self.assertEqual(any(call[0][-1] == TASK for call in runner.calls), expected)

    def test_dataset_capability_is_optional_and_transmitted_only_on_receive_stdin(self):
        runner = FakeRunner()
        capability = "header.projectCapability.signature"
        runner.responses[TASK] = json.dumps({**credentials(), "DatasetToken": capability})
        result, messages = self.run_scan(runner)
        self.assertTrue(result)
        self.assertEqual(json.loads(runner.calls[-1][1])["DatasetToken"], capability)
        self.assertNotIn(capability, " ".join(messages))
        for command, payload, _ in runner.calls:
            self.assertNotIn(capability, repr(command))
            if command[-1] != relay.HELPER + "receive":
                self.assertNotIn(capability, payload or "")

    def test_malformed_or_oversized_dataset_capability_is_never_delivered(self):
        for token in [None, "", "TOKEN", "a.b", "a.b.c.d", "a.b.c\n", "a." + "b" * 8192 + ".c", 17]:
            with self.subTest(token_type=type(token).__name__):
                runner = FakeRunner()
                runner.responses[TASK] = json.dumps({**credentials(), "DatasetToken": token})
                result, messages = self.run_scan(runner)
                self.assertFalse(result)
                self.assertEqual(len(runner.calls), 4)
                self.assertTrue(any("credential validation" in message for message in messages))

    def test_complete_empty_list_revokes_existing_credentials_without_minting(self):
        runner = FakeRunner(tasks=[], status={TASK: timestamp(NOW + 7200)})
        result, _ = self.run_scan(runner)
        self.assertTrue(result)
        self.assertEqual(json.loads(runner.calls[-1][1]), [])
        self.assertEqual(len(runner.calls), 3)

    def test_failed_authorization_scan_never_synchronizes_or_receives(self):
        runner = FakeRunner()
        runner.fail.add("--list")
        result, messages = self.run_scan(runner)
        self.assertFalse(result)
        self.assertEqual(len(runner.calls), 1)
        self.assertIn("authorization listing", messages[0])
        self.assertNotIn(SECRET, " ".join(messages))

    def test_invalid_or_partial_authorization_output_never_purges(self):
        for response in ["", "[]\nwarning", "{}", '["not-an-id"]', json.dumps([TASK, TASK]),
                         '{"tasks":[],"error":"partial"}']:
            with self.subTest(response=response):
                runner = FakeRunner()
                runner.responses["--list"] = response
                result, _ = self.run_scan(runner)
                self.assertFalse(result)
                self.assertEqual(len(runner.calls), 1)

    def test_bad_or_failed_remote_status_never_purges(self):
        for response in ['[]', '{"bad-id":"2026-12-09T12:00:00Z"}', json.dumps({TASK: "bad-date"}),
                         json.dumps({TASK: "2026-12-09T12:00:00"})]:
            with self.subTest(response=response):
                runner = FakeRunner()
                runner.responses[relay.HELPER + "status"] = response
                result, _ = self.run_scan(runner)
                self.assertFalse(result)
                self.assertEqual(len(runner.calls), 2)
        runner = FakeRunner()
        runner.fail.add(relay.HELPER + "status")
        self.assertFalse(self.run_scan(runner)[0])
        self.assertEqual(len(runner.calls), 2)

    def test_failed_revocation_sync_stops_issuance(self):
        runner = FakeRunner()
        runner.fail.add(relay.HELPER + "sync-active")
        self.assertFalse(self.run_scan(runner)[0])
        self.assertEqual(len(runner.calls), 3)

    def test_mint_failure_continues_other_jobs_without_fallback_or_secret_logs(self):
        runner = FakeRunner(tasks=[TASK, OTHER])
        runner.fail.add(TASK)
        result, messages = self.run_scan(runner)
        self.assertFalse(result)
        self.assertEqual(sum(call[0][-1] == TASK for call in runner.calls), 1)
        receives = [call for call in runner.calls if call[0][-1] == relay.HELPER + "receive"]
        self.assertEqual(len(receives), 1)
        self.assertEqual(json.loads(receives[0][1])["TaskId"], OTHER)
        self.assertNotIn(SECRET, " ".join(messages))
        self.assertNotIn(TOKEN, " ".join(messages))

    def test_delivery_failure_is_reported_without_logging_payload(self):
        runner = FakeRunner()
        runner.fail.add(relay.HELPER + "receive")
        result, messages = self.run_scan(runner)
        self.assertFalse(result)
        self.assertTrue(any("credential delivery" in message for message in messages))
        self.assertNotIn(SECRET, " ".join(messages))
        self.assertNotIn(TOKEN, " ".join(messages))

    def test_mismatched_unscoped_or_expired_issuer_payload_is_never_delivered(self):
        alterations = [
            {"Version": True}, {"Version": 1.0},
            {"TaskId": OTHER}, {"ResourceId": OTHER}, {"InstanceId": "../etc"},
            {"ProjectId": "*"}, {"Region": "us-east-1"}, {"SessionToken": ""},
            {"Expiration": timestamp(NOW + 299)}, {"Expiration": timestamp(NOW + 10801)},
            {"SecretAccessKey": SECRET + "\n"}, {"extraSourceCredential": "not-allowed"},
            {"SecretAccessKey": SECRET + "\x00"},
        ]
        for change in alterations:
            with self.subTest(change=change):
                runner = FakeRunner()
                runner.responses[TASK] = json.dumps({**credentials(), **change})
                result, messages = self.run_scan(runner)
                self.assertFalse(result)
                self.assertEqual(len(runner.calls), 4)
                self.assertNotIn(SECRET, " ".join(messages))

    def test_duplicate_json_fields_are_rejected(self):
        response = '{"TaskId":"' + TASK + '","TaskId":"' + OTHER + '"}'
        with self.assertRaises(relay.RelayError):
            relay.parse_json(response)

    def test_scan_budget_defers_work_before_another_pair_of_bounded_commands(self):
        runner = FakeRunner()
        ticks = iter([0, 61])
        messages = []
        result = relay.run_once(runner=runner, clock=lambda: NOW, monotonic=lambda: next(ticks), report=messages.append)
        self.assertTrue(result)
        self.assertEqual(len(runner.calls), 3)
        self.assertTrue(any("deferred" in message for message in messages))

    def test_command_failure_never_returns_or_logs_captured_secret_output(self):
        result = SimpleNamespace(returncode=1, stdout=SECRET, stderr=TOKEN)
        with patch.object(relay.subprocess, "run", return_value=result):
            with self.assertRaises(relay.RelayError) as error:
                relay.run_command(["docker"])
        self.assertNotIn(SECRET, str(error.exception))
        self.assertNotIn(TOKEN, str(error.exception))

    def test_overlapping_standalone_run_exits_without_scanning(self):
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / "relay.lock"
            descriptor = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
            self.addCleanup(os.close, descriptor)
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(relay, "LOCK_PATH", str(lock)), patch.object(relay.sys, "argv", ["relay_credentials.py"]), \
                    patch.object(relay, "run_once") as scan, patch.object(relay, "log"):
                self.assertEqual(relay.main(), 0)
                scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
