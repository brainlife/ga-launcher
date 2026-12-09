#!/usr/bin/env python3
"""Relay per-job STS credentials directly from the API container to the GA host."""

import datetime
import fcntl
import json
import os
import re
import subprocess
import sys
import time


TASK_ID = re.compile(r"[a-f0-9]{24}\Z")
JWT_SHAPE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
RESOURCE_ID = "5eda7efa529ab419cc850874"
REGION = "us-east-2"
REFRESH_BELOW_SECONDS = 5400
LOCK_PATH = "/run/brainlife-ga-relay/relay.lock"
DOCKER_TIMEOUT = 20
SSH_TIMEOUT = 30
SCAN_BUDGET = 110
ISSUER = [
    "docker", "exec", "-w", "/app", "warehouse_api_1", "node", "--no-warnings",
    "/app/bin/issue_credentials.js",
]
SSH = [
    "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
    "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
    "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
    "-i", "/var/lib/brainlife-ga-relay/id_ed25519",
    "-o", "ConnectTimeout=10", "ubuntu@prod-ga-1",
]
HELPER = "sudo -n /usr/local/sbin/brainlife-ga-credentials "


class RelayError(Exception):
    """Only static, nonsecret error descriptions are reported to the journal."""


def run_command(command, payload=None, timeout=DOCKER_TIMEOUT):
    try:
        result = subprocess.run(
            command, input=payload, capture_output=True, text=True, timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RelayError("command timed out") from None
    except OSError:
        raise RelayError("command could not start") from None
    if result.returncode:
        # Neither stream is safe to log: docker stdout may contain credentials.
        raise RelayError("command failed")
    return result.stdout


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RelayError("duplicate JSON field")
        result[key] = value
    return result


def parse_json(text):
    if not isinstance(text, str) or len(text) > 1024 * 1024:
        raise RelayError("invalid response size")
    try:
        return json.loads(text, object_pairs_hook=unique_object)
    except (TypeError, ValueError):
        raise RelayError("invalid JSON response") from None


def valid_id(value):
    return isinstance(value, str) and TASK_ID.fullmatch(value) is not None


def authorized_ids(text):
    ids = parse_json(text)
    if not isinstance(ids, list) or any(not valid_id(value) for value in ids):
        raise RelayError("invalid authorized task list")
    if len(ids) != len(set(ids)):
        raise RelayError("duplicate authorized task")
    return sorted(ids)


def expiration_epoch(value):
    if not isinstance(value, str):
        raise RelayError("invalid expiration")
    try:
        expiration = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if expiration.tzinfo is None:
            raise ValueError("timezone required")
        return expiration.timestamp()
    except (ValueError, OverflowError):
        raise RelayError("invalid expiration") from None


def installed_status(text):
    status = parse_json(text)
    if not isinstance(status, dict) or any(not valid_id(key) for key in status):
        raise RelayError("invalid installed credential status")
    return {key: expiration_epoch(value) for key, value in status.items()}


def credential_payload(text, task_id, now):
    credentials = parse_json(text)
    fields = {
        "Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration",
        "TaskId", "ResourceId", "ProjectId", "InstanceId", "Region",
    }
    if not isinstance(credentials, dict) or set(credentials) not in (fields, fields | {"DatasetToken"}):
        raise RelayError("invalid credential response")
    if "DatasetToken" in credentials:
        token = credentials["DatasetToken"]
        if not isinstance(token, str) or len(token) > 8192 or JWT_SHAPE.fullmatch(token) is None:
            raise RelayError("invalid dataset capability")
    if (
        type(credentials.get("Version")) is not int
        or credentials.get("Version") != 1
        or credentials.get("TaskId") != task_id
        or credentials.get("ResourceId") != RESOURCE_ID
        or credentials.get("Region") != REGION
        or not valid_id(credentials.get("ProjectId"))
        or not valid_id(credentials.get("InstanceId"))
    ):
        raise RelayError("credential identity mismatch")
    for field in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
        value = credentials.get(field)
        if not isinstance(value, str) or not value or any(not 33 <= ord(char) <= 126 for char in value):
            raise RelayError("invalid session credential")
    lifetime = expiration_epoch(credentials.get("Expiration")) - now
    if not 300 <= lifetime <= 10800:
        raise RelayError("invalid credential lifetime")
    return json.dumps(credentials, separators=(",", ":")) + "\n"


def log(message):
    print(message, file=sys.stderr, flush=True)


def run_once(runner=run_command, clock=time.time, monotonic=time.monotonic, report=log):
    started = monotonic()
    phase = "authorization listing"
    try:
        tasks = authorized_ids(runner(ISSUER + ["--list"], timeout=DOCKER_TIMEOUT))
        phase = "installed credential status"
        status = installed_status(runner(SSH + [HELPER + "status"], timeout=SSH_TIMEOUT))
        # A valid, successful full authorization scan is required before revocation.
        phase = "revocation synchronization"
        runner(
            SSH + [HELPER + "sync-active"],
            payload=json.dumps(tasks, separators=(",", ":")) + "\n",
            timeout=SSH_TIMEOUT,
        )
    except Exception:
        report("credential relay scan failed during " + phase + "; no new credentials issued")
        return False

    success = True
    refreshed = 0
    for task_id in tasks:
        remaining = status.get(task_id, 0) - clock()
        if REFRESH_BELOW_SECONDS <= remaining <= 10800:
            continue
        # Leave time for one bounded issuer call and one bounded SSH delivery.
        if monotonic() - started > SCAN_BUDGET - DOCKER_TIMEOUT - SSH_TIMEOUT:
            report("credential relay deferred remaining jobs to the next scan")
            return success
        try:
            phase = "credential issuance"
            response = runner(ISSUER + [task_id], timeout=DOCKER_TIMEOUT)
            phase = "credential validation"
            payload = credential_payload(response, task_id, clock())
            phase = "credential delivery"
            runner(SSH + [HELPER + "receive"], payload=payload, timeout=SSH_TIMEOUT)
            refreshed += 1
            report("credential relay refreshed " + task_id)
        except Exception:
            report("credential relay refresh failed for " + task_id + " during " + phase)
            success = False
    report("credential relay checked %d authorized jobs; refreshed %d" % (len(tasks), refreshed))
    return success


def main():
    if len(sys.argv) != 1:
        log("credential relay takes no arguments")
        return 1
    descriptor = None
    try:
        descriptor = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("credential relay already running")
            return 0
        return 0 if run_once() else 1
    except Exception:
        log("credential relay could not acquire its runtime lock")
        return 1
    finally:
        if descriptor is not None:
            os.close(descriptor)


if __name__ == "__main__":
    raise SystemExit(main())
