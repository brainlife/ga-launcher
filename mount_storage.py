#!/usr/bin/env python3
"""Ask the installed privileged helper for this task's scoped storage mounts."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


HELPER = "/usr/local/sbin/brainlife-ga-mounts"
MOUNT_ROOT = "/var/lib/brainlife-ga/mounts"
OBJECT_ID = re.compile(r"[a-f0-9]{24}\Z")
HELPER_FAILURES = {
    "timed out waiting for authorized task credentials": "credentials",
    "S3 mount could not be established": "mount",
    "S3 mount did not become available": "readiness",
    "S3 mount is not responding; check storage initialization": "readiness",
    "S3 mount disappeared during storage initialization": "readiness",
    "S3 mount did not respond before the storage deadline": "timeout",
    "storage setup timed out": "timeout",
    "storage operation timed out": "timeout",
}
FAILURE_MESSAGES = {
    "credentials": "authenticated storage setup failed: timed out waiting for task credentials; contact the resource administrator",
    "mount": "authenticated storage setup failed: could not mount S3 storage; contact the resource administrator",
    "readiness": "authenticated storage setup failed: S3 storage did not become ready; contact the resource administrator",
    "timeout": "authenticated storage setup failed: storage setup timed out; contact the resource administrator",
    "generic": "authenticated storage setup failed; contact the resource administrator",
}


class StorageSetupError(RuntimeError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__("storage setup failed")


def docker_arguments(metadata, task_id, project_id):
    """Accept only the three exact mounts belonging to this notebook."""
    if not isinstance(metadata, dict) or not isinstance(metadata.get("mounts"), list):
        raise ValueError("invalid storage response")
    expected = {
        f"/mnt/s3/archive/{project_id}": (f"{MOUNT_ROOT}/{task_id}/project", True),
        f"/mnt/s3/tasks/{task_id}": (f"{MOUNT_ROOT}/{task_id}/output", False),
        "/mnt/s3/CMC": (f"{MOUNT_ROOT}/{task_id}/cmc", True),
    }
    access_targets = {'/opt/brainlife', '/run/brainlife'}
    has_access = any(isinstance(mount, dict) and mount.get('mountpoint') in access_targets
                     for mount in metadata['mounts'])
    if has_access or os.environ.get('BRAINLIFE_DATA_ACCESS') == '1':
        expected.update({
            '/opt/brainlife': ('/usr/local/lib/brainlife-ga/notebook', True),
            '/run/brainlife': (f'/var/lib/brainlife-ga/notebooks/{task_id}', True),
        })
    arguments = []
    seen = set()
    for mount in metadata["mounts"]:
        if not isinstance(mount, dict):
            raise ValueError("invalid storage response")
        target = mount.get("mountpoint")
        if not isinstance(target, str) or target not in expected or target in seen:
            raise ValueError("unexpected storage mount")
        source, readonly = expected[target]
        if mount.get("source") != source or mount.get("readonly") is not readonly:
            raise ValueError("unexpected storage permissions")
        seen.add(target)
        mode = "ro" if readonly else "rw"
        arguments.extend(["--volume", f"{source}:{target}:{mode},rprivate"])
    if seen != set(expected):
        raise ValueError("required storage mount missing")
    return arguments


def prepare(task_id, workdir):
    if not isinstance(task_id, str) or not OBJECT_ID.fullmatch(task_id):
        raise ValueError("invalid task ID")
    workdir = Path(workdir).resolve(strict=True)
    if workdir.name != task_id or not OBJECT_ID.fullmatch(workdir.parent.name):
        raise ValueError("invalid task directory")
    with (workdir / "config.json").open() as stream:
        config = json.load(stream)
    project_id = config.get("project", {}).get("_id")
    if not isinstance(project_id, str) or not OBJECT_ID.fullmatch(project_id):
        raise ValueError("invalid project ID")

    # The helper obtains credentials independently. Never pass application JWTs,
    # AWS credentials, or caller-controlled mount options through sudo.
    try:
        result = subprocess.run(
            ["sudo", "-n", HELPER, task_id, str(workdir)],
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
            capture_output=True,
            text=True,
            timeout=135,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise StorageSetupError("timeout") from None
    if result.returncode != 0:
        # Accept one exact fixed helper message, with its optional final newline.
        # Never surface arbitrary output, even when it contains a known message.
        failure = result.stderr[:-1] if result.stderr.endswith("\n") else result.stderr
        reason = HELPER_FAILURES.get(failure, "generic") if not result.stdout else "generic"
        raise StorageSetupError(reason)
    return docker_arguments(json.loads(result.stdout), task_id, project_id)


def main():
    try:
        arguments = prepare(os.environ.get("TASK_ID"), Path.cwd())
    except StorageSetupError as error:
        print(FAILURE_MESSAGES.get(error.reason, FAILURE_MESSAGES["generic"]), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, subprocess.TimeoutExpired):
        # Helper output must not enter notebook logs, including on failure.
        print(FAILURE_MESSAGES["generic"], file=sys.stderr)
        return 1
    print("\n".join(arguments))
    return 0


if __name__ == "__main__":
    sys.exit(main())
