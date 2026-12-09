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


def docker_arguments(metadata, task_id, project_id):
    """Accept only the three exact mounts belonging to this notebook."""
    if not isinstance(metadata, dict) or not isinstance(metadata.get("mounts"), list):
        raise ValueError("invalid storage response")
    expected = {
        f"/mnt/s3/archive/{project_id}": (f"{MOUNT_ROOT}/{task_id}/project", True),
        f"/mnt/s3/tasks/{task_id}": (f"{MOUNT_ROOT}/{task_id}/output", False),
        "/mnt/s3/CMC": (f"{MOUNT_ROOT}/{task_id}/cmc", True),
    }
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
    result = subprocess.run(
        ["sudo", "-n", HELPER, task_id, str(workdir)],
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
        capture_output=True,
        text=True,
        timeout=135,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("storage helper failed")
    return docker_arguments(json.loads(result.stdout), task_id, project_id)


def main():
    try:
        arguments = prepare(os.environ.get("TASK_ID"), Path.cwd())
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, subprocess.TimeoutExpired):
        # Helper output must not enter notebook logs, including on failure.
        print("authenticated storage setup failed; contact the resource administrator", file=sys.stderr)
        return 1
    print("\n".join(arguments))
    return 0


if __name__ == "__main__":
    sys.exit(main())
