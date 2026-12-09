#!/usr/bin/env python3
"""Privileged receiver and mount helper for task-scoped GA storage."""

import contextlib
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import notebook_access


ROOT = Path("/var/lib/brainlife-ga")
WORK_ROOT = Path("/mnt/export/prod-ga/workdir")
RESOURCE_ID = "5eda7efa529ab419cc850874"
REGION = "us-east-2"
S3FS = "/opt/brainlife-ga/s3fs/bin/s3fs"
PROVIDER = "/opt/brainlife-ga/lib/libbrainlife-ga-credentials.so"
OBJECT_ID = re.compile(r"[a-f0-9]{24}\Z")
BASE64 = re.compile(r"[A-Za-z0-9+/=]+\Z")
MAX_INPUT = 32768
PUBLIC_FIELDS = {"Version", "TaskId", "InstanceId", "ResourceId", "ProjectId", "Region", "Expiration"}
PRIVATE_FIELDS = {"AccessKeyId", "SecretAccessKey", "SessionToken"}
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}


class StorageError(Exception):
    """Only fixed, nonsecret messages may be returned to callers."""


def object_id(value):
    return isinstance(value, str) and OBJECT_ID.fullmatch(value)


def expiration_epoch(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value):
        try:
            return int(datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
        except ValueError:
            pass
    raise StorageError("invalid credential expiration")


def iso_expiration(value):
    return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_metadata(value):
    if not isinstance(value, dict) or set(value) != PUBLIC_FIELDS:
        raise StorageError("invalid task storage metadata")
    if type(value["Version"]) is not int or value["Version"] != 1:
        raise StorageError("unsupported task storage metadata version")
    if any(not object_id(value[key]) for key in ["TaskId", "InstanceId", "ProjectId"]):
        raise StorageError("invalid task storage identity")
    if value["ResourceId"] != RESOURCE_ID or value["Region"] != REGION:
        raise StorageError("task storage resource or region does not match")
    result = dict(value)
    result["Expiration"] = expiration_epoch(value["Expiration"])
    if not 0 < result["Expiration"] <= 253402300799:
        raise StorageError("invalid credential expiration")
    return result


def validate_issuer(value, now):
    if (not isinstance(value, dict)
            or set(value) not in (PUBLIC_FIELDS | PRIVATE_FIELDS, PUBLIC_FIELDS | PRIVATE_FIELDS | {'DatasetToken'})):
        raise StorageError("invalid credential envelope")
    metadata = validate_metadata({key: value[key] for key in PUBLIC_FIELDS})
    remaining = metadata["Expiration"] - now
    if remaining < 300 or remaining > 10800:
        raise StorageError("credential expiration must be between five minutes and three hours")
    access, secret, token = (value[key] for key in ["AccessKeyId", "SecretAccessKey", "SessionToken"])
    if (not isinstance(access, str) or not re.fullmatch(r"ASIA[A-Za-z0-9]{12,124}", access)
            or not isinstance(secret, str) or not 16 <= len(secret) <= 256 or not BASE64.fullmatch(secret)
            or not isinstance(token, str) or not 16 <= len(token) <= 12288 or not BASE64.fullmatch(token)):
        raise StorageError("invalid temporary session credentials")
    return metadata, f"{access}\n{secret}\n{token}\n{metadata['Expiration']}\n".encode("ascii")


def bounded_json(stream):
    content = stream.read(MAX_INPUT + 1)
    if len(content) > MAX_INPUT:
        raise StorageError("storage request exceeds its size limit")
    try:
        return json.loads(content)
    except (ValueError, UnicodeError):
        raise StorageError("invalid storage request") from None


def checked_directory(descriptor, owner):
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        raise StorageError("storage directory has unsafe ownership or permissions")


def checked_file(descriptor, owner):
    info = os.fstat(descriptor)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise StorageError("storage file has unsafe ownership or permissions")
    return info


class Store:
    def __init__(self, root=ROOT, owner=0):
        self.root = Path(root)
        self.owner = owner

    @contextlib.contextmanager
    def directory(self, *parts):
        path = self.root.joinpath(*parts)
        if not path.is_absolute() or any(part in (".", "..") for part in path.parts):
            raise StorageError("invalid storage directory")
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for index, part in enumerate(path.parts[1:], 1):
                if index >= len(self.root.parts) - 1:
                    checked_directory(descriptor, self.owner)
                    try:
                        os.mkdir(part, 0o700, dir_fd=descriptor)
                    except FileExistsError:
                        pass
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = following
                if index >= len(self.root.parts) - 1:
                    checked_directory(descriptor, self.owner)
            yield descriptor
        finally:
            os.close(descriptor)

    def inspect_existing(self, directory, name):
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        except FileNotFoundError:
            return None
        try:
            return checked_file(descriptor, self.owner)
        finally:
            os.close(descriptor)

    def read_file(self, directory, name, limit=MAX_INPUT):
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        try:
            info = checked_file(descriptor, self.owner)
            if info.st_size > limit:
                raise StorageError("storage file exceeds its size limit")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise StorageError("storage file exceeds its size limit")
            return data
        finally:
            os.close(descriptor)

    def atomic_write(self, directory, name, content):
        self.inspect_existing(directory, name)
        temporary = ".receive-" + secrets.token_hex(16)
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(content)
                stream.flush()
                os.fsync(descriptor)
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(descriptor)
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass

    @contextlib.contextmanager
    def task_lock(self, task_id, deadline):
        if not object_id(task_id):
            raise StorageError("invalid task ID")
        with self.directory("locks") as directory:
            descriptor = os.open(task_id, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
            try:
                checked_file(descriptor, self.owner)
                while True:
                    try:
                        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise StorageError("task storage is busy") from None
                        time.sleep(0.1)
                yield
            finally:
                os.close(descriptor)

    def metadata(self, directory, task_id):
        try:
            value = json.loads(self.read_file(directory, task_id + ".json", 4096))
        except (ValueError, UnicodeError):
            raise StorageError("invalid stored task metadata") from None
        metadata = validate_metadata(value)
        if metadata["TaskId"] != task_id:
            raise StorageError("stored task identity does not match")
        return metadata

    def receive(self, envelope):
        metadata, credentials = validate_issuer(envelope, time.time())
        access = notebook_access.validate(envelope['DatasetToken'], metadata) if 'DatasetToken' in envelope else None
        task_id = metadata["TaskId"]
        with self.task_lock(task_id, time.monotonic() + 20), self.directory("credentials") as directory:
            try:
                previous = self.metadata(directory, task_id)
            except FileNotFoundError:
                previous = None
            if previous and any(previous[key] != metadata[key] for key in PUBLIC_FIELDS - {"Expiration"}):
                raise StorageError("existing task storage identity cannot be changed")
            if access is not None:
                notebook_access.receive(self, metadata, access)
            self.atomic_write(directory, task_id, credentials)
            self.atomic_write(directory, task_id + ".json", json.dumps(metadata, separators=(",", ":")).encode())
        return {"task_id": task_id, "expiration": iso_expiration(metadata["Expiration"])}

    def status(self):
        result = {}
        with self.directory("credentials") as directory:
            for name in sorted(os.listdir(directory)):
                if name.endswith(".json") and object_id(name[:-5]):
                    metadata = self.metadata(directory, name[:-5])
                    if self.inspect_existing(directory, name[:-5]) is not None:
                        result[name[:-5]] = iso_expiration(metadata["Expiration"])
        return result

    def sync_active(self, active):
        if not isinstance(active, list) or len(active) > 1000 or any(not object_id(item) for item in active):
            raise StorageError("invalid authorized task list")
        allowed, candidates, revoked = set(active), set(), []
        deadline = time.monotonic() + 20
        with self.directory('notebooks') as notebooks:
            candidates.update(name for name in os.listdir(notebooks) if object_id(name))
        with self.directory("credentials") as directory:
            for name in os.listdir(directory):
                task_id = name[:-5] if name.endswith(".json") else name
                if object_id(task_id):
                    candidates.add(task_id)
            for task_id in sorted(candidates - allowed):
                with self.task_lock(task_id, deadline):
                    for name in [task_id, task_id + ".json"]:
                        if self.inspect_existing(directory, name) is not None:
                            os.unlink(name, dir_fd=directory)
                    notebook_access.revoke(self, task_id)
                    revoked.append(task_id)
            os.fsync(directory)
        return {"revoked": revoked}


def mount_specifications(metadata, root):
    task_id, project_id = metadata["TaskId"], metadata["ProjectId"]
    base = Path(root) / "mounts" / task_id
    return [
        {"source": str(base / "project"), "mountpoint": f"/mnt/s3/archive/{project_id}", "readonly": True,
         "bucket_path": f"brainlife:/archive/{project_id}", "signed": True},
        {"source": str(base / "output"), "mountpoint": f"/mnt/s3/tasks/{task_id}", "readonly": False,
         "bucket_path": f"brainlife:/tasks/{task_id}", "signed": True},
        {"source": str(base / "cmc"), "mountpoint": "/mnt/s3/CMC", "readonly": True,
         "bucket_path": "apex-connects:/CMC", "signed": False},
    ]


def all_specifications(metadata, store):
    return mount_specifications(metadata, store.root) + notebook_access.specifications(store, metadata)


class MountHelper:
    def __init__(self, store=None, runner=subprocess.run):
        self.store = store or Store()
        self.runner = runner

    def run(self, command, deadline, limit=25):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise StorageError("storage setup timed out")
        try:
            return self.runner(command, capture_output=True, text=True, env=SAFE_ENV, timeout=min(limit, remaining), check=False)
        except subprocess.TimeoutExpired:
            raise StorageError("storage operation timed out") from None

    def mounted(self, specification, deadline):
        result = self.run(["/usr/bin/findmnt", "--json", "--mountpoint", specification["source"],
                           "--output", "TARGET,SOURCE,FSTYPE,OPTIONS"], deadline, 5)
        if result.returncode == 1:
            return False
        if result.returncode != 0:
            raise StorageError("could not inspect task mount")
        try:
            mounts = json.loads(result.stdout)["filesystems"]
            entry = mounts[0]
            options = entry["options"].split(",")
            expected_mode = "ro" if specification["readonly"] else "rw"
            unexpected_mode = "rw" if specification["readonly"] else "ro"
            valid = (len(mounts) == 1 and entry["target"] == specification["source"]
                     and entry["source"] == specification["bucket_path"] and entry["fstype"] == "fuse.s3fs"
                     and expected_mode in options and unexpected_mode not in options and "user_id=0" in options)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise StorageError("existing task mount does not match its authorized source")
        return True

    def ready(self, specification, deadline):
        # s3fs daemonizes before its FUSE init callback checks S3. A mount-table
        # entry alone can therefore belong to a daemon that is about to exit.
        # Keep the actual filesystem request in a bounded child process, also
        # when reusing a mount whose FUSE daemon may no longer be responding.
        try:
            result = self.run(["/usr/bin/stat", "--format=%F", "--", specification["source"]], deadline, 25)
        except StorageError:
            raise StorageError("S3 mount did not respond before the storage deadline") from None
        if result.returncode != 0 or result.stdout.strip() != "directory":
            raise StorageError("S3 mount is not responding; check storage initialization")
        if not self.mounted(specification, deadline):
            raise StorageError("S3 mount disappeared during storage initialization")

    def mount_one(self, specification, task_id, deadline):
        source = Path(specification["source"])
        with self.store.directory("mounts", task_id) as directory:
            if self.mounted(specification, deadline):
                self.ready(specification, deadline)
                return
            try:
                info = os.stat(source.name, dir_fd=directory, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    raise StorageError("task mountpoint cannot be a symlink")
                if not stat.S_ISDIR(info.st_mode):
                    raise StorageError("task mountpoint must be a directory")
            except FileNotFoundError:
                os.mkdir(source.name, 0o700, dir_fd=directory)
            descriptor = os.open(source.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                checked_directory(descriptor, self.store.owner)
                if os.listdir(descriptor):
                    raise StorageError("task mountpoint must be empty before mounting")
            finally:
                os.close(descriptor)
        options = ["allow_other", "uid=1000", "gid=1000", "compat_dir", "use_path_request_style",
                   f"region={REGION}", f"url=https://s3.{REGION}.amazonaws.com",
                   "subtype=s3fs", f"fsname={specification['bucket_path']}", "ro" if specification["readonly"] else "rw"]
        if specification["signed"]:
            options += [f"credlib={PROVIDER}", f"credlib_opts={self.store.root / 'credentials' / task_id}"]
        else:
            options.append("public_bucket=1")
        command = [S3FS, specification["bucket_path"], str(source)]
        for option in options:
            command.extend(["-o", option])
        if self.run(command, deadline).returncode != 0:
            raise StorageError("S3 mount could not be established")
        for _ in range(20):
            if self.mounted(specification, deadline):
                self.ready(specification, deadline)
                return
            time.sleep(min(0.25, max(0, deadline - time.monotonic())))
        raise StorageError("S3 mount did not become available")

    def mount(self, task_id, workdir):
        if not object_id(task_id):
            raise StorageError("invalid task ID")
        deadline = time.monotonic() + 120
        while True:
            with self.store.task_lock(task_id, deadline), self.store.directory("credentials") as directory:
                try:
                    metadata = self.store.metadata(directory, task_id)
                    credentials = self.store.read_file(directory, task_id, 16384)
                except FileNotFoundError:
                    metadata = None
                if metadata and metadata["Expiration"] - time.time() >= 60:
                    lines = credentials.decode("ascii").splitlines()
                    if len(lines) != 4 or lines[3] != str(metadata["Expiration"]):
                        raise StorageError("credential file and task metadata disagree")
                    expected = WORK_ROOT / metadata["InstanceId"] / task_id
                    if (str(workdir) != str(expected) or Path(workdir).resolve(strict=True) != expected
                            or not expected.is_dir()):
                        raise StorageError("task directory does not match its authorized identity")
                    mounts = mount_specifications(metadata, self.store.root)
                    for specification in mounts:
                        self.mount_one(specification, task_id, deadline)
                    return {"mounts": [{key: item[key] for key in ["source", "mountpoint", "readonly"]}
                                       for item in all_specifications(metadata, self.store)]}
            if time.monotonic() >= deadline:
                raise StorageError("timed out waiting for authorized task credentials")
            time.sleep(1)


def main(arguments=None, input_stream=None):
    arguments = sys.argv[1:] if arguments is None else arguments
    input_stream = sys.stdin.buffer if input_stream is None else input_stream
    try:
        if os.geteuid() != 0:
            raise StorageError("administrator access is required")
        command = arguments[0] if arguments else ""
        if os.environ.get("SUDO_USER") == "brlife" and command != "mount":
            raise StorageError("this storage operation requires an administrator")
        store = Store()
        if command == "receive" and len(arguments) == 1:
            result = store.receive(bounded_json(input_stream))
        elif command == "status" and len(arguments) == 1:
            result = store.status()
        elif command == "sync-active" and len(arguments) == 1:
            result = store.sync_active(bounded_json(input_stream))
        elif command == "mount" and len(arguments) == 3:
            result = MountHelper(store).mount(arguments[1], arguments[2])
        else:
            raise StorageError("invalid storage helper command")
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except StorageError as error:
        print(str(error), file=sys.stderr)
    except (OSError, ValueError, TypeError, UnicodeError, RuntimeError):
        print("storage operation failed; check privileged service configuration", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
