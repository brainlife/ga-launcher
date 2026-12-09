#!/usr/bin/env python3
"""Attach authorized GA storage to a live notebook without restarting it."""

import ctypes
import json
import os
from pathlib import Path
import platform
import re
import signal
import stat
import subprocess
import sys
import time

# The installed script directory is root-owned. Support python3 -I without
# consulting the notebook workdir or a caller-supplied PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ga_mounts as storage


DOCKER = "/usr/bin/docker"
NAME = re.compile(r"[0-9]+\.([a-f0-9]{24})\Z")
CONTAINER_ID = re.compile(r"[a-f0-9]{64}\Z")
INSPECT = ('{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Config.Image}},'
           '"Pid":{{json .State.Pid}},"Running":{{json .State.Running}},"Mounts":{{json .Mounts}}}')


class AttachmentError(Exception):
    """Attachment errors never include Docker output or credential contents."""


def container_details(value, task_id):
    if not isinstance(value, dict):
        raise AttachmentError("invalid notebook container")
    name, image, identifier = value.get("Name"), value.get("Image"), value.get("Id")
    match = NAME.fullmatch(name[1:] if name.startswith("/") else name) if isinstance(name, str) else None
    if (not match or match[1] != task_id or not isinstance(identifier, str)
            or not CONTAINER_ID.fullmatch(identifier)
            or not isinstance(image, str) or not image.startswith(("brainlife/", "jupyter/"))
            or value.get("Running") is not True or type(value.get("Pid")) is not int or value["Pid"] <= 1
            or not isinstance(value.get("Mounts"), list)):
        raise AttachmentError("container does not match the authorized notebook")
    return {"id": identifier, "name": name, "image": image, "pid": value["Pid"], "mounts": value["Mounts"]}


class Docker:
    def __init__(self, runner=subprocess.run):
        self.runner = runner

    def run(self, arguments):
        try:
            result = self.runner([DOCKER, *arguments], capture_output=True, text=True,
                                 env=storage.SAFE_ENV, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise AttachmentError("could not inspect notebook containers") from None
        if result.returncode or len(result.stdout) > 1024 * 1024:
            raise AttachmentError("could not inspect notebook containers")
        return result.stdout

    def running(self):
        result = {}
        for line in self.run(["ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"]).splitlines():
            fields = line.split()
            if len(fields) != 2 or not CONTAINER_ID.fullmatch(fields[0]):
                continue
            match = NAME.fullmatch(fields[1])
            if match:
                if match[1] in result:
                    raise AttachmentError("multiple containers claim the same notebook task")
                result[match[1]] = fields[0]
        return result

    def inspect(self, identifier, task_id):
        if not CONTAINER_ID.fullmatch(identifier):
            raise AttachmentError("invalid container ID")
        try:
            value = json.loads(self.run(["inspect", "--format", INSPECT, identifier]))
        except (ValueError, TypeError):
            raise AttachmentError("invalid notebook inspection response") from None
        result = container_details(value, task_id)
        if result["id"] != identifier:
            raise AttachmentError("notebook container changed")
        return result


def authorized_metadata(store, task_id, now=None):
    if not storage.object_id(task_id):
        raise AttachmentError("invalid task ID")
    with store.directory("credentials") as directory:
        metadata = store.metadata(directory, task_id)
        if store.inspect_existing(directory, task_id) is None:
            raise AttachmentError("task credentials are no longer available")
    if metadata["Expiration"] - (time.time() if now is None else now) < 60:
        raise AttachmentError("task credentials must be refreshed before attachment")
    return metadata


def eligible_tasks(store):
    # The relay removes revoked metadata. Do not derive authority from Docker
    # names or from a notebook-writable config.json.
    with store.directory("credentials") as directory:
        names = os.listdir(directory)
    result = []
    for name in sorted(names):
        if not name.endswith(".json") or not storage.object_id(name[:-5]):
            continue
        try:
            authorized_metadata(store, name[:-5])
        except (OSError, ValueError, storage.StorageError, AttachmentError):
            continue
        result.append(name[:-5])
    return result


def validated_mounts(metadata, result, root, notebook_specs=()):
    expected = [{key: spec[key] for key in ("source", "mountpoint", "readonly")}
                for spec in storage.mount_specifications(metadata, root)]
    expected.extend(notebook_specs)
    if not isinstance(result, dict) or not isinstance(result.get("mounts"), list):
        raise AttachmentError("invalid managed mount response")
    actual = result["mounts"]
    if len(actual) != len(expected):
        raise AttachmentError("incomplete managed mount response")
    for item in actual:
        if not isinstance(item, dict) or type(item.get("readonly")) is not bool or item not in expected:
            raise AttachmentError("unexpected managed mount response")
    if len({item["mountpoint"] for item in actual}) != len(expected):
        raise AttachmentError("duplicate managed mount destination")
    return expected


def attachment_action(specification, source, destination, mounted, readonly, docker_mount, empty=None):
    same = source.st_dev == destination.st_dev and source.st_ino == destination.st_ino
    if same:
        return "skip" if readonly is specification["readonly"] else "replace"
    if mounted:
        if (isinstance(docker_mount, dict) and docker_mount.get("Type") == "bind"
                and docker_mount.get("Source") == specification["source"]
                and docker_mount.get("Destination") == specification["mountpoint"]):
            return "replace"
        raise AttachmentError("refusing to replace an unmanaged notebook mount")
    if destination.st_uid != 0 or destination.st_mode & 0o022 or not empty:
        raise AttachmentError("notebook mount destination must be root-owned and empty")
    return "attach"


def checked_directory(descriptor):
    information = os.fstat(descriptor)
    if not stat.S_ISDIR(information.st_mode) or information.st_uid != 0 or information.st_mode & 0o022:
        raise AttachmentError("notebook mount parent has unsafe ownership or permissions")


class PinnedContainer:
    def __init__(self, container):
        self.container = container
        self.descriptors = []

    def keep(self, descriptor):
        self.descriptors.append(descriptor)
        return descriptor

    def __enter__(self):
        try:
            process = self.keep(os.open(f"/proc/{self.container['pid']}",
                                       os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
            # Only these kernel-created proc links may be followed. Every path
            # inside the container and managed mount directory uses O_NOFOLLOW.
            user = self.keep(os.open("ns/user", os.O_RDONLY | os.O_CLOEXEC, dir_fd=process))
            host = self.keep(os.open("/proc/1/ns/user", os.O_RDONLY | os.O_CLOEXEC))
            if (os.fstat(user).st_dev, os.fstat(user).st_ino) != (os.fstat(host).st_dev, os.fstat(host).st_ino):
                raise AttachmentError("notebook uses an unexpected user namespace")
            self.namespace = self.keep(os.open("ns/mnt", os.O_RDONLY | os.O_CLOEXEC, dir_fd=process))
            self.root = self.keep(os.open("root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=process))
            checked_directory(self.root)
            descriptor = os.open("mountinfo", os.O_RDONLY | os.O_CLOEXEC, dir_fd=process)
            with os.fdopen(descriptor) as stream:
                contents = stream.read(1024 * 1024 + 1)
            if len(contents) > 1024 * 1024:
                raise AttachmentError("notebook mount table exceeds its size limit")
            self.mounts = {}
            for line in contents.splitlines():
                fields = line.split()
                if len(fields) >= 6:
                    self.mounts[fields[4]] = "ro" in fields[5].split(",")
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        for descriptor in reversed(self.descriptors):
            os.close(descriptor)
        self.descriptors.clear()

    def destination(self, path):
        parts = Path(path).parts
        if ((parts[:3] != ("/", "mnt", "s3") and path not in ('/opt/brainlife', '/run/brainlife'))
                or any(part in (".", "..") for part in parts)):
            raise AttachmentError("invalid notebook mount destination")
        parent = self.root
        for part in parts[1:]:
            checked_directory(parent)
            try:
                descriptor = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            except FileNotFoundError:
                os.mkdir(part, 0o755, dir_fd=parent)
                descriptor = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            parent = self.keep(descriptor)
        return parent

    def source(self, path):
        descriptor = self.keep(os.open('/', os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC))
        parts = Path(path).parts
        if not Path(path).is_absolute() or any(part in ('.', '..') for part in parts):
            raise AttachmentError('invalid managed source')
        for part in parts[1:]:
            checked_directory(descriptor)
            descriptor = self.keep(os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                           dir_fd=descriptor))
        return descriptor

    def plan(self, store, task_id, specifications):
        result = []
        for specification in specifications:
            source = self.source(specification['source'])
            destination = self.destination(specification["mountpoint"])
            target = specification["mountpoint"]
            docker_mount = next((item for item in self.container["mounts"]
                                 if isinstance(item, dict) and item.get("Destination") == target), None)
            mounted = target in self.mounts
            empty = None
            if not mounted:
                checked_directory(destination)
                readable = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=destination)
                try:
                    empty = not os.listdir(readable)
                finally:
                    os.close(readable)
            action = attachment_action(specification, os.fstat(source), os.fstat(destination),
                                       mounted, self.mounts.get(target), docker_mount, empty)
            result.append({"source": source, "destination": destination,
                           "readonly": specification["readonly"], "action": action})
        return result


class MountAttributes(ctypes.Structure):
    _fields_ = [(key, ctypes.c_uint64) for key in ("attr_set", "attr_clr", "propagation", "userns_fd")]


class LinuxMounts:
    def __init__(self):
        if platform.system() != "Linux" or platform.machine() not in ("x86_64", "aarch64"):
            raise AttachmentError("unsupported mount platform")
        self.library = ctypes.CDLL(None, use_errno=True)
        self.library.syscall.restype = ctypes.c_long
        self.library.setns.argtypes = [ctypes.c_int, ctypes.c_int]

    def call(self, number, *arguments):
        result = self.library.syscall(ctypes.c_long(number), *arguments)
        if result < 0:
            raise OSError(ctypes.get_errno(), "mount operation failed")
        return result

    def die_with_parent(self, parent):
        # KillMode=process preserves the separately daemonized s3fs mounts. This
        # short-lived child must not survive a timed-out or killed reconciler.
        self.library.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                                       ctypes.c_ulong, ctypes.c_ulong]
        if self.library.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "could not protect attachment child")
        # Cover the race where the parent exited between fork and prctl.
        if os.getppid() != parent:
            raise AttachmentError("attachment parent exited")

    def clone(self, source, readonly):
        descriptor = self.call(428, ctypes.c_int(source), ctypes.c_char_p(b""),
                               ctypes.c_uint(1 | os.O_CLOEXEC | 0x1000))
        try:
            attributes = MountAttributes(1 if readonly else 0, 0 if readonly else 1, 1 << 18, 0)
            self.call(442, ctypes.c_int(descriptor), ctypes.c_char_p(b""), ctypes.c_uint(0x1000),
                      ctypes.byref(attributes), ctypes.c_size_t(ctypes.sizeof(attributes)))
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    def enter(self, namespace):
        if self.library.setns(namespace, 0x00020000) != 0:
            raise OSError(ctypes.get_errno(), "could not enter notebook mount namespace")

    def attach(self, source, destination):
        self.call(429, ctypes.c_int(source), ctypes.c_char_p(b""), ctypes.c_int(destination),
                  ctypes.c_char_p(b""), ctypes.c_uint(0x4 | 0x40))


def execute_plan(namespace, plans, kernel):
    clones = []
    try:
        for plan in plans:
            if plan["action"] != "skip":
                clones.append((kernel.clone(plan["source"], plan["readonly"]), plan["destination"]))
        if clones:
            kernel.enter(namespace)
            for source, destination in clones:
                kernel.attach(source, destination)
        return len(clones)
    finally:
        for source, _ in clones:
            os.close(source)


def wait_for_child(child, timeout=15):
    deadline = time.monotonic() + timeout
    while True:
        finished, status = os.waitpid(child, os.WNOHANG)
        if finished:
            return status
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    # This child only performs mount syscalls; it has no user data to flush.
    # Bound reaping as well: a kernel operation can be uninterruptible.
    try:
        os.kill(child, signal.SIGKILL)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if os.waitpid(child, os.WNOHANG)[0]:
            break
        time.sleep(0.05)
    raise AttachmentError("notebook mount attachment timed out")


def attach_in_child(namespace, plans):
    if all(plan["action"] == "skip" for plan in plans):
        return 0
    parent = os.getpid()
    child = os.fork()
    if child == 0:
        try:
            kernel = LinuxMounts()
            kernel.die_with_parent(parent)
            execute_plan(namespace, plans, kernel)
        except BaseException:
            os._exit(1)
        os._exit(0)
    status = wait_for_child(child)
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status):
        raise AttachmentError("notebook mount attachment failed")
    return sum(plan["action"] != "skip" for plan in plans)


class Attacher:
    def __init__(self, store=None, helper=None, docker=None, pin=PinnedContainer, attach=attach_in_child):
        self.store = store or storage.Store()
        self.helper = helper or storage.MountHelper(self.store)
        self.docker = docker or Docker()
        self.pin = pin
        self.attach = attach

    def task(self, task_id, running=None):
        metadata = authorized_metadata(self.store, task_id)
        running = self.docker.running() if running is None else running
        if task_id not in running:
            return {"task_id": task_id, "status": "not-running", "attached": 0}
        identifier = running[task_id]
        self.docker.inspect(identifier, task_id)
        workdir = str(storage.WORK_ROOT / metadata["InstanceId"] / task_id)
        response = self.helper.mount(task_id, workdir)
        with self.store.task_lock(task_id, time.monotonic() + 15):
            metadata = authorized_metadata(self.store, task_id)
            specifications = validated_mounts(metadata, response, self.store.root,
                                               storage.notebook_access.specifications(self.store, metadata))
            container = self.docker.inspect(identifier, task_id)
            with self.pin(container) as pinned:
                plans = pinned.plan(self.store, task_id, specifications)
                if self.docker.inspect(identifier, task_id)["pid"] != container["pid"]:
                    raise AttachmentError("notebook restarted during mount preparation")
                attached = self.attach(pinned.namespace, plans)
        return {"task_id": task_id, "status": "attached" if attached else "current", "attached": attached}


def main(arguments=None, attacher=None):
    arguments = sys.argv[1:] if arguments is None else arguments
    try:
        if os.geteuid() != 0:
            raise AttachmentError("administrator access is required")
        if len(arguments) != 1 or (arguments[0] != "--all" and not storage.object_id(arguments[0])):
            raise AttachmentError("expected a task ID or --all")
        manager = attacher or Attacher()
        if arguments[0] != "--all":
            print(json.dumps(manager.task(arguments[0]), separators=(",", ":")))
            return 0
        running = manager.docker.running()
        failures = 0
        for task_id in eligible_tasks(manager.store):
            if task_id not in running:
                continue
            try:
                result = manager.task(task_id, running)
            except (OSError, ValueError, TypeError, storage.StorageError, AttachmentError):
                result = {"task_id": task_id, "status": "attachment-failed"}
                failures += 1
            print(json.dumps(result, separators=(",", ":")))
        return 1 if failures else 0
    except (OSError, ValueError, TypeError, storage.StorageError, AttachmentError):
        print("notebook mount attachment failed; check privileged storage configuration", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
