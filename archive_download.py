"""Extract dataset archives into a private staging directory without trusting paths."""

import ctypes
import errno
import os
from pathlib import Path
import re
import stat
import tarfile
import zipfile


CHUNK = 1024 * 1024


class ArchiveError(Exception):
    def __init__(self, reason="invalid"):
        self.reason = reason
        super().__init__("dataset archive could not be extracted")


class BoundedTarInfo(tarfile.TarInfo):
    def _proc_member(self, archive):
        # tarfile reads extended headers in memory before yielding a member.
        # Bound those headers independently of ordinary streamed file content.
        extensions = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME,
                      tarfile.GNUTYPE_LONGLINK, tarfile.SOLARIS_XHDTYPE)
        if self.type in extensions and self.size > CHUNK:
            raise ArchiveError("limit")
        return super()._proc_member(archive)


class Extractor:
    def __init__(self, destination, max_bytes, max_files):
        self.destination = Path(destination)
        self.max_bytes = max_bytes
        self.max_files = max_files
        self.bytes = 0
        self.entries = {}
        self.parents = set()

    def entry(self, name, directory, size):
        if (not isinstance(name, str) or "\\" in name or "\0" in name
                or name.startswith("/") or re.match(r"[A-Za-z]:", name)):
            raise ArchiveError("unsafe")
        parts = name.rstrip("/").split("/")
        if any(part in ("..", "") for part in parts):
            raise ArchiveError("unsafe")
        parts = [part for part in parts if part != "."]
        # Keep staging and cancellation cleanup bounded even for archive paths
        # containing thousands of nested directories.
        if len(parts) > 64 or len(name.encode("utf-8")) > 4096:
            raise ArchiveError("limit")
        path = "/".join(parts)
        if (not parts and not directory) or path in self.entries:
            raise ArchiveError("unsafe")
        if len(self.entries) >= self.max_files:
            raise ArchiveError("limit")
        if type(size) is not int or size < 0 or (directory and size != 0):
            raise ArchiveError("invalid")
        if size > self.max_bytes - self.bytes:
            raise ArchiveError("limit")
        if not directory and path in self.parents:
            raise ArchiveError("unsafe")
        for index in range(1, len(parts)):
            parent = "/".join(parts[:index])
            if self.entries.get(parent) == "file":
                raise ArchiveError("unsafe")
            self.parents.add(parent)
        self.entries[path] = "directory" if directory else "file"
        target = self.destination.joinpath(*parts)
        if directory:
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
        else:
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return target

    def copy(self, source, target, size):
        remaining = size
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            while remaining:
                chunk = source.read(min(CHUNK, remaining))
                if not chunk or len(chunk) > remaining:
                    raise ArchiveError("invalid")
                output.write(chunk)
                remaining -= len(chunk)
                self.bytes += len(chunk)
            # Reading through EOF also verifies the CRC for a ZIP member.
            if source.read(1):
                raise ArchiveError("invalid")


def extract_archive(archive_path, destination, max_bytes, max_files):
    extractor = Extractor(destination, max_bytes, max_files)
    try:
        if zipfile.is_zipfile(archive_path):
            with zipfile.ZipFile(archive_path) as archive:
                if len(archive.infolist()) > max_files:
                    raise ArchiveError("limit")
                for member in archive.infolist():
                    directory = member.is_dir()
                    mode = member.external_attr >> 16
                    kind = stat.S_IFMT(mode)
                    expected = stat.S_IFDIR if directory else stat.S_IFREG
                    if member.flag_bits & 1 or kind not in (0, expected) or member.orig_filename != member.filename:
                        raise ArchiveError("unsafe")
                    target = extractor.entry(member.filename, directory, member.file_size)
                    if not directory:
                        with archive.open(member) as source:
                            extractor.copy(source, target, member.file_size)
        else:
            with tarfile.open(archive_path, mode="r:*", tarinfo=BoundedTarInfo) as archive:
                for member in archive:
                    if (not member.isdir() and not member.isreg()) or member.issparse() or any(
                            key.startswith("GNU.sparse") or key == "SCHILY.realsize" for key in member.pax_headers):
                        raise ArchiveError("unsafe")
                    target = extractor.entry(member.name, member.isdir(), member.size)
                    if member.isreg():
                        with archive.extractfile(member) as source:
                            extractor.copy(source, target, member.size)
    except ArchiveError:
        raise
    except (OSError, ValueError, EOFError, RuntimeError, NotImplementedError, tarfile.TarError, zipfile.BadZipFile):
        raise ArchiveError("invalid") from None


def reserved_rename(source, target):
    """Reserve a new destination before ordinary rename on older filesystems.

    An empty reservation can briefly be visible. Competing downloads cannot
    reserve the same name, and rename cannot replace a nonempty directory,
    file, or symlink. Never recursively remove a reservation after a failure.
    """
    source, target = Path(source), Path(target)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open(target.parent, flags)
    reservation = None
    reserved = None
    try:
        try:
            os.mkdir(target.name, 0o700, dir_fd=parent)
        except FileExistsError:
            raise ArchiveError("exists") from None
        reservation = os.open(target.name, flags, dir_fd=parent)
        reserved = os.fstat(reservation)
        try:
            if os.listdir(reservation):
                raise ArchiveError("exists")
            current = os.stat(target.name, dir_fd=parent, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (reserved.st_dev, reserved.st_ino):
                raise ArchiveError("exists")
            source_parent = os.open(source.parent, flags)
            try:
                os.rename(source.name, target.name, src_dir_fd=source_parent, dst_dir_fd=parent)
            finally:
                os.close(source_parent)
        except BaseException:
            try:
                current = os.stat(target.name, dir_fd=parent, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == (reserved.st_dev, reserved.st_ino):
                    os.rmdir(target.name, dir_fd=parent)
            except OSError:
                pass  # Preserve anything concurrently added or substituted.
            raise
    finally:
        if reservation is not None:
            os.close(reservation)
        os.close(parent)


def publish_directory(source, target):
    """Publish without overwriting data; reserve first if no-replace is unsupported."""
    library = ctypes.CDLL(None, use_errno=True)
    if hasattr(library, "renameat2"):
        rename = library.renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(-100, os.fsencode(source), -100, os.fsencode(target), 1)
    elif hasattr(library, "renamex_np"):
        rename = library.renamex_np
        rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        result = rename(os.fsencode(source), os.fsencode(target), 4)
    else:
        result = -1
        ctypes.set_errno(errno.ENOSYS)
    if result:
        failure = ctypes.get_errno()
        if failure in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
            try:
                reserved_rename(source, target)
                return
            except OSError:
                raise ArchiveError("publish") from None
        reason = "exists" if failure in (errno.EEXIST, errno.ENOTEMPTY) else "publish"
        raise ArchiveError(reason)
