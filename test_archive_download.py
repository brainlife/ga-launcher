"""Archive security tests use real stdlib archive readers and local fixtures."""

import io
import errno
import os
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import types
import unittest
from unittest import mock
import warnings
import zipfile

import archive_download as archives


def tar_bytes(entries, compressed=False):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz" if compressed else "w") as archive:
        for name, content in entries:
            member = tarfile.TarInfo(name) if isinstance(name, str) else name
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return output.getvalue()


def zip_bytes(entries):
    output = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        warnings.simplefilter("ignore", UserWarning)
        for name, content in entries:
            archive.writestr(name, content)
    return output.getvalue()


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.archive = self.root / "archive"
        self.destination = self.root / "dataset"
        self.destination.mkdir()

    def extract(self, content, max_bytes=10000, max_files=100):
        self.archive.write_bytes(content)
        archives.extract_archive(self.archive, self.destination, max_bytes, max_files)

    def test_tar_gzip_and_zip_preserve_wrapper_directories_and_private_files(self):
        entries = [("wrapper/data.txt", b"dataset contents")]
        for fixture in [tar_bytes(entries), tar_bytes(entries, True), zip_bytes(entries)]:
            with self.subTest(signature=fixture[:4]):
                self.extract(fixture)
                target = self.destination / "wrapper" / "data.txt"
                self.assertEqual(target.read_bytes(), b"dataset contents")
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                target.unlink()

    def test_root_directory_entry_and_later_explicit_parent_are_supported(self):
        root, wrapper = tarfile.TarInfo("./"), tarfile.TarInfo("./wrapper/")
        root.type = wrapper.type = tarfile.DIRTYPE
        self.extract(tar_bytes([(root, b""), ("./wrapper/data", b"contents"), (wrapper, b"")]))
        self.assertEqual((self.destination / "wrapper/data").read_bytes(), b"contents")

    def test_unsafe_paths_are_rejected_for_each_archive_type(self):
        for name in ["../outside", "wrapper/../../outside", "/absolute", "\\absolute",
                     "wrapper\\..\\outside", "C:/absolute", "wrapper//file"]:
            for builder in [tar_bytes, zip_bytes]:
                with self.subTest(name=name, builder=builder.__name__):
                    with self.assertRaises(archives.ArchiveError):
                        self.extract(builder([(name, b"secret")]))
        self.assertEqual(list(self.destination.iterdir()), [])
        self.assertFalse((self.root / "outside").exists())

    def test_tar_links_devices_fifo_and_sparse_entries_are_rejected(self):
        for kind in [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
                     tarfile.FIFOTYPE, tarfile.GNUTYPE_SPARSE]:
            with self.subTest(kind=kind):
                member = tarfile.TarInfo("unsafe")
                member.type = kind
                member.linkname = "/outside"
                with self.assertRaises(archives.ArchiveError):
                    self.extract(tar_bytes([(member, b"")]))

    def test_pax_sparse_and_oversize_extended_metadata_are_rejected(self):
        for headers in [{"GNU.sparse.map": "0,1"}, {"SCHILY.realsize": "1000"},
                        {"comment": "x" * (archives.CHUNK + 1)}]:
            member = tarfile.TarInfo("unsafe")
            member.pax_headers = headers
            with self.subTest(keys=list(headers)), self.assertRaises(archives.ArchiveError):
                self.extract(tar_bytes([(member, b"x")]))

    def test_zip_symlinks_devices_and_encryption_are_rejected(self):
        for mode in [stat.S_IFLNK | 0o777, stat.S_IFCHR | 0o600, stat.S_IFIFO | 0o600]:
            member = zipfile.ZipInfo("unsafe")
            member.create_system = 3
            member.external_attr = mode << 16
            with self.subTest(mode=mode), self.assertRaises(archives.ArchiveError):
                self.extract(zip_bytes([(member, b"/outside")]))
        content = bytearray(zip_bytes([("encrypted", b"contents")]))
        struct.pack_into("<H", content, 6, 1)
        struct.pack_into("<H", content, content.index(b"PK\x01\x02") + 8, 1)
        with self.assertRaises(archives.ArchiveError):
            self.extract(content)

    def test_zip_embedded_null_and_bad_crc_are_rejected(self):
        content = zip_bytes([("safeXjunk", b"unique-contents")])
        with self.assertRaises(archives.ArchiveError):
            self.extract(content.replace(b"safeXjunk", b"safe\0junk"))
        with self.assertRaises(archives.ArchiveError):
            self.extract(content.replace(b"unique-contents", b"broken-contents"))

    def test_duplicate_paths_and_file_parent_conflicts_are_rejected(self):
        entries = [[("same", b"one"), ("same", b"two")],
                   [("same", b"one"), ("./same", b"two")],
                   [("parent", b"one"), ("parent/child", b"two")],
                   [("parent/child", b"one"), ("parent", b"two")]]
        for index, members in enumerate(entries):
            for builder in [tar_bytes, zip_bytes]:
                with self.subTest(index=index, builder=builder.__name__):
                    target = self.root / f"output-{index}-{builder.__name__}"
                    target.mkdir()
                    self.archive.write_bytes(builder(members))
                    with self.assertRaises(archives.ArchiveError):
                        archives.extract_archive(self.archive, target, 1000, 100)

    def test_expanded_size_and_file_count_are_bounded(self):
        for builder in [tar_bytes, zip_bytes]:
            with self.subTest(builder=builder.__name__):
                with self.assertRaises(archives.ArchiveError):
                    self.extract(builder([("large", b"x" * 100)]), max_bytes=99)
                with self.assertRaises(archives.ArchiveError):
                    self.extract(builder([("one", b"x"), ("two", b"y")]), max_files=1)
                (self.destination / "one").unlink(missing_ok=True)

    def test_extreme_path_depth_is_rejected_before_creating_directories(self):
        for builder in [tar_bytes, zip_bytes]:
            with self.subTest(builder=builder.__name__), self.assertRaises(archives.ArchiveError):
                self.extract(builder([("nested/" * 1000 + "file", b"contents")]))
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_invalid_or_truncated_archives_are_rejected(self):
        for content in [b"not an archive", tar_bytes([("file", b"x" * 1000)])[:600]]:
            with self.subTest(length=len(content)), self.assertRaises(archives.ArchiveError):
                self.extract(content)

    def test_atomic_publish_never_replaces_existing_files_directories_or_symlinks(self):
        (self.destination / "complete").write_text("new contents")
        for name in ["directory", "file", "symlink"]:
            target = self.root / name
            if name == "directory":
                target.mkdir()
            elif name == "file":
                target.write_text("keep")
            else:
                target.symlink_to(self.root / "missing")
            with self.subTest(kind=name), self.assertRaises(archives.ArchiveError) as error:
                archives.publish_directory(self.destination, target)
            self.assertEqual(error.exception.reason, "exists")
            self.assertTrue(os.path.lexists(target))
            self.assertTrue((self.destination / "complete").exists())
        target = self.root / "published"
        archives.publish_directory(self.destination, target)
        self.assertEqual((target / "complete").read_text(), "new contents")
        self.assertFalse(self.destination.exists())

    def unsupported_rename(self, failure=errno.EINVAL):
        def rename(*_):
            archives.ctypes.set_errno(failure)
            return -1
        return mock.patch.object(archives.ctypes, "CDLL", return_value=types.SimpleNamespace(renameat2=rename))

    def test_unsupported_no_replace_uses_exclusive_reservation_and_complete_rename(self):
        for failure in {errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}:
            source, target = self.root / f"source-{failure}", self.root / f"target-{failure}"
            source.mkdir()
            (source / "complete").write_bytes(b"complete dataset")
            with self.subTest(errno=failure), self.unsupported_rename(failure):
                archives.publish_directory(source, target)
            self.assertEqual((target / "complete").read_bytes(), b"complete dataset")
            self.assertFalse(source.exists())

    def test_fallback_does_not_replace_preexisting_targets(self):
        for kind in ["empty", "nonempty", "file", "symlink"]:
            target = self.root / kind
            if kind in ("empty", "nonempty"):
                target.mkdir()
                if kind == "nonempty":
                    (target / "keep").write_text("preserve")
            elif kind == "file":
                target.write_text("preserve")
            else:
                target.symlink_to(self.root / "missing")
            with self.subTest(kind=kind), self.unsupported_rename(), mock.patch.object(archives.os, "rename") as rename:
                with self.assertRaises(archives.ArchiveError) as error:
                    archives.publish_directory(self.destination, target)
                self.assertEqual(error.exception.reason, "exists")
                rename.assert_not_called()
            self.assertTrue(os.path.lexists(target))
        self.assertEqual((self.root / "nonempty/keep").read_text(), "preserve")
        self.assertEqual((self.root / "file").read_text(), "preserve")

    def test_permission_failure_does_not_attempt_fallback(self):
        with self.unsupported_rename(errno.EACCES), mock.patch.object(archives, "reserved_rename") as fallback:
            with self.assertRaises(archives.ArchiveError):
                archives.publish_directory(self.destination, self.root / "target")
            fallback.assert_not_called()

    def test_fallback_failure_or_cancellation_removes_only_empty_reservation(self):
        for failure in [OSError("rename failed"), KeyboardInterrupt()]:
            target = self.root / "failed"
            expected = KeyboardInterrupt if isinstance(failure, KeyboardInterrupt) else archives.ArchiveError
            with self.unsupported_rename(), mock.patch.object(archives.os, "rename", side_effect=failure):
                with self.assertRaises(expected):
                    archives.publish_directory(self.destination, target)
            self.assertFalse(target.exists())
            self.assertTrue(self.destination.exists())

    def test_replaced_reservation_is_detected_and_foreign_data_preserved(self):
        target = self.root / "replaced"
        def replace_reservation(_):
            target.rmdir()
            target.mkdir()
            (target / "foreign").write_text("preserve")
            return []
        with self.unsupported_rename(), mock.patch.object(archives.os, "listdir", side_effect=replace_reservation), \
                mock.patch.object(archives.os, "rename") as rename:
            with self.assertRaises(archives.ArchiveError):
                archives.publish_directory(self.destination, target)
            rename.assert_not_called()
        self.assertEqual((target / "foreign").read_text(), "preserve")
        self.assertTrue(self.destination.exists())

    def test_cleanup_preserves_foreign_contents_added_to_own_reservation(self):
        target = self.root / "modified"
        def fail_after_modification(*_, **__):
            (target / "foreign").write_text("preserve")
            raise OSError("rename failed")
        with self.unsupported_rename(), mock.patch.object(archives.os, "rename", side_effect=fail_after_modification):
            with self.assertRaises(archives.ArchiveError):
                archives.publish_directory(self.destination, target)
        self.assertEqual((target / "foreign").read_text(), "preserve")
        self.assertTrue(self.destination.exists())


if __name__ == "__main__":
    unittest.main()
