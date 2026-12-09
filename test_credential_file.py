"""Compile and load the real s3fs credential ABI; all credentials are dummy data."""

import ctypes
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest


SOURCE = Path(__file__).with_name("credential_file.cpp")
ACCESS = "ASIATEST000000000001"
SECRET = "testSecret00000000000000000000000000000001"
TOKEN = "testSessionToken00000000000000000000000001+/="
FREE = ctypes.CDLL(None).free
FREE.argtypes = [ctypes.c_void_p]
FREE.restype = None


class Provider:
    def __init__(self, path):
        self.library = ctypes.CDLL(str(path))
        self.library.VersionS3fsCredential.argtypes = [ctypes.c_bool]
        self.library.VersionS3fsCredential.restype = ctypes.c_char_p
        self.library.InitS3fsCredential.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
        self.library.InitS3fsCredential.restype = ctypes.c_bool
        self.library.FreeS3fsCredential.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        self.library.FreeS3fsCredential.restype = ctypes.c_bool
        self.library.UpdateS3fsCredential.argtypes = [
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_longlong),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.library.UpdateS3fsCredential.restype = ctypes.c_bool

    @staticmethod
    def read_and_free(pointer):
        if not pointer.value:
            return None
        try:
            return ctypes.string_at(pointer.value).decode("ascii")
        finally:
            FREE(pointer)

    def initialize(self, path):
        error = ctypes.c_void_p()
        result = self.library.InitS3fsCredential(os.fsencode(path) if path is not None else None, ctypes.byref(error))
        return result, self.read_and_free(error)

    def release(self):
        error = ctypes.c_void_p()
        result = self.library.FreeS3fsCredential(ctypes.byref(error))
        return result, self.read_and_free(error)

    def update(self):
        access, secret, token, error = (ctypes.c_void_p() for _ in range(4))
        expiration = ctypes.c_longlong()
        result = self.library.UpdateS3fsCredential(
            ctypes.byref(access), ctypes.byref(secret), ctypes.byref(token),
            ctypes.byref(expiration), ctypes.byref(error),
        )
        return result, {
            "access": self.read_and_free(access), "secret": self.read_and_free(secret),
            "token": self.read_and_free(token), "expiration": expiration.value,
            "error": self.read_and_free(error),
        }


class CredentialFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("c++")
        if not compiler:
            raise RuntimeError("A C++14 compiler is required")
        cls.build_directory = tempfile.TemporaryDirectory()
        cls.build = Path(cls.build_directory.name).resolve()
        cls.production = cls.build / "production.so"
        cls.fixture = cls.build / "fixture.so"
        base = [
            compiler, "-std=c++14", "-O2", "-fPIC", "-shared", "-fvisibility=hidden",
            "-pthread", "-Wall", "-Wextra", "-Werror", str(SOURCE),
        ]
        # Production is always built with root ownership. The fixture-only build
        # substitutes our UID so non-root developers can test real filesystem I/O.
        subprocess.run([*base, "-o", str(cls.production)], check=True, capture_output=True, text=True)
        subprocess.run([
            *base, f"-DBRAINLIFE_CREDENTIAL_OWNER_UID={os.geteuid()}", "-o", str(cls.fixture),
        ], check=True, capture_output=True, text=True)
        cls.provider = Provider(cls.fixture)

    @classmethod
    def tearDownClass(cls):
        cls.build_directory.cleanup()

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.root.chmod(0o700)
        self.path = self.root / "6aeb6b44ec3e8eb8acc81afc"
        self.expiration = int(time.time()) + 7200
        self.write_credentials()
        self.assertEqual(self.provider.initialize(self.path), (True, None))
        self.addCleanup(self.provider.release)

    def write_credentials(self, access=ACCESS, secret=SECRET, token=TOKEN, expiration=None, path=None):
        path = path or self.path
        path.write_text(f"{access}\n{secret}\n{token}\n{self.expiration if expiration is None else expiration}\n")
        path.chmod(0o600)

    def assert_rejected(self):
        result, values = self.provider.update()
        self.assertFalse(result)
        self.assertIsNone(values["access"])
        self.assertIsNone(values["secret"])
        self.assertIsNone(values["token"])
        self.assertEqual(values["expiration"], 0)
        self.assertTrue(values["error"])
        self.assertLess(len(values["error"]), 200)
        self.assertNotIn(SECRET, values["error"])
        self.assertNotIn(TOKEN, values["error"])

    def test_real_abi_returns_session_and_epoch_with_caller_owned_allocations(self):
        result, values = self.provider.update()
        self.assertTrue(result, values["error"])
        self.assertEqual(values, {
            "access": ACCESS, "secret": SECRET, "token": TOKEN,
            "expiration": self.expiration, "error": None,
        })
        self.assertIn(b"brainlife-ga", self.provider.library.VersionS3fsCredential(False))

    def test_atomic_rotation_is_loaded_without_reinitialization(self):
        self.assertTrue(self.provider.update()[0])
        replacement = self.root / "replacement"
        self.write_credentials(token=TOKEN + "rotated", expiration=self.expiration + 1800, path=replacement)
        replacement.replace(self.path)
        result, values = self.provider.update()
        self.assertTrue(result, values["error"])
        self.assertEqual(values["token"], TOKEN + "rotated")
        self.assertEqual(values["expiration"], self.expiration + 1800)

    def test_missing_file_is_rejected(self):
        self.path.unlink()
        self.assert_rejected()

    def test_file_symlink_is_rejected(self):
        target = self.root / "real"
        self.path.rename(target)
        self.path.symlink_to(target)
        self.assert_rejected()

    def test_parent_symlink_is_rejected(self):
        actual = self.root / "real-directory"
        actual.mkdir(mode=0o700)
        self.path.rename(actual / self.path.name)
        linked = self.root / "linked-directory"
        linked.symlink_to(actual, target_is_directory=True)
        self.assertTrue(self.provider.initialize(linked / self.path.name)[0])
        self.assert_rejected()

    def test_hardlinked_file_is_rejected(self):
        os.link(self.path, self.root / "another-link")
        self.assert_rejected()

    def test_writable_parent_is_rejected(self):
        self.root.chmod(0o770)
        self.addCleanup(self.root.chmod, 0o700)
        self.assert_rejected()

    def test_permissions_must_be_exactly_owner_read_write(self):
        for mode in [0o400, 0o640, 0o604, 0o666, 0o700, 0o4600]:
            with self.subTest(mode=oct(mode)):
                self.path.chmod(mode)
                # Some development sandboxes strip setuid immediately. The
                # production/root run exercises this bit when it is retained.
                if mode == 0o4600 and self.path.stat().st_mode & 0o7777 == 0o600:
                    continue
                self.assert_rejected()

    def test_nonregular_files_are_rejected_without_blocking(self):
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        self.assert_rejected()
        self.path.unlink()
        self.path.mkdir(mode=0o700)
        self.assert_rejected()

    def test_expired_nearly_expired_and_excessive_sessions_are_rejected(self):
        for expiration in [int(time.time()) - 1, int(time.time()) + 30, int(time.time()) + 37 * 3600]:
            with self.subTest(expiration=expiration):
                self.write_credentials(expiration=expiration)
                self.assert_rejected()

    def test_malformed_expiration_is_rejected(self):
        for expiration in ["", "tomorrow", "-1", "123.4", "9" * 100, "123\nextra"]:
            with self.subTest(expiration=expiration):
                self.write_credentials(expiration=expiration)
                self.assert_rejected()

    def test_missing_extra_and_oversized_fields_are_rejected(self):
        for content in ["", "only-one-line", "\n\n\n\n", "x" * 16385,
                        f"{ACCESS}\n{SECRET}\n{TOKEN}\n{self.expiration}\nextra\n"]:
            with self.subTest(length=len(content)):
                self.path.write_text(content)
                self.assert_rejected()

    def test_long_term_keys_control_characters_and_invalid_tokens_are_rejected(self):
        for changes in [
            {"access": "AKIA" + ACCESS[4:]}, {"secret": ""}, {"token": ""},
            {"token": TOKEN + "\x00"}, {"token": TOKEN + " "}, {"secret": SECRET + "\r"},
        ]:
            with self.subTest(changes=list(changes)):
                self.write_credentials(**changes)
                self.assert_rejected()

    def test_optional_trailing_newline(self):
        self.path.write_text(self.path.read_text().rstrip("\n"))
        self.assertTrue(self.provider.update()[0])

    def test_invalid_paths_are_rejected_without_exposing_them(self):
        for path in [None, "relative", "/", "/tmp/../secret", "/tmp//secret", "/tmp/./secret", "/tmp/secret\n"]:
            with self.subTest(path=path):
                result, error = self.provider.initialize(path)
                self.assertFalse(result)
                self.assertEqual(error, "Credential provider requires a safe absolute file path")

    def test_released_provider_cannot_return_credentials(self):
        self.assertEqual(self.provider.release(), (True, None))
        self.assert_rejected()

    def test_null_output_argument_is_rejected(self):
        secret, token, error = (ctypes.c_void_p() for _ in range(3))
        expiration = ctypes.c_longlong()
        result = self.provider.library.UpdateS3fsCredential(
            None, ctypes.byref(secret), ctypes.byref(token), ctypes.byref(expiration), ctypes.byref(error),
        )
        self.assertFalse(result)
        self.assertEqual(Provider.read_and_free(error), "Credential output arguments are required")

    def test_production_build_requires_root(self):
        production = Provider(self.production)
        result, error = production.initialize(self.path)
        if os.geteuid() == 0:
            self.assertTrue(result, error)
            self.assertTrue(production.update()[0])
        else:
            self.assertFalse(result)
            self.assertEqual(error, "Credential provider must run as the mount operator")
        production.release()

    @unittest.skipUnless(os.geteuid() == 0, "Checking another owner's file requires root")
    def test_another_owners_file_is_rejected(self):
        os.chown(self.path, 1, 1)
        self.assert_rejected()


if __name__ == "__main__":
    unittest.main()
