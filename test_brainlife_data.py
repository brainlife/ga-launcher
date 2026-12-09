"""Exercise urllib's HTTP handler chain with local responses and no network."""

import contextlib
import email.message
import io
import json
import os
from pathlib import Path
import tempfile
import time
import types
import unittest
import urllib.request
import urllib.response
from unittest import mock

import brainlife_data as data
from test_archive_download import tar_bytes, zip_bytes


DATASET = "688283f46caee47c0483e9ca"
PROJECT = "688283f46caee47c0483e9cb"
TASK = "6aeb6b44ec3e8eb8acc81afc"
TOKEN = "test-scoped-capability.secret-token"


class Handler(urllib.request.HTTPHandler):
    def __init__(self, server):
        super().__init__()
        self.server = server

    def http_open(self, request):
        self.server.requests.append((request.selector, dict(request.header_items())))
        code, headers, body = self.server.response
        message = email.message.Message()
        for name, value in headers.items():
            message[name] = value
        response = urllib.response.addinfourl(io.BytesIO(body), message, request.full_url, code)
        response.msg = "local test response"
        return response


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.access = self.root / "access.json"
        self.destination = self.root / "downloads"
        self.write_access()
        self.server = types.SimpleNamespace(requests=[], server_port=12345)
        self.respond(json.dumps({"datasets": [{"_id": DATASET, "name": "example"}], "next_cursor": None}).encode())
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(data, "ACCESS_FILE", self.access).start()
        mock.patch.object(data, "API", f"http://127.0.0.1:{self.server.server_port}/api/warehouse/ga/datasets").start()
        build_opener = urllib.request.build_opener
        mock.patch.object(data.urllib.request, "build_opener", side_effect=lambda *handlers:
                          build_opener(*handlers, Handler(self.server))).start()

    def write_access(self, **changes):
        value = {"token": TOKEN, "project_id": PROJECT, "task_id": TASK, "expires_at": int(time.time()) + 3600}
        value.update(changes)
        self.access.write_text(json.dumps(value))

    def respond(self, body, code=200, **headers):
        self.server.response = (code, headers, body)

    def assert_clean(self):
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_listing_uses_bearer_header_and_reads_rotated_credentials(self):
        with mock.patch.dict(os.environ, {"BRAINLIFE_API_JWT": "do-not-use", "HTTP_PROXY": "http://127.0.0.1:1"}):
            result = data.datasets(25, DATASET)
        self.assertEqual(result["datasets"][0]["_id"], DATASET)
        path, headers = self.server.requests[-1]
        self.assertEqual(path, f"/api/warehouse/ga/datasets?limit=25&cursor={DATASET}")
        self.assertEqual(headers["Authorization"], "Bearer " + TOKEN)
        self.assertNotIn(TOKEN, path)
        replacement = TOKEN + ".renewed"
        self.write_access(token=replacement, expires_at="2099-01-01T00:00:00Z")
        data.datasets()
        self.assertEqual(self.server.requests[-1][1]["Authorization"], "Bearer " + replacement)

    def test_invalid_input_and_expired_capability_never_make_http_requests(self):
        for values in [{"limit": 0}, {"limit": True}, {"limit": 101}, {"cursor": "../token"}]:
            with self.subTest(values=values), self.assertRaises(data.DatasetError):
                data.datasets(**values)
        for values in [{"expires_at": 0}, {"expires_at": float("inf")}, {"expires_at": "tomorrow"},
                       {"token": TOKEN + "\nInjected: value"}, {"project_id": "other"}, {"task_id": "other"}]:
            self.write_access(**values)
            with self.subTest(fields=list(values)), self.assertRaises(data.DatasetError):
                data.datasets()
        self.access.unlink()
        with self.assertRaises(data.DatasetError):
            data.datasets()
        self.assertEqual(self.server.requests, [])

    def test_http_failures_are_sanitized_and_redirects_are_never_followed(self):
        for code in [301, 302, 303, 307, 308, 401, 403, 404, 409, 502, 503, 500]:
            self.respond(TOKEN.encode(), code, Location=f"http://127.0.0.1:{self.server.server_port}/steal")
            before = len(self.server.requests)
            with self.subTest(code=code), self.assertRaises(data.DatasetError) as error:
                data.datasets()
            self.assertNotIn(TOKEN, str(error.exception))
            self.assertEqual(len(self.server.requests), before + 1)
            self.assertTrue(self.server.requests[-1][0].startswith("/api/warehouse/ga/datasets?"))
            if code in data.HTTP_ERRORS:
                self.assertEqual(str(error.exception), data.HTTP_ERRORS[code])

    def test_invalid_oversized_or_incomplete_listings_are_rejected(self):
        for content in [b"not-json", b"[]", b'{"datasets":[],"next_cursor":"invalid"}',
                        b'{"datasets":[1],"next_cursor":null}', b'{"datasets":[]}']:
            self.respond(content)
            with self.subTest(content=content), self.assertRaises(data.DatasetError):
                data.datasets()
        self.respond(b"x" * 100)
        with mock.patch.object(data, "MAX_LIST_BYTES", 50), self.assertRaises(data.DatasetError):
            data.datasets()

    def test_download_accepts_tar_gzip_zip_and_keeps_wrapper(self):
        fixtures = [tar_bytes([("wrapper/data.txt", b"data")]),
                    tar_bytes([("wrapper/data.txt", b"data")], True),
                    zip_bytes([("wrapper/data.txt", b"data")])]
        for index, fixture in enumerate(fixtures):
            self.respond(fixture, **{"Content-Length": str(len(fixture))})
            parent = self.destination / str(index)
            target = data.download(DATASET, parent)
            self.assertEqual(target, parent.resolve() / DATASET)
            self.assertEqual((target / "wrapper/data.txt").read_bytes(), b"data")
            self.assertEqual(list(parent.iterdir()), [target])
            self.assertEqual(self.server.requests[-1][0], f"/api/warehouse/ga/datasets/{DATASET}/download")
            self.assertEqual(self.server.requests[-1][1]["Authorization"], "Bearer " + TOKEN)

    def test_content_length_and_streaming_size_limits_cleanup(self):
        fixture = tar_bytes([("data", b"value")])
        cases = [(fixture, {"Content-Length": str(len(fixture))}, 100),
                 (fixture, {}, 100), (fixture, {"Content-Length": "invalid"}, 100000),
                 (fixture, {"Content-Length": str(len(fixture) + 20)}, 100000)]
        for body, headers, limit in cases:
            with self.subTest(headers=headers, limit=limit):
                self.respond(body, **headers)
                with self.assertRaises(data.DatasetError):
                    data.download(DATASET, self.destination, max_download_bytes=limit)
                self.assert_clean()

    def test_unsafe_damaged_or_over_limit_archives_leave_no_partial_dataset(self):
        cases = [(tar_bytes([("../escape", b"unsafe")]), {}), (b"not-an-archive", {}),
                 (zip_bytes([("large", b"x" * 100)]), {"max_extracted_bytes": 99}),
                 (tar_bytes([("one", b"1"), ("two", b"2")]), {"max_files": 1})]
        for fixture, options in cases:
            with self.subTest(options=options):
                self.respond(fixture)
                with self.assertRaises(data.DatasetError):
                    data.download(DATASET, self.destination, **options)
                self.assert_clean()
        self.assertFalse((self.root / "escape").exists())

    def test_existing_dataset_is_preserved_without_requesting_download(self):
        target = self.destination / DATASET
        target.mkdir(parents=True)
        (target / "keep").write_text("unchanged")
        with self.assertRaises(data.DatasetError):
            data.download(DATASET, self.destination)
        self.assertEqual((target / "keep").read_text(), "unchanged")
        self.assertEqual(self.server.requests, [])

    def test_cancellation_removes_partial_archive_and_payload(self):
        self.respond(tar_bytes([("data", b"complete")]))
        with mock.patch.object(data, "extract_archive", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            data.download(DATASET, self.destination)
        self.assert_clean()

    def test_invalid_download_arguments_do_not_make_requests(self):
        for options in [{"max_download_bytes": 0}, {"max_extracted_bytes": True}, {"max_files": -1},
                        {"timeout": 0}, {"timeout": float("inf")}]:
            with self.subTest(options=options), self.assertRaises(data.DatasetError):
                data.download(DATASET, self.destination, **options)
        with self.assertRaises(data.DatasetError):
            data.download("../escape", self.destination)
        self.assertEqual(self.server.requests, [])

    def test_cli_reports_only_sanitized_errors(self):
        self.respond(TOKEN.encode(), 401)
        errors = io.StringIO()
        with mock.patch("sys.argv", ["brainlife_data", "list"]), contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
            data.main()
        self.assertIn("credentials have expired", errors.getvalue())
        self.assertNotIn(TOKEN, errors.getvalue())


if __name__ == "__main__":
    unittest.main()
