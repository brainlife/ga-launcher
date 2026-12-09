"""List and download this notebook's authorized project datasets using stdlib Python."""

import datetime
import http.client
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from archive_download import ArchiveError, CHUNK, extract_archive, publish_directory


ACCESS_FILE = Path("/run/brainlife/access.json")
API = "https://brainlife.io/api/warehouse/ga/datasets"
DEFAULT_LIMIT = 20 * 1024 ** 3
MAX_LIST_BYTES = 8 * 1024 ** 2
OBJECT_ID = re.compile(r"[a-f0-9]{24}\Z")
HTTP_ERRORS = {
    401: "Notebook dataset credentials have expired; ask the resource administrator to refresh access.",
    403: "Access to these project datasets is no longer authorized.",
    404: "Dataset was not found in this notebook's authorized project.",
    409: "This dataset's storage backend does not support downloads.",
    502: "Dataset storage could not serve this download; try again later.",
    503: "Dataset authorization or storage is temporarily unavailable; try again later.",
}
ARCHIVE_ERRORS = {
    "limit": "Dataset archive exceeds the extraction size or file-count limit.",
    "unsafe": "Dataset archive contains unsafe or conflicting paths or file types.",
    "invalid": "Dataset archive is invalid, damaged, or unsupported.",
    "exists": "Dataset destination already exists; choose another directory.",
    "platform": "This platform cannot safely publish a completed dataset directory.",
    "publish": "Could not publish the completed dataset directory.",
}


class DatasetError(Exception):
    """A safe, user-facing error that contains no credentials or server response."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def access_token():
    try:
        with ACCESS_FILE.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError()
        value = json.loads(raw)
        token = value["token"]
        if (not isinstance(token, str) or not 16 <= len(token) <= 32768
                or not re.fullmatch(r"[A-Za-z0-9._~-]+", token)
                or any(not isinstance(value[key], str) or not OBJECT_ID.fullmatch(value[key])
                       for key in ("project_id", "task_id"))):
            raise ValueError()
        expires = value["expires_at"]
        if isinstance(expires, str):
            moment = datetime.datetime.fromisoformat(expires.replace("Z", "+00:00"))
            if moment.tzinfo is None:
                raise ValueError()
            expires = moment.timestamp()
        if type(expires) not in (int, float) or not math.isfinite(expires) or not expires > time.time():
            raise ValueError()
        return token
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        raise DatasetError("Notebook dataset credentials are missing or expired; ask the resource administrator to refresh access.") from None


def request(path, timeout):
    token = access_token()  # Read each time so renewed credentials take effect.
    operation = urllib.request.Request(API + path, headers={"Authorization": "Bearer " + token})
    # Ignore environment proxy settings; capability headers go only to Brainlife.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(operation, timeout=timeout)
        if response.status != 200:
            response.close()
            raise DatasetError("Dataset service returned an unexpected response.")
        return response
    except urllib.error.HTTPError as error:
        error.close()
        message = "Dataset service redirects are not allowed." if 300 <= error.code < 400 else HTTP_ERRORS.get(
            error.code, "Dataset request was rejected by the service.")
        raise DatasetError(message) from None
    except (OSError, urllib.error.URLError, http.client.HTTPException):
        raise DatasetError("Could not connect to the dataset service; try again later.") from None


def datasets(limit=100, cursor=None):
    """Return {'datasets': [...], 'next_cursor': ...} for this notebook's project."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise DatasetError("Dataset list limit must be an integer between 1 and 100.")
    parameters = {"limit": limit}
    if cursor is not None:
        if not isinstance(cursor, str) or not OBJECT_ID.fullmatch(cursor):
            raise DatasetError("Dataset cursor must be the next_cursor from a previous result.")
        parameters["cursor"] = cursor
    try:
        with request("?" + urllib.parse.urlencode(parameters), 60) as response:
            content = response.read(MAX_LIST_BYTES + 1)
        if len(content) > MAX_LIST_BYTES:
            raise ValueError()
        result = json.loads(content)
        if (not isinstance(result, dict) or not isinstance(result.get("datasets"), list)
                or any(not isinstance(item, dict) for item in result["datasets"])
                or "next_cursor" not in result or (result["next_cursor"] is not None and (
                    not isinstance(result["next_cursor"], str) or not OBJECT_ID.fullmatch(result["next_cursor"])))):
            raise ValueError()
        return result
    except DatasetError:
        raise
    except (OSError, ValueError, TypeError, RecursionError, http.client.HTTPException):
        raise DatasetError("Dataset service returned an invalid or incomplete listing.") from None


def download(dataset_id, directory="data", *, max_download_bytes=DEFAULT_LIMIT,
             max_extracted_bytes=DEFAULT_LIMIT, max_files=100000, timeout=60):
    """Download into directory/dataset_id, refusing overwrites and unsafe archives.

    Byte and file-count limits may be increased explicitly for larger datasets.
    Archive wrapper directories are retained; files are never flattened.
    """
    if not isinstance(dataset_id, str) or not OBJECT_ID.fullmatch(dataset_id):
        raise DatasetError("Dataset ID must be a 24-character hexadecimal ID.")
    if any(type(value) is not int or value <= 0 for value in (max_download_bytes, max_extracted_bytes, max_files)):
        raise DatasetError("Download, extraction, and file-count limits must be positive integers.")
    if type(timeout) not in (int, float) or not 0 < timeout <= 3600:
        raise DatasetError("Network timeout must be greater than zero and at most 3600 seconds.")
    try:
        parent = Path(directory).expanduser().resolve()
        parent.mkdir(parents=True, exist_ok=True)
        target = parent / dataset_id
        if os.path.lexists(target):
            raise DatasetError(ARCHIVE_ERRORS["exists"])
        with tempfile.TemporaryDirectory(prefix=".brainlife-", dir=parent) as temporary:
            staging = Path(temporary)
            archive_path = staging / "download"
            payload = staging / "dataset"
            payload.mkdir(mode=0o700)
            with request("/" + dataset_id + "/download", timeout) as response:
                header = response.headers.get("Content-Length")
                if header is not None and not re.fullmatch(r"[0-9]{1,20}", header):
                    raise DatasetError("Dataset download has an invalid content length.")
                length = int(header) if header is not None else None
                if length is not None and length > max_download_bytes:
                    raise DatasetError("Dataset download exceeds max_download_bytes.")
                received = 0
                with archive_path.open("xb") as output:
                    while True:
                        chunk = response.read(min(CHUNK, max_download_bytes - received + 1))
                        if not chunk:
                            break
                        received += len(chunk)
                        if received > max_download_bytes:
                            raise DatasetError("Dataset download exceeds max_download_bytes.")
                        output.write(chunk)
                if length is not None and received != length:
                    raise DatasetError("Dataset download ended before its declared content length.")
            extract_archive(archive_path, payload, max_extracted_bytes, max_files)
            publish_directory(payload, target)
        return target
    except DatasetError:
        raise
    except ArchiveError as error:
        raise DatasetError(ARCHIVE_ERRORS.get(error.reason, ARCHIVE_ERRORS["invalid"])) from None
    except (OSError, ValueError, TypeError, http.client.HTTPException):
        raise DatasetError("Dataset download could not be completed; partial files were removed.") from None


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", help="list authorized project datasets")
    listing.add_argument("--limit", type=int, default=100)
    listing.add_argument("--cursor")
    fetching = commands.add_parser("download", help="download a dataset into a local directory")
    fetching.add_argument("dataset_id")
    fetching.add_argument("--directory", default="data")
    arguments = parser.parse_args()
    try:
        if arguments.command == "list":
            print(json.dumps(datasets(arguments.limit, arguments.cursor), indent=2))
        else:
            print(download(arguments.dataset_id, arguments.directory))
    except DatasetError as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
