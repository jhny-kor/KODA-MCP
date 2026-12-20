from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import io
import json
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from koda_mcp import archive_scan
from koda_mcp.archive_scan import ArchiveScanRequest, Caller, scan_uploaded_archive
import test_openwebui_keys as _keys

SECRET = "archive-sentinel-secret-value"


def _zip(entries: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
        for name, target in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o120777 << 16
            archive.writestr(info, target)
    return buffer.getvalue()


def _tar(entries: dict[str, bytes], links: dict[str, str], directories: tuple[str, ...] = ()) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name in directories:
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
        for name, target in links.items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return buffer.getvalue()


REPO = _zip(
    {
        "repo-main/src/app.py": f'password = "{SECRET}"\n'.encode(),
        "repo-main/src/util.py": b"def add(a, b):\n    return a + b\n",
        "repo-main/node_modules/lib/index.js": f'const password = "{SECRET}";\n'.encode(),
        "repo-main/assets/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00",
        "repo-main/big.py": b"x = 1\n" * 100_000,
        "repo-main/web/app.min.js": b"var a=1;\n",
        "repo-main/.env": b"DEBUG=true\n",
        "../evil.py": b"print(1)\n",
    },
    links={"repo-main/linked.py": "/etc/passwd"},
)


class _FilesOpenWebUI(_keys._FakeOpenWebUI):
    """Adds Open WebUI's file endpoints: a user reads only their own uploads."""

    files: dict[str, tuple[str, str, bytes, int]] = {}

    def do_GET(self) -> None:  # noqa: N802
        if not self.path.startswith("/api/v1/files/"):
            super().do_GET()
            return
        key = self.headers.get("Authorization", "").removeprefix("Bearer ")
        user = self.users.get(key)
        url = urllib.parse.urlsplit(self.path)
        if user is None:
            self._answer(401, b'{"detail":"invalid"}')
        elif url.path == "/api/v1/files/search":
            pattern = urllib.parse.parse_qs(url.query)["filename"][0]
            found = [
                {"id": file_id, "user_id": owner, "filename": name, "created_at": created}
                for file_id, (owner, name, _, created) in self.files.items()
                if owner == user["id"] and fnmatch.fnmatch(name, pattern)
            ]
            self._answer(200 if found else 404, json.dumps(found or {"detail": "none"}).encode())
        else:
            file_id = url.path.removeprefix("/api/v1/files/").removesuffix("/content")
            owner, name, content, created = self.files.get(file_id, ("", "", b"", 0))
            # Like Open WebUI, admins may read every file.
            if not owner or (owner != user["id"] and user["role"] != "admin"):
                self._answer(404, b'{"detail":"not found"}')
            elif url.path.endswith("/content"):
                if file_id == "slow":
                    time.sleep(1.5)
                self._answer(200, content, f'attachment; filename="{name}"')
            else:
                item = {"id": file_id, "user_id": owner, "filename": name, "created_at": created}
                self._answer(200, json.dumps(item).encode())

    def _answer(self, status: int, body: bytes, disposition: str | None = None) -> None:
        self.send_response(status)
        if disposition:
            self.send_header("Content-Disposition", disposition)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ArchiveScanTests(unittest.TestCase):
    _scope = _keys.OpenWebUIKeyTests._scope
    _call = _keys.OpenWebUIKeyTests._call
    _config = _keys.OpenWebUIKeyTests._config
    _app = _keys.OpenWebUIKeyTests._app

    def setUp(self) -> None:
        _FilesOpenWebUI.files = {
            "repo-zip": ("user-1", "repo-main.zip", REPO, 2),
            "other-users": ("admin-1", "admin.zip", REPO, 3),
            "repo-tgz": ("user-1", "repo.tar.gz", _tar(
                {"./repo/.env": b"A=1\n", "./repo/a.py": f'password = "{SECRET}"\n'.encode(),
                 "repo/../../escape.py": b"x = 1\n"},
                {"./repo/link.py": "../../etc/passwd"}, ("./repo/",),
            ), 1),
            "broken": ("user-1", "broken.zip", b"PK\x03\x04" + b"\x00" * 64, 0),
            "single": ("user-1", "handler.py", f'password = "{SECRET}"\n'.encode(), 0),
            "many": ("user-1", "many.zip", _zip({f"pkg/m{index}.py": f'password = "{SECRET}{index}"\n'.encode()
                                                for index in range(120)}), 0),
            "flat": ("user-1", "flat.tar.gz", _tar({"src/a.py": b"x = 1\n", "src/b/c.py": b"x = 1\n",
                                                    "lib/api/x.py": b"x = 1\n", "api/y.py": b"x = 1\n",
                                                    "dup.py": b"x = 1\n", "dup.py/inner.py": b"x = 1\n"}, {}), 0),
            # Made like `tar czf x.tgz src lib`: the first entry is a directory, but not a wrapper.
            "handmade": ("user-1", "x.tgz", _tar({"src/app.py": f'password = "{SECRET}"\n'.encode(),
                                                  "lib/util.py": b"x = 1\n"}, {}, ("src/",)), 0),
            "slow": ("user-1", "slow.zip", REPO, 0),
        }
        self.webui = ThreadingHTTPServer(("127.0.0.1", 0), _FilesOpenWebUI)
        threading.Thread(target=self.webui.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.webui.server_address[1]}"
        self.caller = Caller(self.url, _keys.USER_KEY, "user-1")

    def tearDown(self) -> None:
        self.webui.shutdown()
        self.webui.server_close()

    def scan(self, caller: Caller | None = None, **arguments: Any) -> archive_scan.ArchiveScanResponse:
        return asyncio.run(scan_uploaded_archive(ArchiveScanRequest(**arguments), caller or self.caller))

    def test_zip_is_scanned_with_dependencies_links_and_unsafe_paths_skipped(self) -> None:
        result = self.scan(file_id="repo-zip")
        self.assertEqual(result.execution_status, "completed", result.error_code)
        self.assertEqual(result.archive.stripped_top_directory, "repo-main")
        self.assertEqual(result.archive.format, "zip")
        self.assertEqual(result.files_scanned, 3)  # src/app.py, src/util.py, .env
        self.assertEqual(result.files_skipped, {
            "excluded_directory": 1, "unsupported_file_type": 1, "file_too_large": 1,
            "minified": 1, "invalid_path": 1, "link": 1,
        })
        paths = {item.path for item in result.findings}
        self.assertIn("src/app.py", paths)
        self.assertIn(".env", paths)
        self.assertFalse(any("node_modules" in path for path in paths))
        self.assertNotIn(SECRET, result.model_dump_json())
        self.assertEqual(result.findings_total, sum(result.severity_counts.values()))
        self.assertEqual(result.temporary_source_state, "deleted")

    def test_tar_keeps_dot_files_and_skips_links_and_escapes(self) -> None:
        result = self.scan(file_id="repo-tgz")
        self.assertEqual(result.execution_status, "completed", result.error_code)
        self.assertEqual(result.archive.format, "tar")
        self.assertEqual(result.archive.stripped_top_directory, "repo")
        self.assertEqual(result.files_scanned, 2)
        self.assertEqual(result.files_skipped, {"invalid_path": 1, "link": 1})
        self.assertIn(".env", {item.path for item in result.findings})

    def test_prefix_summary_and_newest_archive_lookup(self) -> None:
        result = self.scan(path_prefix="src", detail="summary")
        self.assertEqual(result.archive.file_id, "repo-zip")  # the caller's newest; the admin's is never picked
        self.assertEqual(result.files_scanned, 2)
        self.assertEqual(result.findings, [])
        self.assertGreater(result.findings_total, 0)
        self.assertTrue(result.findings_truncated)

    def test_single_text_file_is_scanned_as_itself(self) -> None:
        result = self.scan(file_id="single")
        self.assertEqual((result.archive.format, result.files_scanned), ("single_file", 1))
        self.assertEqual(result.findings[0].path, "handler.py")

    def test_access_is_decided_by_open_webui(self) -> None:
        for arguments, caller, code in (
            ({"file_id": "other-users"}, None, "archive_not_found"),
            ({"file_id": "missing"}, None, "archive_not_found"),
            ({"file_id": "../files"}, None, "invalid_request"),
            ({"file_id": "repo-zip"}, Caller(self.url, "sk-" + "f" * 32, "user-1"), "archive_not_found"),
            ({"file_name": "*.rar"}, None, "archive_not_found"),
            # Open WebUI lets an admin read the file, but KODA scans only the caller's own uploads.
            ({"file_id": "repo-zip"}, Caller(self.url, _keys.ADMIN_KEY, "admin-1"), "archive_not_found"),
        ):
            result = self.scan(caller, **arguments)
            self.assertEqual((result.execution_status, result.error_code), ("rejected", code), arguments)
        unauthenticated = asyncio.run(scan_uploaded_archive(ArchiveScanRequest(file_id="repo-zip"), None))
        self.assertEqual(unauthenticated.error_code, "user_credential_required")

    def test_unreadable_and_oversized_archives_are_refused(self) -> None:
        self.assertEqual(self.scan(file_id="broken").error_code, "archive_unreadable")
        with mock.patch.object(archive_scan, "MAX_ARCHIVE_BYTES", 1024):
            self.assertEqual(self.scan(file_id="repo-zip").error_code, "archive_too_large")

    def test_decompressed_total_is_bounded(self) -> None:
        data = _tar({f"f{index}.py": b"x = 1\n" * 1000 for index in range(5)}, {})
        with mock.patch.object(archive_scan, "MAX_UNCOMPRESSED_BYTES", 10_000):
            with self.assertRaises(archive_scan._ArchiveError):
                list(archive_scan._members(data, "tar", "a.tgz", {"uncompressed": 0}))

    def test_only_top_findings_are_kept_but_every_finding_is_counted(self) -> None:
        result = self.scan(file_id="many", max_findings=5)
        self.assertEqual((result.batches, len(result.findings)), (3, 5))
        self.assertEqual(result.findings_total, 120)
        self.assertEqual(sum(item.findings for item in result.top_files), 20)  # the 20 busiest files
        self.assertTrue(result.findings_truncated)

    def test_unwrapped_archive_keeps_paths_and_prefix_matches_whole_segments(self) -> None:
        result = self.scan(file_id="flat", path_prefix="api/")
        self.assertIsNone(result.archive.stripped_top_directory)
        self.assertEqual(result.files_scanned, 1)  # api/y.py, never lib/api/x.py
        everything = self.scan(file_id="flat")
        self.assertEqual(everything.files_scanned, 5)
        self.assertEqual(everything.files_skipped, {"path_conflict": 1})

    def test_first_directory_of_a_handmade_tar_is_not_taken_for_a_wrapper(self) -> None:
        result = self.scan(file_id="handmade")
        self.assertIsNone(result.archive.stripped_top_directory)
        self.assertEqual(result.findings[0].path, "src/app.py")
        self.assertEqual(self.scan(file_id="handmade", path_prefix="src").files_scanned, 1)

    def test_cancelled_scan_keeps_the_lock_until_its_download_ends(self) -> None:
        async def cancel_midway() -> None:
            task = asyncio.create_task(scan_uploaded_archive(ArchiveScanRequest(file_id="slow"), self.caller))
            await asyncio.sleep(0.5)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            self.assertTrue(archive_scan._ARCHIVE_LOCK.locked())  # the download thread still holds the archive
            await asyncio.sleep(2)
            self.assertFalse(archive_scan._ARCHIVE_LOCK.locked())

        asyncio.run(cancel_midway())

    def test_abandoned_reader_is_stopped(self) -> None:
        async def abandon() -> Any:
            future = asyncio.get_running_loop().create_future()
            future.set_result(archive_scan._start_reader(REPO, "zip", "a.zip", None))
            archive_scan._finish_abandoned(future, release=False)
            return future.result()[0]

        self.assertFalse(asyncio.run(abandon()).is_alive())

    def test_wrapper_named_like_a_build_directory_is_still_scanned(self) -> None:
        _FilesOpenWebUI.files["build"] = ("user-1", "build.zip", _zip({
            "build/src/app.py": f'password = "{SECRET}"\n'.encode(),
            "build/node_modules/x.js": f'const password = "{SECRET}";\n'.encode(),
        }), 0)
        result = self.scan(file_id="build")
        self.assertEqual(result.archive.stripped_top_directory, "build")
        self.assertEqual((result.files_scanned, result.files_skipped), (1, {"excluded_directory": 1}))
        self.assertEqual(result.findings[0].path, "src/app.py")
        _FilesOpenWebUI.files["modules"] = ("user-1", "m.tgz", _tar({
            "node_modules/lib/x.js": f'const password = "{SECRET}";\n'.encode(), "src/app.py": b"x = 1\n",
        }, {}, ("node_modules/",)), 0)
        result = self.scan(file_id="modules")
        self.assertEqual((result.files_scanned, result.files_skipped), (1, {"excluded_directory": 1}))

    def test_one_archive_scan_at_a_time(self) -> None:
        with archive_scan._ARCHIVE_LOCK:
            result = self.scan(file_id="repo-zip")
        self.assertEqual((result.execution_status, result.error_code), ("busy", "busy"))

    def test_zip_directory_is_bounded_before_parsing(self) -> None:
        with mock.patch.object(archive_scan, "MAX_ENTRIES", 3), self.assertRaises(archive_scan._ArchiveError) as raised:
            list(archive_scan._members(REPO, "zip", "a.zip", {"uncompressed": 0}))
        self.assertEqual(raised.exception.error_code, "archive_too_large")

    def test_reader_stats_are_filtered(self) -> None:
        state = archive_scan._Collected()
        archive_scan._apply_stats(state, [{"link": 2, "x" * 9999: 1}, {"." * 99: 1}, 10**12, 0, None])
        self.assertEqual(dict(state.skipped), {"link": 2})
        self.assertEqual((state.entries, len(next(iter(state.extensions)))), (archive_scan.MAX_ENTRIES, 32))

    def test_reader_output_is_checked_again(self) -> None:
        for batch in ([["../x.py", "a"]], [["/etc/x.py", "a"]], [["a.py", "x" * (600 * 1024)]], [], [["a.py", 1]],
                      [["a.py", "1"], ["a.py", "2"]]):
            with self.assertRaises((ValueError, TypeError, AttributeError)):
                archive_scan._batch_files(batch)

    def test_tool_uses_the_callers_own_open_webui_session(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.service_token = "koda-test-token-256-bit-placeholder-value-123456"
        self.loop = asyncio.new_event_loop()
        self.lifespans = []
        try:
            app = self._app(self._config({"url": self.url, "allowed_roles": ["admin", "user"]}))
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "koda_scan_uploaded_archive", "arguments": {"file_id": "repo-zip", "detail": "summary"},
            }}).encode()
            results = {}
            for key in (_keys.SESSION, self.service_token):
                headers = [
                    (b"host", b"koda-mcp.internal.example"), (b"authorization", f"Bearer {key}".encode()),
                    (b"content-type", b"application/json"), (b"accept", b"application/json, text/event-stream"),
                ]
                log = io.StringIO()
                with contextlib.redirect_stdout(log):
                    messages, _ = self.loop.run_until_complete(self._call(app, self._scope("POST", "/mcp", headers), body))
                text = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body").decode()
                results[key] = json.loads(text)["result"]["structuredContent"]
                self.assertNotIn(key, log.getvalue())
                self.assertNotIn("repo-main.zip", log.getvalue())
                logs = getattr(self, "logs", {})
                logs[key] = json.loads(log.getvalue().strip().splitlines()[-1])
                self.logs = logs
            self.assertEqual(results[_keys.SESSION]["execution_status"], "completed")
            self.assertEqual(results[_keys.SESSION]["files_scanned"], 3)
            self.assertEqual(results[self.service_token]["error_code"], "user_credential_required")
            record = self.logs[_keys.SESSION]
            self.assertEqual(record["token_id"], "openwebui:user-1")
            self.assertEqual(record["performance"]["archive"]["file_id"], "repo-zip")
            self.assertEqual(record["performance"]["files_scanned"], 3)
        finally:
            for events, task in self.lifespans:
                events.put_nowait({"type": "lifespan.shutdown"})
                self.loop.run_until_complete(task)
            self.loop.close()
            self.tempdir.cleanup()


if __name__ == "__main__":
    unittest.main()
