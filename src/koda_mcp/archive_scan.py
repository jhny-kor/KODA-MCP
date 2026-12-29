"""Scan a source archive the caller uploaded to Open WebUI.

The archive is fetched from the configured Open WebUI with the caller's own
credential, so Open WebUI decides which files the caller may read, and only the
caller's own uploads are scanned. A separate reader process with a hard memory
limit walks the archive in memory and sends bounded batches; nothing from the
archive is ever written under its own path. Batches go through the regular scan.
"""

from __future__ import annotations

import asyncio
import email.message
import hashlib
import http.client
import io
import json
import multiprocessing
import os
import re
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from collections import Counter
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from koda_core.checks import common
from koda_core.checks.configuration import PRIVATE_KEY_FILENAMES, PRIVATE_KEY_SUFFIXES

from . import scan_service
from .contracts import (
    ChangedFilesRequest,
    ScanEngine,
    ScanFinding,
    ScanPerformance,
    StandardId,
    StandardReference,
    UnevaluatedFile,
)


@dataclass(frozen=True)
class Caller:
    """An Open WebUI user verified by the server; the credential is only ever sent back to openwebui_url."""

    openwebui_url: str
    credential: str = field(repr=False)
    user_id: str


SCOPE_KEY = "koda_mcp.caller"


def _max_archive_bytes() -> int:
    raw = os.environ.get("KODA_MCP_MAX_ARCHIVE_MB", "64")
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= 128:
        raise RuntimeError("KODA_MCP_MAX_ARCHIVE_MB must be an integer from 1 to 128")
    return int(raw) * 1024 * 1024


MAX_ARCHIVE_BYTES = _max_archive_bytes()
# Decompressed bytes walked (tar must decompress members it skips), entries examined, files scanned.
MAX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_ENTRIES = 100_000
MAX_SCANNED_FILES = 20_000
MAX_ZIP_DIRECTORY_BYTES = 32 * 1024 * 1024
# Address space of the reader process: the archive copy plus parser state; past it the reader gets MemoryError.
READER_MEMORY_BYTES = 448 * 1024 * 1024
BATCH_FILES = 50
BATCH_BYTES = 5 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_RETURNED_FINDINGS = 200
LISTED_UNEVALUATED = 100
HTTP_TIMEOUT_SECONDS = 30.0
READER_MESSAGE_BYTES = 40 * 1024 * 1024
SEARCH_PAGES = 5
_FILE_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_ARCHIVE_NAMES = ("*.zip", "*.tar.gz", "*.tgz", "*.tar")
# Dependency, build output and tool directories: third-party or generated, not the project's own source.
EXCLUDED_DIRECTORIES = frozenset(
    "node_modules vendor bower_components dist build out target .git .svn .hg __pycache__ "
    ".venv venv .tox .mypy_cache .pytest_cache coverage .next .nuxt .gradle .idea .vscode".split()
)
SKIP_REASONS = frozenset(
    "invalid_path excluded_directory outside_path_prefix link special_file file_too_large unreadable "
    "unsupported_file_type minified duplicate_path path_conflict binary not_utf8 not_read".split()
)
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_STATUS_ORDER = {"confirmed": 0, "needs_review": 1, "unverified": 2}
# ponytail: one archive scan at a time, server-wide; each batch still takes a regular scan slot,
# so interactive scans interleave between batches. Per-user queues if several archive scans must run at once.
_ARCHIVE_LOCK = threading.Lock()

ArchiveDetail = Literal["full", "summary"]


class ArchiveScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    file_id: str | None = Field(default=None, max_length=64)
    file_name: str | None = Field(default=None, min_length=1, max_length=255)
    path_prefix: str | None = Field(default=None, min_length=1, max_length=1024)
    standard: StandardId = "sw-dev-security-49"
    detail: ArchiveDetail = "full"
    max_findings: int = Field(default=50, ge=0, le=MAX_RETURNED_FINDINGS)
    # Stays under the bundled HTTPS proxy's 150 s read timeout (Open WebUI's own MCP client waits 300 s).
    total_timeout_seconds: float = Field(default=DEFAULT_TIMEOUT_SECONDS, ge=10, le=140)


class ArchiveInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_id: str
    name: str
    created_at: int | None = None
    format: Literal["zip", "tar", "single_file"]
    size_bytes: int
    sha256: str
    stripped_top_directory: str | None = None


class FileFindingCount(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    findings: int


class ArchiveScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["koda-archive-1"] = "koda-archive-1"
    request_id: str
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    execution_status: Literal["completed", "partial", "rejected", "busy", "failed"]
    coverage_status: Literal["partial", "not_evaluated"]
    error_code: Literal[
        "user_credential_required",
        "identity_provider_unavailable",
        "archive_not_found",
        "archive_too_large",
        "archive_unreadable",
        "invalid_request",
        "busy",
        None,
    ] = None
    selected_standard: StandardId
    archive: ArchiveInfo | None = None
    path_prefix: str | None = None
    entries_examined: int = 0
    files_scanned: int = 0
    files_skipped: dict[str, int] = Field(default_factory=dict, description="Archive entries not scanned, by reason")
    skipped_extensions: dict[str, int] = Field(default_factory=dict, description="Most common unsupported extensions")
    batches: int = 0
    batches_failed: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    rule_counts: dict[str, int] = Field(default_factory=dict)
    top_files: list[FileFindingCount] = Field(default_factory=list)
    findings_total: int = 0
    findings_total_is_lower_bound: bool = Field(
        default=False, description="True when a batch hit the per-scan finding limit; counts are then minimums",
    )
    findings: list[ScanFinding] = Field(default_factory=list, description="Highest-severity findings, at most max_findings")
    findings_truncated: bool = False
    unevaluated_file_count: int = 0
    unevaluated_files: list[UnevaluatedFile] = Field(default_factory=list)
    coverage_gaps: list[str] = Field(default_factory=list)
    temporary_source_state: Literal["not_created", "deleted"] = "not_created"
    standard_references: list[StandardReference] = Field(default_factory=list)
    mapping_notice: Literal["rule_mapping_not_formal_compliance"] = "rule_mapping_not_formal_compliance"
    engine: ScanEngine
    performance: ScanPerformance | None = None


class _ArchiveError(Exception):
    def __init__(self, error_code: str) -> None:
        super().__init__(error_code)
        self.error_code = error_code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _get(caller: Caller, path: str, limit: int, deadline: float) -> tuple[int, bytes, http.client.HTTPMessage | None]:
    timeout = min(HTTP_TIMEOUT_SECONDS, deadline - time.monotonic())
    if timeout <= 1:
        raise _ArchiveError("identity_provider_unavailable")
    request = urllib.request.Request(caller.openwebui_url + path, headers={"Authorization": f"Bearer {caller.credential}"})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            body = response.read(limit + 1)
            if len(body) > limit:
                raise _ArchiveError("archive_too_large")
            return response.status, body, response.headers
    except urllib.error.HTTPError as exc:
        exc.close()
        return exc.code, b"", None
    except (OSError, ValueError, http.client.HTTPException):
        raise _ArchiveError("identity_provider_unavailable") from None


def _get_json(caller: Caller, path: str, deadline: float) -> tuple[int, Any]:
    status, body, _ = _get(caller, path, 16 * 1024 * 1024, deadline)
    if status != 200:
        return status, None
    try:
        return status, json.loads(body)
    except (UnicodeError, ValueError, RecursionError):
        raise _ArchiveError("identity_provider_unavailable") from None


def _own_file(caller: Caller, item: Any) -> bool:
    return (isinstance(item, dict) and item.get("user_id") == caller.user_id
            and isinstance(item.get("id"), str) and bool(_FILE_ID.fullmatch(item["id"])))


def _resolve_file(caller: Caller, request: ArchiveScanRequest, deadline: float) -> dict[str, Any]:
    """The caller's own uploaded file: Open WebUI also lets admins and sharers read others' files, KODA does not."""
    if request.file_id is not None:
        if not _FILE_ID.fullmatch(request.file_id):
            raise _ArchiveError("invalid_request")
        status, item = _get_json(caller, f"/api/v1/files/{request.file_id}", deadline)
        if status in {401, 403, 404} or (status == 200 and not _own_file(caller, item)):
            raise _ArchiveError("archive_not_found")
        if status != 200:
            raise _ArchiveError("identity_provider_unavailable")
        return item
    candidates: list[dict[str, Any]] = []
    for pattern in (request.file_name,) if request.file_name else _ARCHIVE_NAMES:
        for page in range(SEARCH_PAGES):
            query = urllib.parse.urlencode({"filename": pattern, "content": "false", "skip": page * 1000, "limit": 1000})
            status, items = _get_json(caller, f"/api/v1/files/search?{query}", deadline)
            if status == 404:
                break
            if status in {401, 403}:
                raise _ArchiveError("archive_not_found")
            if status != 200 or not isinstance(items, list):
                raise _ArchiveError("identity_provider_unavailable")
            candidates += [item for item in items if _own_file(caller, item)]
            if len(items) < 1000:
                break
    if not candidates:
        raise _ArchiveError("archive_not_found")
    return max(candidates, key=lambda item: item["created_at"] if isinstance(item.get("created_at"), int) else 0)


def _download(caller: Caller, item: dict[str, Any], deadline: float) -> tuple[bytes, str]:
    status, body, headers = _get(caller, f"/api/v1/files/{item['id']}/content", MAX_ARCHIVE_BYTES, deadline)
    if status in {401, 403, 404}:
        raise _ArchiveError("archive_not_found")
    if status != 200:
        raise _ArchiveError("identity_provider_unavailable")
    message = email.message.Message()
    message["content-disposition"] = headers.get("content-disposition", "") if headers else ""
    raw = message.get_filename() or str(item.get("filename") or item["id"])
    return body, (PurePosixPath(raw.replace("\\", "/")).name or item["id"])[:255]


@dataclass
class _Member:
    path: str
    content: bytes | None = None
    skipped: str | None = None
    is_directory: bool = False


def _archive_format(data: bytes) -> Literal["zip", "tar", "single_file"]:
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "zip"
    if data.startswith(b"\x1f\x8b") or data.startswith((b"BZh", b"\xfd7zXZ")) or data[257:262] == b"ustar":
        return "tar"
    return "single_file"


def _open_zip(data: bytes) -> zipfile.ZipFile:
    stream = io.BytesIO(data)
    end = zipfile._EndRecData(stream)  # type: ignore[attr-defined]
    # zipfile parses the whole central directory up front: bound it before it does.
    if end is None:
        raise _ArchiveError("archive_unreadable")
    if end[zipfile._ECD_ENTRIES_TOTAL] > MAX_ENTRIES or end[zipfile._ECD_SIZE] > MAX_ZIP_DIRECTORY_BYTES:  # type: ignore[attr-defined]
        raise _ArchiveError("archive_too_large")
    return zipfile.ZipFile(stream)


def _read_limited(stream: Any) -> bytes | None:
    content = stream.read(scan_service.MAX_FILE_BYTES + 1)
    return None if len(content) > scan_service.MAX_FILE_BYTES else content


def _members(data: bytes, archive_format: str, name: str, budget: dict[str, int]) -> Iterator[_Member]:
    """Yield every entry; content is None when the entry was skipped for size or type."""
    if archive_format == "single_file":
        small = len(data) <= scan_service.MAX_FILE_BYTES
        yield _Member(name, data if small else None, None if small else "file_too_large")
        return
    if archive_format == "zip":
        with _open_zip(data) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    yield _Member(info.filename, is_directory=True)
                elif (info.external_attr >> 16) & 0o170000 == 0o120000:
                    yield _Member(info.filename, skipped="link")
                elif info.file_size > scan_service.MAX_FILE_BYTES:
                    yield _Member(info.filename, skipped="file_too_large")
                elif not _wanted(info.filename):
                    yield _Member(info.filename)
                else:
                    try:
                        # The declared size can lie; the read itself is bounded.
                        with archive.open(info) as member_stream:
                            content = _read_limited(member_stream)
                    except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError, EOFError):
                        yield _Member(info.filename, skipped="unreadable")
                        continue
                    budget["uncompressed"] += len(content or b"")
                    if budget["uncompressed"] > MAX_UNCOMPRESSED_BYTES:
                        raise _ArchiveError("archive_too_large")
                    yield _Member(info.filename, content, None if content is not None else "file_too_large")
        return
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        while (member := archive.next()) is not None:
            archive.members.clear()  # type: ignore[attr-defined]  # tarfile caches every header
            # Skipped members are still decompressed to reach the next header, so they count too.
            budget["uncompressed"] += member.size
            if budget["uncompressed"] > MAX_UNCOMPRESSED_BYTES:
                raise _ArchiveError("archive_too_large")
            if member.isdir():
                yield _Member(member.name, is_directory=True)
            elif not member.isreg():
                yield _Member(member.name, skipped="link" if member.issym() or member.islnk() else "special_file")
            elif member.size > scan_service.MAX_FILE_BYTES:
                yield _Member(member.name, skipped="file_too_large")
            elif not _wanted(member.name):
                yield _Member(member.name)
            else:
                stream = archive.extractfile(member)
                yield _Member(member.name, _read_limited(stream) if stream is not None else None,
                              None if stream is not None else "unreadable")


def _wanted(raw_path: str) -> bool:
    """Cheap name-only filter so unwanted entries are never decompressed."""
    path = PurePosixPath(_strip_dot(raw_path))
    # The first segment may be the wrapper ("build/" from a repository named build); _classify decides that.
    return not any(part in EXCLUDED_DIRECTORIES for part in path.parts[1:-1]) and _scannable(path)


def _scannable(path: PurePosixPath) -> bool:
    return common.is_text_candidate(Path(path.name)) or _is_key_file(path)


def _is_key_file(path: PurePosixPath) -> bool:
    return path.name in PRIVATE_KEY_FILENAMES or path.suffix.lower() in PRIVATE_KEY_SUFFIXES


def _zip_wrapper(data: bytes) -> str:
    """The single top directory every entry of a zip sits in (Git hosts wrap archives so), or ""."""
    with _open_zip(data) as archive:
        # Entries that are skipped as invalid paths do not decide the layout.
        names = [name for name in (_strip_dot(raw).rstrip("/") for raw in archive.namelist()) if _valid_path(name)]
    tops = {name.split("/", 1)[0] for name in names}
    if len(tops) != 1:
        return ""
    top = tops.pop()
    # The wrapper's own directory entry ("repo-main") has no slash once stripped; every other entry sits inside it.
    return _valid_wrapper(top) if any("/" in name for name in names) and all("/" in name or name == top for name in names) else ""


def _strip_dot(raw: str) -> str:
    return re.sub(r"^(?:\./)+", "", raw.replace("\\", "/"))


def _valid_path(name: str) -> bool:
    try:
        scan_service._normalize_path(name)
    except (scan_service._InvalidFileSet, UnicodeError):
        return False
    return True


def _valid_wrapper(name: str) -> str:
    try:
        return scan_service._normalize_path(name) if "/" not in name else ""
    except (scan_service._InvalidFileSet, UnicodeError):
        return ""


@dataclass
class _Collected:
    skipped: Counter[str] = field(default_factory=Counter)
    extensions: Counter[str] = field(default_factory=Counter)
    entries: int = 0
    seen: set[str] = field(default_factory=set)
    directories: set[str] = field(default_factory=set)
    exhausted: bool = False
    # None: not decided yet (tar takes its first entry as the candidate); "": the archive has no wrapper directory.
    wrapper: str | None = None
    # Stays True while every entry sits inside the candidate wrapper; only then are reported paths stripped.
    wrapper_ok: bool = True


def _inside(path: str, wrapper: str | None) -> str:
    return path[len(wrapper) + 1:] if wrapper and path.startswith(wrapper + "/") else path


def _classify(member: _Member, prefix: str | None, state: _Collected) -> tuple[str, str] | None:
    """Return (path, text) to scan, or None after counting why the entry is skipped."""
    raw = _strip_dot(member.path)
    if member.is_directory:
        raw = raw.rstrip("/")
    if state.wrapper is None:
        # A tar from a Git host starts with its wrapper directory ("<project>-<ref>-<sha>", never node_modules).
        state.wrapper = _valid_wrapper(raw) if member.is_directory and raw not in EXCLUDED_DIRECTORIES else ""
    if member.is_directory:
        if state.wrapper and _valid_path(raw) and raw != state.wrapper and not raw.startswith(state.wrapper + "/"):
            state.wrapper_ok = False
        return None
    try:
        path = scan_service._normalize_path(raw)
    except (scan_service._InvalidFileSet, UnicodeError):
        state.skipped["invalid_path"] += 1
        return None
    if state.wrapper and not path.startswith(state.wrapper + "/"):
        state.wrapper_ok = False
    # Paths stay whole here; the wrapper is stripped from reported paths at the end, once it is known to hold.
    inner = _inside(path, state.wrapper)
    posix = PurePosixPath(inner)
    if any(part in EXCLUDED_DIRECTORIES for part in posix.parts[:-1]):
        state.skipped["excluded_directory"] += 1
        return None
    if prefix is not None and not any(item == prefix or item.startswith(prefix + "/") for item in {path, inner}):
        state.skipped["outside_path_prefix"] += 1
        return None
    if member.skipped is not None:
        state.skipped[member.skipped] += 1
        return None
    if not _scannable(posix) or posix.suffix.lower() in scan_service._FORBIDDEN_EXTENSIONS:
        state.skipped["unsupported_file_type"] += 1
        state.extensions[(posix.suffix.lower() or posix.name)[:32]] += 1
        return None
    if posix.name.lower().endswith((".min.js", ".min.css")):
        state.skipped["minified"] += 1
        return None
    if path in state.seen:
        state.skipped["duplicate_path"] += 1
        return None
    parents = [str(parent) for parent in PurePosixPath(path).parents if str(parent) != "."]
    if path in state.directories or any(parent in state.seen for parent in parents):
        state.skipped["path_conflict"] += 1
        return None
    if member.content is None:
        state.skipped["not_read"] += 1  # never scan an entry the reader did not read as an empty file
        return None
    content = member.content
    text: str
    if b"\x00" in content:
        if not _is_key_file(posix):
            state.skipped["binary"] += 1
            return None
        # ponytail: binary key stores (.p12, .pfx) are flagged by name alone, so they enter with no text.
        text = ""
    else:
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            state.skipped["not_utf8"] += 1
            return None
    state.seen.add(path)
    state.directories.update(parents)
    return path, text


def _next_batch(members: Iterator[_Member], prefix: str | None, state: _Collected) -> list[tuple[str, str]]:
    batch: list[tuple[str, str]] = []
    size = 0
    if state.exhausted:
        return batch
    for member in members:
        if state.entries >= MAX_ENTRIES or len(state.seen) >= MAX_SCANNED_FILES:
            state.exhausted = True
            break
        state.entries += 1
        item = _classify(member, prefix, state)
        if item is None:
            continue
        batch.append(item)
        size += len(item[1].encode("utf-8"))
        if len(batch) >= BATCH_FILES or size >= BATCH_BYTES:
            break
    return batch


def _stats(state: _Collected) -> list[Any]:
    return [state.skipped, dict(state.extensions.most_common(15)), state.entries, state.exhausted,
            state.wrapper if state.wrapper and state.wrapper_ok else None]


def _read_archive(conn: Any, archive_format: str, name: str, prefix: str | None) -> None:
    """Reader process: receive the untrusted archive, walk it and send bounded JSON batches back."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (READER_MEMORY_BYTES, READER_MEMORY_BYTES))
    except (ImportError, ValueError, OSError):
        pass
    try:
        # Should the limit not hold, the kernel still kills this process before the server.
        Path("/proc/self/oom_score_adj").write_text("1000")
    except OSError:
        pass
    state = _Collected()
    error = None
    try:
        data = conn.recv_bytes(MAX_ARCHIVE_BYTES)
        if archive_format == "zip":
            state.wrapper = _zip_wrapper(data)
        members = _members(data, archive_format, name, {"uncompressed": 0})
        while batch := _next_batch(members, prefix, state):
            conn.send_bytes(json.dumps(["batch", batch, _stats(state)], ensure_ascii=False).encode("utf-8"))
    except _ArchiveError as exc:
        error = exc.error_code
    except BaseException:  # untrusted input, MemoryError included: the rest cannot be read
        error = "archive_unreadable"
    try:
        conn.send_bytes(json.dumps(["done", error, _stats(state)]).encode("utf-8"))
    finally:
        conn.close()


def _start_reader(data: bytes, archive_format: str, name: str, prefix: str | None) -> tuple[Any, Any]:
    context = multiprocessing.get_context(scan_service.WORKER_START_METHOD)
    parent, child = context.Pipe()
    reader = context.Process(  # type: ignore[attr-defined]
        target=_read_archive, args=(child, archive_format, name, prefix), daemon=True,
    )
    reader.start()
    child.close()
    try:
        parent.send_bytes(data)  # through the pipe, not pickled: no second full copy here
    except OSError:
        pass  # the reader died; the next receive reports it
    return reader, parent


def _receive(receiver: Any, timeout: float) -> Any:
    """The reader's next message, or None when nothing came before the timeout."""
    return json.loads(receiver.recv_bytes(READER_MESSAGE_BYTES)) if receiver.poll(timeout) else None


def _batch_files(batch: Any) -> list[scan_service._ValidatedFile]:
    """Check the reader's output again: it parsed untrusted input, so it is not trusted either."""
    files: list[scan_service._ValidatedFile] = []
    seen = set()
    total = 0
    for path, text in batch:
        content = text.encode("utf-8")
        total += len(content)
        normalized = scan_service._normalize_path(path)
        if (len(content) > scan_service.MAX_FILE_BYTES or total > 2 * BATCH_BYTES or len(files) >= BATCH_FILES
                or normalized in seen):
            raise ValueError("reader batch over limits")
        seen.add(normalized)
        files.append(scan_service._ValidatedFile(normalized, content))
    if not files:
        raise ValueError("empty reader batch")
    return files


def _apply_stats(state: _Collected, stats: Any) -> None:
    skipped, extensions, entries, exhausted, wrapper = stats
    state.skipped = Counter({key: min(int(value), MAX_ENTRIES) for key, value in skipped.items() if key in SKIP_REASONS})
    state.extensions = Counter({str(key)[:32]: min(int(value), MAX_ENTRIES) for key, value in list(extensions.items())[:15]})
    state.entries, state.exhausted = min(int(entries), MAX_ENTRIES), bool(exhausted)
    state.wrapper = scan_service._normalize_path(wrapper) if wrapper else None


def _rejected(request_id: str, request: ArchiveScanRequest, error_code: str, status: str = "rejected") -> ArchiveScanResponse:
    return ArchiveScanResponse.model_validate({
        "request_id": request_id, "execution_status": status, "coverage_status": "not_evaluated", "error_code": error_code,
        "selected_standard": request.standard, "path_prefix": request.path_prefix, "coverage_gaps": ["not_evaluated"],
        "engine": scan_service._engine(),
    })


async def scan_uploaded_archive(request: ArchiveScanRequest, caller: Caller | None) -> ArchiveScanResponse:
    request_id = str(uuid.uuid4())
    started = time.monotonic()
    if caller is None:
        return _rejected(request_id, request, "user_credential_required")
    if request.path_prefix is not None:
        try:
            request = request.model_copy(update={"path_prefix": scan_service._normalize_path(request.path_prefix.strip("/"))})
        except (scan_service._InvalidFileSet, UnicodeError):
            return _rejected(request_id, request, "invalid_request")

    async def load(deadline: float, threads: list[asyncio.Future[Any]]) -> tuple[bytes, str, dict[str, Any]]:
        item = await _in_thread(threads, _resolve_file, caller, request, deadline)
        data, name = await _in_thread(threads, _download, caller, item, deadline)
        return data, name, item

    return await _scan_archive(request, load, request_id, started)


_ArchiveLoader = Callable[[float, list[asyncio.Future[Any]]], Awaitable[tuple[bytes, str, dict[str, Any]]]]


async def _scan_archive(
    request: ArchiveScanRequest,
    load: _ArchiveLoader,
    request_id: str,
    started: float,
) -> ArchiveScanResponse:
    """Keep both uploaded and explicitly selected local archives under the same lock and reader limits."""
    if not _ARCHIVE_LOCK.acquire(blocking=False):
        return _rejected(request_id, request, "busy", "busy")
    threads: list[asyncio.Future[Any]] = []
    try:
        return await _scan(request, load, request_id, started, threads)
    except _ArchiveError as exc:
        return _rejected(request_id, request, exc.error_code,
                         "failed" if exc.error_code == "identity_provider_unavailable" else "rejected")
    finally:
        if threads and not threads[-1].done():
            # Cancelled while a thread still downloads or starts the reader: that thread holds the
            # archive, so the next archive scan waits until it has finished.
            threads[-1].add_done_callback(_finish_abandoned)
        else:
            if threads:
                _finish_abandoned(threads[-1], release=False)
            _ARCHIVE_LOCK.release()


def _finish_abandoned(future: asyncio.Future[Any], release: bool = True) -> None:
    """Stop a reader whose start was abandoned by a cancelled scan, then free the archive lock."""
    try:
        if not future.cancelled() and future.exception() is None:
            result = future.result()
            if isinstance(result, tuple) and isinstance(result[0], multiprocessing.process.BaseProcess):
                result[1].close()
                result[0].kill()
                result[0].join(2)
    finally:
        if release:
            _ARCHIVE_LOCK.release()


async def _in_thread(threads: list[asyncio.Future[Any]], function: Any, *args: Any) -> Any:
    """Run in a thread; a cancelled caller leaves the future in threads for the cleanup above."""
    future = asyncio.get_running_loop().run_in_executor(None, function, *args)
    threads.append(future)
    result = await asyncio.shield(future)
    threads.remove(future)
    return result


def _sort_key(item: ScanFinding) -> tuple[int, int, str, int]:
    return _SEVERITY_ORDER.get(item.severity, 9), _STATUS_ORDER.get(item.verification_status, 9), item.path, item.line or 0


async def _scan(
    request: ArchiveScanRequest,
    load: _ArchiveLoader,
    request_id: str,
    started: float,
    threads: list[asyncio.Future[Any]],
) -> ArchiveScanResponse:
    phases: dict[str, float] = {}
    deadline = started + request.total_timeout_seconds
    data, name, item = await load(deadline, threads)
    phases["download"] = (time.monotonic() - started) * 1000
    archive_format = _archive_format(data)
    created_at = item.get("created_at")
    info = ArchiveInfo(file_id=item["id"], name=name, format=archive_format, size_bytes=len(data),
                       created_at=created_at if isinstance(created_at, int) else None,
                       sha256=hashlib.sha256(data).hexdigest())
    totals = _BatchScan(request, request_id, started)
    state = _Collected()
    budget_exhausted = False
    read_error: str | None = None
    scan_started = time.monotonic()
    reader, receiver = await _in_thread(threads, _start_reader, data, archive_format, name, request.path_prefix)
    del data
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining < 5:
                budget_exhausted = True
                break
            try:
                message = await asyncio.to_thread(_receive, receiver, remaining - 4)
                if message is None:
                    budget_exhausted = True
                    break
                kind, payload = message[0], message[1]
                _apply_stats(state, message[2])
                if kind == "done":
                    read_error = None if payload is None else str(payload)
                    break
                files = _batch_files(payload)
            except (EOFError, OSError, ValueError, TypeError, AttributeError, IndexError, KeyError, RecursionError):
                # The reader died (for example killed for memory) or sent something malformed.
                read_error = "archive_unreadable"
                break
            if not await totals.add(files):
                budget_exhausted = True
                break
    finally:
        receiver.close()
        if reader.is_alive():
            reader.kill()
        reader.join(2)  # synchronous on purpose: a cancelled await must not leave a zombie behind
    phases["scan"] = (time.monotonic() - scan_started) * 1000
    return totals.finish(state, phases, budget_exhausted, info, read_error)


@dataclass
class _BatchScan:
    """Bounded running totals shared by archive and local directory/Git scans."""

    request: ArchiveScanRequest
    request_id: str
    started: float
    top: list[ScanFinding] = field(default_factory=list)
    severity_counts: Counter[str] = field(default_factory=Counter)
    rule_counts: Counter[str] = field(default_factory=Counter)
    per_file: Counter[str] = field(default_factory=Counter)
    unevaluated: list[UnevaluatedFile] = field(default_factory=list)
    unevaluated_count: int = 0
    # Git comparison needs to exclude paths even when the response omits their coverage records.
    omitted_paths: set[str] | None = None
    gaps: set[str] = field(default_factory=set)
    files_scanned: int = 0
    failed_files: Counter[str] = field(default_factory=Counter)
    batches: int = 0
    failed: int = 0
    lower_bound: bool = False
    deleted: bool = False

    async def add(self, files: list[scan_service._ValidatedFile]) -> bool:
        """Scan one validated batch. False stops admission after the overall time budget runs out."""
        deadline = self.started + self.request.total_timeout_seconds
        remaining = deadline - time.monotonic()
        if remaining < 5:
            return False
        async with scan_service.scan_admission(min(30.0, remaining - 5)) as slot:
            if not slot:
                self.gaps.add("archive_scan_waited_for_busy_server")
                return False
            self.batches += 1
            result = await scan_service._scan_admitted(
                ChangedFilesRequest(files=[], standard=self.request.standard), files, [],
                f"{self.request_id}-{self.batches}",
                max(1.0, min(scan_service.SCAN_TIMEOUT_SECONDS, deadline - time.monotonic() - 3)), {},
            )
        self.deleted = self.deleted or result.temporary_source_state == "deleted"
        if result.execution_status != "completed":
            self.failed += 1
            self.failed_files[f"batch_{result.execution_status}"] += len(files)
            return True
        self.files_scanned += len(files)
        for finding in result.findings:
            self.severity_counts[finding.severity] += 1
            self.rule_counts[finding.rule_id] += 1
            self.per_file[finding.path] += 1
        keep = self.request.max_findings if self.request.detail == "full" else 0
        self.top = sorted([*self.top, *result.findings], key=_sort_key)[:keep]
        self.unevaluated_count += len(result.unevaluated_files)
        slots = max(0, LISTED_UNEVALUATED - len(self.unevaluated))
        self.unevaluated += result.unevaluated_files[:slots]
        if self.omitted_paths is not None:
            self.omitted_paths.update(item.path for item in result.unevaluated_files[slots:])
        self.gaps.update(gap for gap in result.coverage_gaps if gap != "findings_truncated")
        self.lower_bound = self.lower_bound or result.findings_truncated
        return True

    def finish(
        self,
        state: _Collected,
        phases: dict[str, float],
        budget_exhausted: bool,
        info: ArchiveInfo | None = None,
        read_error: str | None = None,
    ) -> ArchiveScanResponse:
        if read_error is not None:
            if not self.batches:
                raise _ArchiveError(read_error if read_error in {"archive_too_large", "archive_unreadable"} else "archive_unreadable")
            self.gaps.add("archive_read_stopped_early")
        state.skipped.update(self.failed_files)
        findings_total = sum(self.severity_counts.values())
        retained: list[ScanFinding | UnevaluatedFile] = [*self.top, *self.unevaluated]
        for kept in retained:
            kept.path = _inside(kept.path, state.wrapper)
        per_file = Counter({_inside(path, state.wrapper): count for path, count in self.per_file.items()})
        source = "archive" if info else "local"
        if budget_exhausted:
            self.gaps.add(f"{source}_scan_time_budget_exhausted")
        if state.exhausted:
            self.gaps.add(f"{source}_file_limit_reached")
        if state.skipped:
            self.gaps.add(f"{source}_entries_skipped")
        if self.lower_bound:
            self.gaps.add("finding_counts_are_lower_bounds")
        phases["total"] = (time.monotonic() - self.started) * 1000
        complete = not (budget_exhausted or state.exhausted or self.failed or read_error)
        return ArchiveScanResponse(
            request_id=self.request_id,
            execution_status="completed" if complete else "partial",
            coverage_status="partial" if self.files_scanned else "not_evaluated",
            selected_standard=self.request.standard,
            archive=info.model_copy(update={"stripped_top_directory": state.wrapper}) if info else None,
            path_prefix=self.request.path_prefix,
            entries_examined=state.entries,
            files_scanned=self.files_scanned,
            files_skipped=dict(state.skipped),
            skipped_extensions=dict(state.extensions.most_common(15)),
            batches=self.batches,
            batches_failed=self.failed,
            severity_counts=dict(self.severity_counts),
            rule_counts=dict(self.rule_counts.most_common()),
            top_files=[FileFindingCount(path=path, findings=count) for path, count in per_file.most_common(20)],
            findings_total=findings_total,
            findings_total_is_lower_bound=self.lower_bound,
            findings=self.top,
            findings_truncated=len(self.top) < findings_total,
            unevaluated_file_count=self.unevaluated_count,
            unevaluated_files=self.unevaluated,
            coverage_gaps=sorted(self.gaps | ({"not_evaluated"} if not self.files_scanned else set())),
            temporary_source_state="deleted" if self.deleted else "not_created",
            standard_references=[
                StandardReference.model_validate(reference)
                for reference in scan_service._standard_references_for_rules(set(self.rule_counts), self.request.standard)
            ],
            engine=scan_service._engine(),
            performance=ScanPerformance(phase_ms=phases),
        )
