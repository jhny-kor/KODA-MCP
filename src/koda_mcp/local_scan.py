"""Read-only, explicitly rooted input adapters for CLI and opted-in STDIO.

HTTP never imports this module. Only the selected archive is decompressed.
Git reads raw objects and names, never project clean filters or external diffs.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import select
import shutil
import stat
import subprocess
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from . import archive_scan as archive
from . import scan_service
from .comparison import compare_scan_results
from .contracts import ComparisonResponse, ScanResponse, SnapshotFile, StandardId


class LocalScanError(ValueError):
    """A stable error code safe to show a caller, without host paths or Git diagnostics."""


def _root(path: Path) -> Path:
    if os.name != "posix":
        raise LocalScanError("posix_required")
    try:
        if path.is_symlink() or not path.is_dir():
            raise LocalScanError("invalid_root")
        return path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise LocalScanError("invalid_root") from None


def _excluded(path: str) -> bool:
    return any(part.casefold() in archive.EXCLUDED_DIRECTORIES for part in path.split("/"))


def _relative(target: str) -> str:
    if target in (".", "./"):
        return ""
    name = target.removeprefix("./").removesuffix("/")
    if "\\" in name or not archive._valid_path(name) or _excluded(name):
        raise LocalScanError("invalid_path")
    # Keep the original Unicode spelling for the filesystem. _classify normalizes the returned path.
    return name


@contextmanager
def _parent(root: Path, path: str) -> Iterator[tuple[int, str]]:
    """Pin each directory before descending. Never dereference an item via a checked string path."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        *parts, name = path.split("/")
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, name or "."
    finally:
        os.close(fd)


def _kind(info: os.stat_result) -> str:
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISLNK(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
        return "link"
    return "file" if stat.S_ISREG(info.st_mode) else "special_file"


def _inspect(root: Path, path: str) -> str:
    with _parent(root, path) as (fd, name):
        return _kind(os.stat(name, dir_fd=fd, follow_symlinks=False))


def _read(root: Path, path: str, limit: int = scan_service.MAX_FILE_BYTES) -> archive._Member:
    try:
        with _parent(root, path) as (fd, name):
            kind = _kind(os.stat(name, dir_fd=fd, follow_symlinks=False))
            if kind != "file":
                return archive._Member(path, skipped=kind if kind != "directory" else "special_file")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                info = os.fstat(stream.fileno())
                if _kind(info) != "file":
                    return archive._Member(path, skipped="unreadable")
                data = stream.read(limit + 1) if info.st_size <= limit else None
                if data is None or len(data) > limit:
                    return archive._Member(path, skipped="file_too_large")
                return archive._Member(path, data)
    except FileNotFoundError:
        return archive._Member(path, skipped="missing")
    except OSError:
        return archive._Member(path, skipped="unreadable")


def _load_archive(root: Path, target: str) -> tuple[bytes, str, dict[str, str]]:
    member = _read(root, target, archive.MAX_ARCHIVE_BYTES)
    if member.skipped == "file_too_large":
        raise archive._ArchiveError("archive_too_large")
    if member.content is None or archive._archive_format(member.content) == "single_file":
        raise archive._ArchiveError("archive_unreadable")
    return member.content, PurePosixPath(target).name, {"id": "local"}


def _walk(root: Path, target: str, state: archive._Collected) -> Iterator[archive._Member]:
    pending = [target]
    while pending:
        path = pending.pop()
        if path and ("\\" in path or not archive._valid_path(path)):
            yield archive._Member(path, skipped="invalid_path")
            continue
        if path and _excluded(path):
            yield archive._Member(path, skipped="excluded_directory")
            continue
        try:
            kind = _inspect(root, path)
            if kind == "directory":
                if path:
                    yield archive._Member(path, is_directory=True)
                with _parent(root, path) as (fd, name):
                    directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        with os.scandir(directory) as entries:
                            children: list[str] = []
                            for entry in entries:
                                if len(pending) + len(children) + state.entries >= archive.MAX_ENTRIES:
                                    state.exhausted = True
                                    break
                                children.append(f"{path}/{entry.name}" if path else entry.name)
                            pending.extend(sorted(children, reverse=True))
                    finally:
                        os.close(directory)
            elif kind != "file":
                yield archive._Member(path, skipped=kind)
            elif archive._scannable(PurePosixPath(path)):
                yield _read(root, path)
            else:
                yield archive._Member(path)  # _classify counts unsupported extensions
        except OSError:
            yield archive._Member(path, skipped="unreadable")


_GIT_OUTPUT_LIMIT = 32 * 1024 * 1024
_BASE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-/]*(?:[~^][0-9]*)*")


def _git(root: Path, *args: str, deadline: float, limit: int = _GIT_OUTPUT_LIMIT) -> bytes:
    """Bound plumbing output before buffering it. Don't inherit alternate Git roots or user helpers."""
    # A repository-local "git" executable must not be selected through "." or a project bin directory.
    search = os.pathsep.join(p for p in os.get_exec_path() if os.path.isabs(p) and not Path(p).resolve().is_relative_to(root))
    executable = shutil.which("git", path=search)
    if not executable or Path(executable).resolve().is_relative_to(root):
        raise LocalScanError("git_required")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(PATH=search, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH="1",
               GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    command = [
        executable, "--no-pager", f"--git-dir={root / '.git'}", f"--work-tree={root}",
        "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", "-c", "submodule.recurse=false",
        *args,
    ]
    until = min(deadline, time.monotonic() + 30)
    try:
        with subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            assert process.stdout
            data = bytearray()
            try:
                while True:
                    timeout = until - time.monotonic()
                    if timeout <= 0 or not select.select([process.stdout], [], [], timeout)[0]:
                        raise LocalScanError("git_timeout")
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > limit:
                        raise LocalScanError("git_output_limit")
                if process.wait(timeout=max(0.1, until - time.monotonic())):
                    raise LocalScanError("git_base_unavailable" if args[0] == "ls-tree" else "git_read_failed")
                return bytes(data)
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, subprocess.TimeoutExpired):
        raise LocalScanError("git_read_failed") from None


def _git_paths(
    root: Path, base: str, deadline: float, gaps: set[str],
) -> tuple[dict[str, tuple[bytes, str, int]], set[str]]:
    if len(base) > 255 or ".." in base or not _BASE.fullmatch(base):
        raise LocalScanError("invalid_git_base")
    gitdir = root / ".git"
    if gitdir.is_symlink() or not gitdir.is_dir():
        raise LocalScanError("git_repository_required")
    tree = _git(root, "ls-tree", "-rlz", "--full-tree", base, deadline=deadline)
    working = _git(root, "ls-files", "-tz", "--cached", "--others", "--exclude-standard", deadline=deadline)
    if max(tree.count(b"\x00"), working.count(b"\x00")) > archive.MAX_ENTRIES:
        raise LocalScanError("git_output_limit")
    previous = {}
    for line in tree.split(b"\x00"):
        if not line:
            continue
        metadata, path = line.split(b"\t", 1)
        mode, _, oid, length = metadata.split()
        previous[os.fsdecode(path)] = mode, oid.decode("ascii"), int(length) if length != b"-" else 0
    paths = set(previous)
    for entry in working.split(b"\x00"):
        if entry:
            name = os.fsdecode(entry[2:])
            if entry.startswith(b"S "):  # Absent by design in a sparse checkout.
                paths.discard(name)
                gaps.add("git_sparse_paths_excluded")
            else:
                paths.add(name)
    if len(paths) > archive.MAX_ENTRIES:
        raise LocalScanError("git_output_limit")
    return previous, paths


def _same_blob(chunks: Iterator[bytes], size: int, oid: str) -> bool:
    # Compare raw bytes as Git stores them. Running a working-tree diff could invoke a project clean filter.
    digest = hashlib.new("sha256" if len(oid) == 64 else "sha1", usedforsecurity=False)
    digest.update(f"blob {size}\0".encode("ascii"))
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest() == oid


def _same_skipped_entry(root: Path, path: str, mode: bytes, oid: str, size: int, deadline: float) -> bool:
    """Compare large files in chunks and symlinks by their stored name, never their target."""
    try:
        with _parent(root, path) as (fd, name):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if mode == b"120000" and stat.S_ISLNK(info.st_mode):
                return _same_blob(iter([os.fsencode(os.readlink(name, dir_fd=fd))]), size, oid)
            if not mode.startswith(b"100") or _kind(info) != "file" or info.st_size != size:
                return False
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                if _kind(os.fstat(stream.fileno())) != "file":
                    return False

                def chunks() -> Iterator[bytes]:
                    remaining = size + 1
                    while remaining and time.monotonic() < deadline - 5:
                        data = stream.read(min(remaining, 65536))
                        if not data:
                            break
                        remaining -= len(data)
                        yield data

                return _same_blob(chunks(), size, oid)
    except OSError:
        return False


_Pair = tuple[archive._Member | None, archive._Member | None]


def _changes(
    root: Path, target: str, base: str, compare: bool, deadline: float, after: _Snapshot,
) -> Iterator[_Pair]:
    previous, paths = _git_paths(root, base, deadline, after.totals.gaps)
    walked = 0
    for name in sorted(paths):
        if target and not (name == target or name.startswith(target + "/")):
            continue
        if time.monotonic() >= deadline - 5:
            return
        if "\\" in name or not archive._valid_path(name):
            yield None, archive._Member(name, skipped="invalid_path")
            continue
        mode, oid, size = previous.get(name, (b"", "", 0))
        member = archive._Member(name, skipped="excluded_directory") if _excluded(name) else _read(root, name)
        walked += size if member.skipped in {"file_too_large", "excluded_directory", "link"} else len(member.content or b"")
        if walked > archive.MAX_UNCOMPRESSED_BYTES:
            after.state.exhausted = True
            return
        if (mode.startswith(b"100") and member.content is not None and size == len(member.content)
                and _same_blob(iter([member.content]), size, oid)):
            continue
        if member.skipped in {"file_too_large", "excluded_directory", "link"}:
            if oid and _same_skipped_entry(root, name, mode, oid, size, deadline):
                continue
            if member.skipped == "excluded_directory":
                yield None, member
                continue
        before = None
        if oid and compare:
            if not mode.startswith(b"100"):
                before = archive._Member(name, skipped="link" if mode == b"120000" else "special_file")
            elif size > scan_service.MAX_FILE_BYTES:
                before = archive._Member(name, skipped="file_too_large")
            elif not archive._scannable(PurePosixPath(name)):
                before = archive._Member(name, skipped="unsupported_file_type")
            else:
                data = _git(root, "cat-file", "blob", oid, deadline=deadline, limit=scan_service.MAX_FILE_BYTES)
                walked += len(data)
                if len(data) != size:
                    raise LocalScanError("git_read_failed")
                before = archive._Member(name, data)
        if member.skipped == "missing" and oid:
            member.skipped = "deleted"
        yield before, member


@dataclass
class _Snapshot:
    totals: archive._BatchScan
    state: archive._Collected = field(default_factory=lambda: archive._Collected(wrapper=""))
    manifest: list[SnapshotFile] = field(default_factory=list)
    batch: list[scan_service._ValidatedFile] = field(default_factory=list)
    size: int = 0
    added: set[str] = field(default_factory=set)
    remaining: int = field(default_factory=lambda: archive.MAX_UNCOMPRESSED_BYTES)

    def append(self, item: archive._Member, compare: bool, added: bool = False) -> None:
        self.state.entries += 1
        selected = archive._classify(item, None, self.state)
        if selected is None:
            return
        path, text = selected
        data = text.encode("utf-8")
        self.batch.append(scan_service._ValidatedFile(path, data))
        self.size += len(data)
        if compare:
            if added:
                self.added.add(path)
            self.manifest.append(SnapshotFile(path=path, content_sha256=hashlib.sha256(data).hexdigest(),
                                              size_bytes=len(data)))

    async def flush(self) -> bool:
        if self.batch and not await self.totals.add(self.batch):
            return False
        self.batch = []
        self.size = 0
        return True

    def finish(self, timed_out: bool) -> archive.ArchiveScanResponse:
        elapsed = (time.monotonic() - self.totals.started) * 1000
        self.totals.gaps.discard("file_selection_agent_controlled")
        if self.totals.omitted_paths:
            self.totals.gaps.add("unevaluated_files_truncated")
        result = self.totals.finish(self.state, {"scan": elapsed}, timed_out)
        if self.state.skipped["unreadable"] or self.state.skipped["missing"]:
            result.execution_status = "partial"
        return result


def _fill(
    pairs: Iterator[_Pair], after: _Snapshot, before: _Snapshot | None, deadline: float,
) -> bool:
    """One bounded group at a time, including input skipped by later text checks."""
    for old, new in pairs:
        if time.monotonic() >= deadline - 5:
            return False
        if (after.state.entries >= archive.MAX_ENTRIES or len(after.state.seen) >= archive.MAX_SCANNED_FILES
                or before and len(before.state.seen) >= archive.MAX_SCANNED_FILES):
            after.state.exhausted = True
            return False
        after.remaining -= sum(len(member.content or b"") for member in (old, new) if member)
        if after.remaining < 0:
            after.state.exhausted = True
            return False
        if new:
            after.append(new, before is not None, added=old is None)
        if before and old:
            before.append(old, True)
        if any(side and (len(side.batch) >= archive.BATCH_FILES or side.size >= archive.BATCH_BYTES)
               for side in (before, after)):
            return True
    return False


async def _run(
    root: Path, target: str, git_diff: str | None, after: _Snapshot, before: _Snapshot | None = None,
) -> bool:
    deadline = after.totals.started + after.totals.request.total_timeout_seconds
    pairs: Iterator[_Pair]
    if git_diff is not None:
        pairs = _changes(root, target, git_diff, before is not None, deadline, after)
    else:
        pairs = ((None, item) for item in _walk(root, target, after.state))
    while True:
        more = await asyncio.to_thread(_fill, pairs, after, before, deadline)
        if not await after.flush() or before and not await before.flush():
            return True
        if not more:
            return time.monotonic() >= deadline - 5


async def scan_local(
    root: Path,
    target: str = ".",
    *,
    standard: StandardId = "sw-dev-security-49",
    git_diff: str | None = None,
    max_findings: int = 50,
) -> archive.ArchiveScanResponse:
    """Read target relative to an operator-selected root. Git mode uses checkout-relative paths."""
    request = archive.ArchiveScanRequest(standard=standard, max_findings=max_findings)
    root, path = _root(root), _relative(target)
    started, request_id = time.monotonic(), str(uuid.uuid4())
    try:
        kind = _inspect(root, path)
    except OSError:
        raise LocalScanError("invalid_path") from None
    if kind not in {"file", "directory"}:
        raise LocalScanError("invalid_path")
    if git_diff is None and kind == "file" and path.lower().endswith((".zip", ".tar", ".tar.gz", ".tgz")):
        async def load(_: float, threads: list[asyncio.Future[Any]]) -> tuple[bytes, str, dict[str, Any]]:
            return await archive._in_thread(threads, _load_archive, root, path)

        result = await archive._scan_archive(request, load, request_id, started)
        result.coverage_gaps = [gap for gap in result.coverage_gaps if gap != "file_selection_agent_controlled"]
        return result
    after = _Snapshot(archive._BatchScan(request, request_id, started))
    timed_out = await _run(root, path, git_diff, after)
    if not after.state.seen and not timed_out and not after.state.exhausted:
        if git_diff is not None and not after.state.skipped:
            after.totals.gaps.add("no_changes")
        elif set(after.state.skipped) == {"deleted"}:
            after.totals.gaps.add("deleted_only")
        else:
            after.totals.gaps.add("no_supported_files")
    return after.finish(timed_out)


def _as_scan(result: archive.ArchiveScanResponse) -> ScanResponse:
    completed = result.execution_status == "completed"
    return scan_service._response(
        result.request_id, result.files_scanned, result.selected_standard,
        execution_status="completed" if completed else "failed",
        coverage_status=result.coverage_status,
        temporary_source_state=result.temporary_source_state,
        error_code=None if completed else "scanner_error",
        coverage_gaps=result.coverage_gaps,
        findings=result.findings,
        findings_truncated=result.findings_truncated or result.findings_total_is_lower_bound,
        unevaluated_files=result.unevaluated_files,
    )


async def compare_git(
    root: Path,
    base: str = "HEAD",
    *,
    standard: StandardId = "sw-dev-security-49",
    max_findings: int = 50,
) -> ComparisonResponse:
    """Scan a commit's changed blobs and their current contents without invoking Git filters."""
    root = _root(root)
    request = archive.ArchiveScanRequest(standard=standard, max_findings=max_findings)
    started = time.monotonic()
    before, after = (_Snapshot(archive._BatchScan(request, str(uuid.uuid4()), started, omitted_paths=set()))
                     for _ in range(2))
    timed_out = await _run(root, "", base, after, before)
    previous, current = _as_scan(before.finish(timed_out)), _as_scan(after.finish(timed_out))
    result = compare_scan_results(
        previous, current,
        before.state.seen - (before.totals.omitted_paths or set()),
        after.state.seen - (after.totals.omitted_paths or set()),
    )
    result.before_files, result.after_files = before.manifest, after.manifest
    result.performance_ms["total"] = (time.monotonic() - started) * 1000
    if previous.execution_status != "completed" or current.execution_status != "completed":
        return result
    gaps = set(result.comparison_gaps)
    for gap in ("unevaluated_files_truncated", "git_sparse_paths_excluded"):
        if gap in previous.coverage_gaps or gap in current.coverage_gaps:
            gaps.add(gap)
    if not before.state.seen:
        gaps.discard("before_scan_not_completed")
    if not after.state.seen:
        gaps.discard("after_scan_not_completed")
    if not before.state.seen and not after.state.seen:
        unchanged = not before.state.skipped and not after.state.skipped
        skipped = set(before.state.skipped) | set(after.state.skipped)
        if skipped and skipped <= {"unsupported_file_type", "excluded_directory"}:
            gaps.add("outside_review_scope")
        result.comparison_gaps = sorted(gaps | {"no_changes" if unchanged else "no_supported_files"})
        result.comparison_status = "completed" if unchanged else "incomparable"
        return result
    if after.state.skipped["deleted"]:
        gaps.add("files_deleted")
    if before.state.skipped or set(after.state.skipped) - {"deleted"}:
        gaps.add("local_entries_skipped")
    additions = after.added - before.state.seen
    if additions:
        gaps.add("files_added")
        for change in result.changes:
            if change.status == "incomparable" and change.after and change.after.path in additions:
                change.status = "new"
                change.reason = "The file was absent from the base commit and has a finding in the working tree."
                result.counts["incomparable"] -= 1
                result.counts["new"] += 1
    result.comparison_gaps = sorted(gaps)
    result.comparison_status = ("incomparable" if previous.findings_truncated or current.findings_truncated
                                else "partial" if gaps else "completed")
    return result
