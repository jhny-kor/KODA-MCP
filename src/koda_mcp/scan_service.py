from __future__ import annotations

import asyncio
import hashlib
import json
import math
import multiprocessing
import os
import re
import shutil
import tempfile
import threading
import time
import unicodedata
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from koda_core.checks import code_patterns, common, dependencies, secrets

from . import __version__
from ._worker import (
    _RULE_ID,
    _SEVERITY_RANK,
    MAX_FILE_BYTES,
    MAX_RESULT_BYTES,
    _criteria_for_rule,
    _rule_matches_standard,
    _scan_worker,
)
from .contracts import (
    ChangedFilesRequest,
    FilePerformance,
    GuidanceItem,
    GuidanceRequest,
    GuidanceResponse,
    ScanEngine,
    ScanFinding,
    ScanPerformance,
    ScanResponse,
    SnapshotFile,
    StandardCriterion,
    StandardId,
    StandardReference,
    UnevaluatedFile,
)
from .evidence import evidence_fields
from .standard_catalog_data import STANDARD_ORDER, STANDARD_REFERENCES

MCP_SERVER_VERSION = __version__
MCP_SDK_VERSION = "2.0.0"
# The vendored core includes local accuracy and performance fixes; the tree
# hash below identifies the exact shipped sources rather than upstream alone.
KODA_SOURCE_COMMIT = "b2987c1211e745aa9dc99db94e0ad7eb73cc11e4-modified"
# sha256 over "<repo-relative path>\0<file sha256>\n" for every file under
# src/koda_core, sorted by path, excluding __pycache__ and .pyc. Recompute with
# scripts/koda_core_tree_sha256.py after changing anything under src/koda_core.
KODA_SOURCE_TREE_SHA256 = "53abda442a398a562ec1bffb37d38788299c53de4cfe4e5a8c7629008d251dd3"

MAX_FILES = 20
MAX_REQUEST_BYTES = 5 * 1024 * 1024
# Several copied line rules scan a line once per starting offset, so their cost
# grows with the square or cube of the line length: one 219 KB generated line
# costs over nine minutes and burns the whole scan budget. Hand-written source
# stays far below this, generated and minified files are far above it.
MAX_ANALYZED_LINE_BYTES = 2000
SCAN_TIMEOUT_SECONDS = 60.0
# forkserver keeps one template process and forks every scan from it, which
# skips the interpreter start and the module imports that spawn repeats on each
# request. It is unavailable on some platforms, and fork is not an option at
# all: this process runs threads and an event loop, so a forked child can
# inherit a held lock and never wake up.
WORKER_START_METHOD = (
    "forkserver" if "forkserver" in multiprocessing.get_all_start_methods() else "spawn"
)
_WORKER_PRELOAD = ["koda_mcp._worker"]
TEMP_ROOT_BASE = Path("/tmp/koda-mcp")
_PATH_RULE = re.compile(r"^[A-Za-z]:")
_FORBIDDEN_EXTENSIONS = frozenset(
    ".zip .tar .gz .tgz .bz2 .xz .7z .rar .jar .war .ear .whl "
    ".exe .dll .so .dylib .o .obj .a .class .pyc .pyo .bin "
    ".png .jpg .jpeg .gif .webp .ico .pdf .doc .docx .xls .xlsx "
    ".ppt .pptx .mp3 .mp4 .mov .avi .woff .woff2 .ttf .otf "
    ".db .sqlite .sqlite3"
    .split()
)
_COVERAGE_GAPS = [
    "provided_files_only",
    "project_context_not_evaluated",
    "dependency_resolution_not_evaluated",
    "dependency_cve_not_evaluated",
    "interprocedural_dataflow_not_evaluated",
    "runtime_not_evaluated",
    "formal_compliance_not_evaluated",
    "file_selection_agent_controlled",
]
_GENERATED_FILE_GAP = "generated_or_minified_files_not_evaluated"

class _ScanSlots:
    """Admission for a fixed number of concurrent scans; with one slot it is the former global lock."""

    def __init__(self, size: int) -> None:
        self.size = size
        self._used = 0
        self._guard = threading.Lock()

    def acquire(self, blocking: bool = True) -> bool:
        while True:
            with self._guard:
                if self._used < self.size:
                    self._used += 1
                    return True
            if not blocking:
                return False
            time.sleep(0.01)

    def release(self) -> None:
        with self._guard:
            if self._used == 0:
                raise RuntimeError("release of an unheld scan slot")
            self._used -= 1

    def locked(self) -> bool:
        with self._guard:
            return self._used >= self.size

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, *exc: object) -> None:
        self.release()


def _max_concurrent_scans() -> int:
    # Each worker peaks near 40 MiB RSS; Compose sets this with the container CPU limit.
    raw = os.environ.get("KODA_MCP_MAX_CONCURRENT_SCANS", "1")
    if raw not in {"1", "2", "3", "4"}:
        raise RuntimeError("KODA_MCP_MAX_CONCURRENT_SCANS must be an integer from 1 to 4")
    return int(raw)


SCAN_LOCK = _ScanSlots(_max_concurrent_scans())
# A single scan waits this long for a free slot before answering busy.
SINGLE_SCAN_QUEUE_SECONDS = 2.0
_ADMISSION_STATE_LOCK = threading.Lock()
_ADMISSION_WAITERS = 0
MAX_QUEUED_SCANS = 4


@asynccontextmanager
async def scan_admission(wait_seconds: float = 0) -> AsyncIterator[bool]:
    """Hold the process-wide slot, optionally waiting in a bounded queue."""
    global _ADMISSION_WAITERS
    if not math.isfinite(wait_seconds) or wait_seconds < 0:
        raise ValueError("wait_seconds must be finite and nonnegative")
    acquired = SCAN_LOCK.acquire(blocking=False)
    queued = False
    try:
        if not acquired and wait_seconds > 0:
            with _ADMISSION_STATE_LOCK:
                if _ADMISSION_WAITERS < MAX_QUEUED_SCANS:
                    _ADMISSION_WAITERS += 1
                    queued = True
            if queued:
                deadline = time.monotonic() + wait_seconds
                while not acquired:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    await asyncio.sleep(min(0.01, remaining))
                    acquired = SCAN_LOCK.acquire(blocking=False)
                with _ADMISSION_STATE_LOCK:
                    _ADMISSION_WAITERS -= 1
                    queued = False
        yield acquired
    finally:
        if queued:
            with _ADMISSION_STATE_LOCK:
                _ADMISSION_WAITERS -= 1
        if acquired:
            SCAN_LOCK.release()

GUIDANCE_RULE_IDS = (
    "secret.generic-assignment",
    "code.auth-disabled-endpoint",
    "code.sql-dynamic-query",
    "code.command-injection",
    "code.path-traversal",
    "code.unsafe-deserialization",
    "code.ssrf-user-url",
    "code.unrestricted-file-upload",
)
_GUIDANCE_TERMS = {
    "secret.generic-assignment": ("secret", "password", "token", "key", "비밀", "암호", "자격증명"),
    "code.auth-disabled-endpoint": ("auth", "login", "session", "permission", "인증", "로그인", "세션", "권한"),
    "code.sql-dynamic-query": ("sql", "query", "database", "db", "쿼리", "데이터베이스"),
    "code.command-injection": ("command", "shell", "subprocess", "exec", "명령", "쉘"),
    "code.path-traversal": ("path", "file", "upload", "경로", "파일", "업로드"),
    "code.unsafe-deserialization": ("deserialize", "pickle", "yaml", "역직렬화"),
    "code.ssrf-user-url": ("url", "http", "request", "ssrf", "네트워크", "주소"),
    "code.unrestricted-file-upload": ("upload", "multipart", "파일 업로드"),
}
_GUIDANCE_KO = {
    "secret.generic-assignment": ("하드코딩된 비밀값 가능성", "비밀값은 환경변수나 로컬 비밀 저장소로 분리하고 실제 값이면 교체하세요."),
    "code.auth-disabled-endpoint": ("인증·인가 우회 가능성", "공개 의도가 없는 엔드포인트에는 인증과 객체별 인가를 적용하세요."),
    "code.sql-dynamic-query": ("동적 SQL 주입 가능성", "문자열 조합 대신 파라미터 바인딩 또는 안전한 ORM API를 사용하세요."),
    "code.command-injection": ("명령 주입 가능성", "셸 실행을 피하고 고정된 인자 배열과 허용 목록을 사용하세요."),
    "code.path-traversal": ("경로 순회 가능성", "허용된 기준 디렉터리 안에서 경로를 해석하고 순회 segment를 거부하세요."),
    "code.unsafe-deserialization": ("안전하지 않은 역직렬화 API", "신뢰할 수 없는 입력에는 안전한 파서를 사용하고 역직렬화를 제한하세요."),
    "code.ssrf-user-url": ("사용자 URL 기반 SSRF 가능성", "허용된 스킴·호스트·포트만 검증한 뒤 서버 요청을 수행하세요."),
    "code.unrestricted-file-upload": ("제한 없는 파일 업로드 가능성", "크기·확장자·콘텐츠·저장 위치를 제한하고 실행 경로와 분리하세요."),
}


@dataclass(frozen=True)
class _ValidatedFile:
    path: str
    content: bytes


def _engine() -> ScanEngine:
    return ScanEngine(
        mcp_server_version=MCP_SERVER_VERSION,
        mcp_sdk_version=MCP_SDK_VERSION,
        koda_source_commit=KODA_SOURCE_COMMIT,
        koda_source_tree_sha256=KODA_SOURCE_TREE_SHA256,
    )






def _standard_references_for_rules(
    rule_ids: set[str],
    selected_standard: StandardId,
) -> list[dict[str, Any]]:
    if selected_standard == "all":
        return [STANDARD_REFERENCES[standard_id] for standard_id in STANDARD_ORDER]
    referenced = {selected_standard} | {
        item["standard_id"]
        for rule_id in rule_ids
        for item in _criteria_for_rule(rule_id, selected_standard)[0]
    }
    order = (selected_standard, *(standard_id for standard_id in STANDARD_ORDER if standard_id != selected_standard))
    return [STANDARD_REFERENCES[standard_id] for standard_id in order if standard_id in referenced]


def _response(
    request_id: str,
    file_count: int,
    selected_standard: StandardId,
    *,
    execution_status: str,
    coverage_status: str,
    temporary_source_state: str,
    error_code: str | None,
    coverage_gaps: list[str],
    findings: list[ScanFinding] | None = None,
    findings_truncated: bool = False,
    unevaluated_files: list[UnevaluatedFile] | None = None,
) -> ScanResponse:
    return ScanResponse.model_validate({
        "request_id": request_id,
        "execution_status": execution_status,
        "coverage_status": coverage_status,
        "selected_standard": selected_standard,
        "received_file_count": file_count,
        "findings_truncated": findings_truncated,
        "temporary_source_state": temporary_source_state,
        "error_code": error_code,
        "coverage_gaps": coverage_gaps,
        "unevaluated_files": unevaluated_files or [],
        "findings": findings or [],
        "standard_references": _standard_references_for_rules(
            {finding.rule_id for finding in findings or []}, selected_standard,
        ),
        "engine": _engine(),
    })




def _rule_metadata(rule_id: str) -> tuple[str, str]:
    for rule in secrets.SECRET_RULES:
        if rule.rule_id == rule_id:
            return rule.title, rule.recommendation
    code_rule = next((item for item in code_patterns.CODE_PATTERN_RULES if item.rule_id == rule_id), None)
    if code_rule is None:
        raise RuntimeError(f"guidance rule is not present in copied core: {rule_id}")
    return code_rule.title, code_rule.recommendation


def get_security_guidance(request: GuidanceRequest) -> GuidanceResponse:
    summary = request.task_summary.casefold()
    candidates = [
        rule_id for rule_id in GUIDANCE_RULE_IDS if _rule_matches_standard(rule_id, request.standard)
    ]
    selected = [
        rule_id
        for rule_id in candidates
        if any(term.casefold() in summary for term in _GUIDANCE_TERMS[rule_id])
    ]
    if not selected:
        selected = candidates

    items: list[GuidanceItem] = []
    for rule_id in selected[:8]:
        title, recommendation = _rule_metadata(rule_id)
        if request.language == "ko":
            title, recommendation = _GUIDANCE_KO[rule_id]
        criteria, criteria_truncated = _criteria_for_rule(rule_id, request.standard)
        items.append(
            GuidanceItem(
                rule_id=rule_id,
                title=title,
                recommendation=recommendation,
                criteria=[StandardCriterion.model_validate(item) for item in criteria],
                criteria_truncated=criteria_truncated,
            )
        )
    return GuidanceResponse(
        selected_standard=request.standard,
        items=items,
        standard_references=[
            StandardReference.model_validate(item)
            for item in _standard_references_for_rules({item.rule_id for item in items}, request.standard)
        ],
    )


class _InvalidFileSet(ValueError):
    def __init__(self, error_code: str) -> None:
        super().__init__(error_code)
        self.error_code = error_code


def _normalize_path(raw_path: str) -> str:
    path = unicodedata.normalize("NFC", raw_path.replace("\\", "/"))
    if any(unicodedata.category(character) in {"Cc", "Cf"} for character in path):
        raise _InvalidFileSet("invalid_path")
    if not path or path.startswith("/") or path.startswith("//") or path.endswith("/") or _PATH_RULE.match(path):
        raise _InvalidFileSet("invalid_path")
    segments = path.split("/")
    if any(not segment or segment in {".", ".."} for segment in segments):
        raise _InvalidFileSet("invalid_path")
    if len(path.encode("utf-8")) > 1024:
        raise _InvalidFileSet("invalid_path")
    if any(len(segment.encode("utf-8")) > 255 for segment in segments):
        raise _InvalidFileSet("invalid_path")
    return "/".join(segments)


def _validate_file_roles(request: ChangedFilesRequest) -> tuple[list[_ValidatedFile], list[_ValidatedFile]]:
    if not request.files:
        raise _InvalidFileSet("empty_files")
    if len(request.files) + len(request.context_files) > MAX_FILES:
        raise _InvalidFileSet("too_many_files")

    validated: list[_ValidatedFile] = []
    seen: set[str] = set()
    total_bytes = 0
    for item in [*request.files, *request.context_files]:
        normalized_path = _normalize_path(item.path)
        if normalized_path in seen:
            raise _InvalidFileSet("duplicate_path")
        seen.add(normalized_path)
        if Path(normalized_path).suffix.lower() in _FORBIDDEN_EXTENSIONS:
            raise _InvalidFileSet("unsupported_file_type")
        try:
            content = item.content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise _InvalidFileSet("invalid_path") from exc
        if len(content) > MAX_FILE_BYTES:
            raise _InvalidFileSet("file_too_large")
        total_bytes += len(content)
        if total_bytes > MAX_REQUEST_BYTES:
            raise _InvalidFileSet("request_too_large")
        validated.append(_ValidatedFile(normalized_path, content))
    return validated[:len(request.files)], validated[len(request.files):]


def _validate_files(request: ChangedFilesRequest) -> list[_ValidatedFile]:
    return _validate_file_roles(request)[0]


def validate_scan_request(request: ChangedFilesRequest) -> str | None:
    """Validate both file roles before admission or a comparison scan."""
    try:
        _validate_file_roles(request)
    except _InvalidFileSet as exc:
        return exc.error_code
    return None


def _is_generated_or_minified(content: bytes) -> bool:
    """Return whether any single line is too long to analyze in bounded time."""
    start = 0
    while True:
        end = content.find(b"\n", start)
        if end < 0:
            return len(content) - start > MAX_ANALYZED_LINE_BYTES
        if end - start > MAX_ANALYZED_LINE_BYTES:
            return True
        start = end + 1


def ensure_worker_template() -> None:
    """Start the worker template before this process reads any secret.

    Under forkserver every scan child is forked from a template process, so a
    child inherits whatever that template held when it was created. spawn had
    nothing to inherit; this call is what replaces that guarantee. Starting the
    template first means its snapshot predates the auth configuration, so no
    token can reach a scan child. Calling it again is harmless.
    """
    if WORKER_START_METHOD != "forkserver":
        return
    from multiprocessing import forkserver

    multiprocessing.get_context("forkserver").set_forkserver_preload(_WORKER_PRELOAD)
    forkserver.ensure_running()


@contextmanager
def prepare_local_runtime() -> Iterator[None]:
    """Start CLI/stdio workers outside the checkout, before serving any request.

    A local installation may share a host with other users. Give each process a
    private base instead of the HTTP container's fixed /tmp path. Older Python
    versions add the current directory to the child interpreter's import path
    for -c even when PYTHONSAFEPATH is set. Bootstrap the template from the
    empty base, restoring the caller's working directory before scanning.
    """
    global TEMP_ROOT_BASE
    old_root = TEMP_ROOT_BASE
    with tempfile.TemporaryDirectory(prefix="koda-mcp-") as directory:
        TEMP_ROOT_BASE = Path(directory)
        safe_path = os.environ.get("PYTHONSAFEPATH")
        os.environ["PYTHONSAFEPATH"] = "1"
        try:
            previous = Path.cwd()
            os.chdir(directory)
            try:
                ensure_worker_template()
            finally:
                os.chdir(previous)
            yield
        finally:
            TEMP_ROOT_BASE = old_root
            if safe_path is None:
                os.environ.pop("PYTHONSAFEPATH", None)
            else:
                os.environ["PYTHONSAFEPATH"] = safe_path


def _ensure_temp_root() -> Path:
    base = TEMP_ROOT_BASE
    if base.is_symlink():
        raise RuntimeError("temporary base must not be a symlink")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    base.chmod(0o700)
    return base


def _write_request_files(files: list[_ValidatedFile], request_id: str) -> Path:
    base = _ensure_temp_root()
    root = base / request_id
    root.mkdir(mode=0o700)
    root.chmod(0o700)
    root_resolved = root.resolve()
    base_resolved = base.resolve()
    if not root_resolved.is_relative_to(base_resolved):
        raise RuntimeError("temporary root escaped base")

    try:
        for item in files:
            current = root
            parts = item.path.split("/")
            for segment in parts[:-1]:
                current = current / segment
                if current.is_symlink():
                    raise RuntimeError("temporary path component is a symlink")
                current.mkdir(mode=0o700, exist_ok=True)
                current.chmod(0o700)
            target = current / parts[-1]
            if not target.resolve().is_relative_to(root_resolved):
                raise RuntimeError("temporary file escaped root")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(target, flags, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(item.content)
        return root
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
















def _read_worker_result(result_path: Path, input_paths: set[str]) -> tuple[list[ScanFinding], bool] | None:
    try:
        if not result_path.is_file() or result_path.stat().st_size > MAX_RESULT_BYTES:
            return None
        payload = json.loads(result_path.read_text(encoding="utf-8"))
        if payload.get("version") != 1 or payload.get("status") != "ok":
            return None
        raw_findings = payload.get("findings")
        truncated = payload.get("findings_truncated")
        if not isinstance(raw_findings, list) or not isinstance(truncated, bool) or len(raw_findings) > 200:
            return None
        findings: list[ScanFinding] = []
        fields = {
                "rule_id", "severity", "verification_status", "title", "path", "line", "recommendation",
                "start_line", "end_line", "redacted_snippet", "reason", "criteria", "criteria_truncated"
        }
        evidence_keys = {"evidence_status", "evidence_trace"}
        for item in raw_findings:
            if not isinstance(item, dict) or set(item) not in (fields, fields | evidence_keys):
                return None
            if (
                not isinstance(item["rule_id"], str)
                or not _RULE_ID.fullmatch(item["rule_id"])
                or not isinstance(item["path"], str)
                or item["path"] not in input_paths
                or (item["line"] is not None and (isinstance(item["line"], bool) or not isinstance(item["line"], int) or item["line"] < 1))
                or item["start_line"] != item["line"]
                or item["end_line"] != item["line"]
                or (item["line"] is None and item["redacted_snippet"] is not None)
                or (item["line"] is not None and not isinstance(item["redacted_snippet"], str))
            ):
                return None
            finding = ScanFinding.model_validate(item, strict=True)
            status, steps = evidence_fields(finding.rule_id, finding.verification_status, finding.path,
                                            finding.line, finding.redacted_snippet)
            if evidence_keys <= item.keys() and (item["evidence_status"] != status or item["evidence_trace"] != steps):
                return None
            findings.append(ScanFinding.model_validate({**item, "evidence_status": status, "evidence_trace": steps}, strict=True))
        if findings != sorted(
            findings,
            key=lambda item: (-_SEVERITY_RANK[item.severity], item.rule_id, item.path, item.line or 0),
        ):
            return None
        return findings, truncated
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError, json.JSONDecodeError):
        return None


def _read_worker_performance(result_path: Path, input_paths: set[str]) -> ScanPerformance | None:
    """Only admit bounded numeric metrics and caller-provided paths from a child."""
    try:
        if not result_path.is_file() or result_path.stat().st_size > MAX_RESULT_BYTES:
            return None
        payload = json.loads(result_path.read_text(encoding="utf-8"))
        if payload.get("version") != 1 or payload.get("status") != "ok":
            return None
        metrics = payload.get("performance")
        if not isinstance(metrics, dict) or set(metrics) != {"files", "peak_rss_bytes"}:
            return None
        peak = metrics["peak_rss_bytes"]
        if peak is not None and (isinstance(peak, bool) or not isinstance(peak, int) or not 0 <= peak <= 2 ** 63 - 1):
            return None
        rows = metrics["files"]
        if not isinstance(rows, list) or len(rows) > len(input_paths):
            return None
        files = []
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"path", "check_ms"}:
                return None
            path = row["path"]
            checks = row["check_ms"]
            if not isinstance(path, str) or path not in input_paths or path in seen:
                return None
            if not isinstance(checks, dict) or not set(checks) <= {"secrets", "dependencies", "configuration", "code"}:
                return None
            if any(isinstance(value, bool) or not isinstance(value, (int, float))
                   or not math.isfinite(value) or not 0 <= value <= 86_400_000 for value in checks.values()):
                return None
            seen.add(path)
            files.append(FilePerformance(path=path, check_ms=checks))
        return ScanPerformance(phase_ms={}, files=files, peak_rss_bytes=peak)
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError):
        return None


def _worker_result_error_code(result_path: Path) -> str:
    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError, json.JSONDecodeError):
        return "result_invalid"
    return (
        "scanner_error"
        if payload == {"version": 1, "status": "error", "error_code": "scanner_error"}
        else "result_invalid"
    )


def _cleanup_temp_root(root: Path | None) -> bool:
    if root is None:
        return True
    try:
        base = TEMP_ROOT_BASE.resolve()
        if not root.resolve().is_relative_to(base):
            return False
        shutil.rmtree(root)
        return not root.exists()
    except OSError:
        return False


async def _stop_worker(process: multiprocessing.Process) -> None:
    if not process.is_alive():
        return
    process.terminate()
    await asyncio.to_thread(process.join, 2.0)
    if process.is_alive():
        process.kill()
        await asyncio.to_thread(process.join)


def _terminate_server_after_cleanup_failure(request_id: str) -> None:
    record = json.dumps(
        {
            "timestamp": time.time(),
            "request_id": request_id,
            "execution_status": "failed",
            "cleanup_status": "failed",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        os.write(2, record + b"\n")
    finally:
        os._exit(70)


async def scan_changed_files(
    request: ChangedFilesRequest,
    *,
    admitted: bool = False,
    timeout_seconds: float | None = None,
) -> ScanResponse:
    started = time.perf_counter()
    request_id = str(uuid.uuid4())
    phases: dict[str, float] = {}
    validation_started = time.perf_counter()
    try:
        files, context_files = _validate_file_roles(request)
    except _InvalidFileSet as exc:
        phases["validation"] = (time.perf_counter() - validation_started) * 1000
        response = _response(
            request_id, len(request.files), request.standard,
            execution_status="rejected", coverage_status="not_evaluated",
            temporary_source_state="not_created", error_code=exc.error_code,
            coverage_gaps=["not_evaluated"],
        )
        response.received_context_file_count = len(request.context_files)
        phases["total"] = (time.perf_counter() - started) * 1000
        response.performance = ScanPerformance(phase_ms=phases)
        return response
    phases["validation"] = (time.perf_counter() - validation_started) * 1000
    timeout = SCAN_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    if not math.isfinite(timeout) or timeout < 0:
        raise ValueError("timeout_seconds must be finite and nonnegative")

    async def execute(slot: bool) -> ScanResponse:
        if not slot:
            return _response(
                request_id, len(request.files), request.standard,
                execution_status="busy", coverage_status="not_evaluated",
                temporary_source_state="not_created", error_code="busy",
                coverage_gaps=["not_evaluated"],
            )
        return await _scan_admitted(request, files, context_files, request_id, timeout, phases)

    if admitted:
        response = await execute(True)
    else:
        async with scan_admission(SINGLE_SCAN_QUEUE_SECONDS) as slot:
            response = await execute(slot)
    response.received_context_file_count = len(context_files)
    response.context_files = [
        SnapshotFile(path=item.path, content_sha256=hashlib.sha256(item.content).hexdigest(),
                     size_bytes=len(item.content)) for item in context_files
    ]
    phases["total"] = (time.perf_counter() - started) * 1000
    if response.performance is None:
        response.performance = ScanPerformance(phase_ms=phases)
    else:
        response.performance.phase_ms = phases
    return response


async def _scan_admitted(
    request: ChangedFilesRequest,
    files: list[_ValidatedFile],
    context_files: list[_ValidatedFile],
    request_id: str,
    timeout_seconds: float,
    phases: dict[str, float],
) -> ScanResponse:
    file_count = len(files)
    root: Path | None = None
    process: multiprocessing.Process | None = None
    response: ScanResponse
    worker_performance: ScanPerformance | None = None
    try:
        try:
            unanalyzed = tuple(
                item.path for item in files if _is_generated_or_minified(item.content)
            )
            write_started = time.perf_counter()
            root = _write_request_files([*files, *context_files], request_id)
            phases["write"] = (time.perf_counter() - write_started) * 1000
            result_path = root / f".result-{uuid.uuid4().hex}.json"
            context = multiprocessing.get_context(WORKER_START_METHOD)
            # Runtime contexts provide Process; typeshed BaseContext omits it.
            process = context.Process(  # type: ignore[attr-defined]
                target=_scan_worker,
                args=(str(root), str(result_path), request.standard, unanalyzed,
                      tuple(item.path for item in context_files)),
            )
            worker_started = time.perf_counter()
            process.start()
            await asyncio.to_thread(process.join, timeout_seconds)
            phases["worker"] = (time.perf_counter() - worker_started) * 1000
            if process.is_alive():
                await _stop_worker(process)
                response = _response(
                    request_id,
                    file_count,
                    request.standard,
                    execution_status="timed_out",
                    coverage_status="not_evaluated",
                    temporary_source_state="deleted",
                    error_code="scan_timeout",
                    coverage_gaps=["not_evaluated"],
                )
            else:
                input_paths = {item.path for item in files}
                result_started = time.perf_counter()
                parsed = _read_worker_result(result_path, input_paths)
                worker_performance = _read_worker_performance(result_path, input_paths)
                phases["result"] = (time.perf_counter() - result_started) * 1000
                if process.exitcode != 0:
                    response = _response(
                        request_id,
                        file_count,
                        request.standard,
                        execution_status="failed",
                        coverage_status="not_evaluated",
                        temporary_source_state="deleted",
                        error_code=_worker_result_error_code(result_path),
                        coverage_gaps=["not_evaluated"],
                    )
                elif parsed is None:
                    response = _response(
                        request_id,
                        file_count,
                        request.standard,
                        execution_status="failed",
                        coverage_status="not_evaluated",
                        temporary_source_state="deleted",
                        error_code="result_invalid",
                        coverage_gaps=["not_evaluated"],
                    )
                else:
                    findings, findings_truncated = parsed
                    gaps = list(_COVERAGE_GAPS)
                    unevaluated_files = []
                    for item in files:
                        if item.path in unanalyzed:
                            unevaluated_files.append(UnevaluatedFile(
                                path=item.path, scope="all_checks", reason="line_length_limit",
                            ))
                        elif not common.is_text_candidate(Path(item.path)):
                            # Filename-specific dependency/configuration parsers can still run.
                            for scope in ("code", "secrets", "configuration_text"):
                                unevaluated_files.append(UnevaluatedFile(
                                    path=item.path, scope=scope, reason="unsupported_text_file_type",
                                ))
                        elif (Path(item.path).suffix.lower() not in code_patterns.CODE_EXTENSIONS
                              and Path(item.path).name not in code_patterns.CODE_FILENAMES):
                            unevaluated_files.append(UnevaluatedFile(
                                path=item.path, scope="code", reason="unsupported_code_file_type",
                            ))
                    if any(item.scope == "code" for item in unevaluated_files):
                        gaps.append("unsupported_code_file_types_not_evaluated")
                    if any(item.reason == "unsupported_text_file_type" for item in unevaluated_files):
                        gaps.append("unsupported_text_file_types_not_evaluated")
                    if request.standard != "all":
                        gaps.append("findings_filtered_by_selected_standard")
                    provided_paths = {item.path for item in [*files, *context_files]}
                    if any(
                        Path(item.path).name == "package.json"
                        and not any((Path(item.path).parent / lock).as_posix() in provided_paths
                                    for lock in dependencies.LOCKFILES)
                        for item in files
                    ):
                        gaps.append("dependency_lockfile_presence_not_evaluated")
                    if unanalyzed:
                        gaps.append(_GENERATED_FILE_GAP)
                    if findings_truncated:
                        gaps.append("findings_truncated")
                    response = _response(
                        request_id,
                        file_count,
                        request.standard,
                        execution_status="completed",
                        coverage_status="partial",
                        temporary_source_state="deleted",
                        error_code=None,
                        coverage_gaps=gaps,
                        findings=findings,
                        findings_truncated=findings_truncated,
                        unevaluated_files=unevaluated_files,
                    )
        except asyncio.CancelledError:
            if process is not None and process.is_alive():
                stopping = asyncio.create_task(_stop_worker(process))
                while not stopping.done():
                    try:
                        await asyncio.shield(stopping)
                    except asyncio.CancelledError:
                        continue
                stopping.result()
            raise
        except BaseException:
            if process is not None and process.is_alive():
                await _stop_worker(process)
            response = _response(
                request_id,
                file_count,
                request.standard,
                execution_status="failed",
                coverage_status="not_evaluated",
                temporary_source_state="deleted",
                error_code="scanner_error",
                coverage_gaps=["not_evaluated"],
            )
    finally:
        cleanup_started = time.perf_counter()
        cleaned = not (process is not None and process.is_alive()) and _cleanup_temp_root(root)
        phases["cleanup"] = (time.perf_counter() - cleanup_started) * 1000
        if not cleaned:
            _terminate_server_after_cleanup_failure(request_id)
    response.performance = worker_performance
    return response
