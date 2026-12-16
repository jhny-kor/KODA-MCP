"""Fresh, stateless before/after scans and conservative finding comparison."""
from __future__ import annotations

import hashlib
import time
import uuid
from collections import defaultdict

from ._worker import _redact_source_line
from .contracts import (
    ChangedFilesRequest,
    ChangeStatus,
    ComparisonRequest,
    ComparisonResponse,
    FindingChange,
    ReportDetail,
    ReportFormat,
    ScanFinding,
    ScanResponse,
    SecurityReportResponse,
    SnapshotFile,
)
from .scan_service import (
    SCAN_TIMEOUT_SECONDS,
    _normalize_path,
    _response,
    scan_admission,
    scan_changed_files,
    validate_scan_request,
)

CHANGE_STATUSES: tuple[ChangeStatus, ...] = (
    "new", "persistent", "moved", "not_detected", "needs_review", "incomparable",
)


def _validated_mappings(
    mappings: dict[str, str], before_paths: set[str], after_paths: set[str],
) -> dict[str, str]:
    normalized: dict[str, str] = {}
    targets: set[str] = set()
    for old, new in mappings.items():
        try:
            old, new = _normalize_path(old), _normalize_path(new)
        except ValueError:
            raise ValueError("invalid_path_mappings") from None
        if old not in before_paths or new not in after_paths or old in normalized or new in targets:
            raise ValueError("invalid_path_mappings")
        normalized[old] = new
        targets.add(new)
    # Implicit unchanged paths must remain one-to-one too. Reused names and
    # rename chains require a separately scoped snapshot rather than a guess.
    for old, new in normalized.items():
        if old != new and (new in before_paths or old in after_paths):
            raise ValueError("invalid_path_mappings")
    return normalized


def _context_fingerprint(item: ScanFinding, sources: dict[str, str] | None) -> str | None:
    if sources is None or item.path not in sources or item.start_line is None:
        return None
    lines = sources[item.path].splitlines()
    start, end = item.start_line - 1, (item.end_line or item.start_line)
    if not 0 <= start < end <= len(lines):
        return None
    # Hash only redacted evidence. Masked/truncated windows cannot disambiguate
    # repeated findings, and no context or fingerprint is returned to clients.
    window = [_redact_source_line(line).strip() for line in lines[max(0, start - 2):min(len(lines), end + 2)]]
    if any("<redacted>" in line or line.endswith("...") for line in window):
        return None
    if not any(window):
        return None
    return hashlib.sha256("\n".join(window).encode("utf-8")).hexdigest()


def compare_scan_results(
    before: ScanResponse,
    after: ScanResponse,
    before_paths: set[str],
    after_paths: set[str],
    *,
    path_mappings: dict[str, str] | None = None,
    before_sources: dict[str, str] | None = None,
    after_sources: dict[str, str] | None = None,
) -> ComparisonResponse:
    """Compare fresh findings conservatively within matching check coverage.

    Omitted paths and skipped checks are unknown, never proof of remediation.
    Explicit normalized mappings are the only way to assert a file rename.
    """
    mappings = _validated_mappings(path_mappings or {}, before_paths, after_paths)
    reverse = {new: old for old, new in mappings.items()}
    effective_before_paths = {mappings.get(path, path) for path in before_paths}
    gaps: list[str] = []
    for label, scan in (("before", before), ("after", after)):
        if scan.execution_status != "completed" or scan.coverage_status != "partial":
            gaps.append(f"{label}_scan_not_completed")
        if scan.findings_truncated:
            gaps.append(f"{label}_findings_truncated")
    if before.selected_standard != after.selected_standard:
        gaps.append("selected_standard_changed")
    if before.engine != after.engine:
        gaps.append("engine_changed")
    globally_incomparable = bool(gaps)
    if effective_before_paths != after_paths:
        gaps.append("file_scope_changed")
    if before.unevaluated_files or after.unevaluated_files:
        gaps.append("unevaluated_files")

    groups: dict[tuple[str, str], tuple[list[ScanFinding], list[ScanFinding]]] = {}
    for index, scan in enumerate((before, after)):
        for finding in scan.findings:
            path = mappings.get(finding.path, finding.path) if index == 0 else finding.path
            groups.setdefault((path, finding.rule_id), ([], []))[index].append(finding)
    changes: list[FindingChange] = []

    def add(status: ChangeStatus, old: ScanFinding | None, new: ScanFinding | None, reason: str) -> None:
        changes.append(FindingChange(status=status, before=old, after=new, reason=reason))

    def pair(old: ScanFinding, new: ScanFinding, evidence: str | None) -> None:
        if evidence is not None and evidence.endswith("..."):
            add("needs_review", old, new, "잘린 코드 조각은 동일 발견사항인지 확정할 수 없습니다.")
        else:
            unchanged = old.path == new.path and (old.start_line, old.end_line) == (new.start_line, new.end_line)
            add("persistent" if unchanged else "moved", old, new,
                "대응 파일·규칙의 유일한 동일 마스킹 코드 또는 주변 문맥이 다시 탐지됐습니다. 함수 간 흐름이나 악용 가능성의 증명은 아닙니다.")

    def excluded(scan: ScanResponse, path: str, rule_id: str) -> bool:
        scope = {"secret": "secrets", "code": "code", "dependency": "dependencies", "config": "configuration_text"}.get(rule_id.split(".", 1)[0])
        return any(item.path == path and (item.scope == "all_checks" or scope is None or item.scope == scope)
                   for item in scan.unevaluated_files)

    for (path, rule_id), (old_items, new_items) in sorted(groups.items()):
        old_path = reverse.get(path, path)
        if (globally_incomparable or path not in effective_before_paths & after_paths
                or excluded(before, old_path, rule_id) or excluded(after, path, rule_id)):
            for old in old_items:
                add("incomparable", old, None, "검사 실패·결과 잘림·엔진/기준 차이 또는 해당 파일·검사 종류의 미검사로 비교할 수 없습니다.")
            for new in new_items:
                add("incomparable", None, new, "검사 실패·결과 잘림·엔진/기준 차이 또는 해당 파일·검사 종류의 미검사로 비교할 수 없습니다.")
            continue

        old_by_evidence: dict[str | None, list[ScanFinding]] = defaultdict(list)
        new_by_evidence: dict[str | None, list[ScanFinding]] = defaultdict(list)
        for old in old_items:
            old_by_evidence[old.redacted_snippet.strip() if old.redacted_snippet is not None else None].append(old)
        for new in new_items:
            new_by_evidence[new.redacted_snippet.strip() if new.redacted_snippet is not None else None].append(new)
        for evidence in old_by_evidence.keys() & new_by_evidence.keys():
            previous, current = old_by_evidence[evidence], new_by_evidence[evidence]
            if len(previous) == len(current) == 1:
                pair(previous[0], current[0], evidence)
            else:
                old_context: dict[str | None, list[ScanFinding]] = defaultdict(list)
                new_context: dict[str | None, list[ScanFinding]] = defaultdict(list)
                for old in previous:
                    old_context[_context_fingerprint(old, before_sources)].append(old)
                for new in current:
                    new_context[_context_fingerprint(new, after_sources)].append(new)
                paired_old: set[int] = set()
                paired_new: set[int] = set()
                if evidence is not None and not evidence.endswith("...") and "<redacted>" not in evidence:
                    for context in old_context.keys() & new_context.keys():
                        if context is not None and len(old_context[context]) == len(new_context[context]) == 1:
                            old, new = old_context[context][0], new_context[context][0]
                            pair(old, new, evidence)
                            paired_old.add(id(old))
                            paired_new.add(id(new))
                for old in previous:
                    if id(old) not in paired_old:
                        add("needs_review", old, None, "동일 규칙·코드의 반복 탐지로 수정 전후 항목을 유일하게 연결할 수 없습니다.")
                for new in current:
                    if id(new) not in paired_new:
                        add("needs_review", None, new, "동일 규칙·코드의 반복 탐지로 수정 전후 항목을 유일하게 연결할 수 없습니다.")
            del old_by_evidence[evidence]
            del new_by_evidence[evidence]

        remaining_old = [old for items in old_by_evidence.values() for old in items]
        remaining_new = [new for items in new_by_evidence.values() for new in items]
        if remaining_old and remaining_new:
            if len(remaining_old) == len(remaining_new) == 1:
                add("needs_review", remaining_old[0], remaining_new[0], "같은 파일·규칙이 다시 탐지됐으나 코드가 달라 동일 항목인지 검토해야 합니다.")
            else:
                for old in remaining_old:
                    add("needs_review", old, None, "같은 파일·규칙의 코드가 변경되어 항목 대응 관계를 확정할 수 없습니다.")
                for new in remaining_new:
                    add("needs_review", None, new, "같은 파일·규칙의 코드가 변경되어 항목 대응 관계를 확정할 수 없습니다.")
        else:
            for old in remaining_old:
                add("not_detected", old, None, "동일 파일·검사 종류를 재검사했으나 해당 항목이 이번 결과에서 탐지되지 않았습니다. 해결 또는 안전을 검증한 것은 아닙니다.")
            for new in remaining_new:
                add("new", None, new, "동일 범위의 수정 전 결과에 대응 항목이 없고 수정 후 새로 탐지됐습니다.")

    def sort_key(change: FindingChange) -> tuple[str, str, int, str, int]:
        item = change.after or change.before
        assert item is not None
        return (item.path, item.rule_id, item.line or 0, change.status, change.before.line or 0 if change.before else 0)

    changes.sort(key=sort_key)
    if any(change.status == "needs_review" for change in changes):
        gaps.append("ambiguous_finding_identity")
    counts = {status: sum(change.status == status for change in changes) for status in CHANGE_STATUSES}
    return ComparisonResponse(
        comparison_status="incomparable" if globally_incomparable else "partial" if gaps else "completed",
        comparison_gaps=gaps, before=before, after=after, changes=changes, counts=counts,
    )


def _unstarted_scan(request: ChangedFilesRequest, error_code: str, status: str = "rejected") -> ScanResponse:
    response = _response(
        str(uuid.uuid4()), len(request.files), request.standard,
        execution_status=status, coverage_status="not_evaluated", temporary_source_state="not_created",
        error_code=error_code, coverage_gaps=["not_evaluated"],
    )
    response.received_context_file_count = len(request.context_files)
    if error_code in {"comparison_aborted", "comparison_timeout", "busy"}:
        response.context_files = sorted((SnapshotFile(
            path=_normalize_path(item.path), content_sha256=hashlib.sha256(item.content.encode("utf-8")).hexdigest(),
            size_bytes=len(item.content.encode("utf-8")),
        ) for item in request.context_files), key=lambda item: item.path)
    return response


def _manifest(request: ChangedFilesRequest, error: str | None) -> list[SnapshotFile]:
    if error is not None:
        return []
    return sorted((SnapshotFile(
        path=_normalize_path(item.path), content_sha256=hashlib.sha256(item.content.encode("utf-8")).hexdigest(),
        size_bytes=len(item.content.encode("utf-8")),
    ) for item in request.files), key=lambda item: item.path)


async def compare_changed_files(request: ComparisonRequest) -> ComparisonResponse:
    started = time.monotonic()
    deadline = started + request.total_timeout_seconds
    snapshots = [
        ChangedFilesRequest(files=request.before_files, context_files=request.before_context_files, standard=request.standard),
        ChangedFilesRequest(files=request.after_files, context_files=request.after_context_files, standard=request.standard),
    ]
    # Validate both complete snapshots before admission or any temporary writes.
    errors = [validate_scan_request(snapshot) for snapshot in snapshots]
    manifests = [_manifest(snapshot, error) for snapshot, error in zip(snapshots, errors)]
    before_paths, after_paths = ({item.path for item in manifest} for manifest in manifests)
    raw_mappings = {item.before_path: item.after_path for item in request.path_mappings}
    if len(raw_mappings) != len(request.path_mappings):
        raise ValueError("invalid_path_mappings")
    mappings = _validated_mappings(raw_mappings, before_paths, after_paths) if not any(errors) else {}
    performance: dict[str, float] = {"validation": (time.monotonic() - started) * 1000}
    if any(errors):
        before, after = [_unstarted_scan(snapshot, error or "comparison_aborted") for snapshot, error in zip(snapshots, errors)]
    else:
        queue_started = time.monotonic()
        remaining = deadline - queue_started
        if remaining <= 0:
            before = _unstarted_scan(snapshots[0], "comparison_timeout", "timed_out")
            after = _unstarted_scan(snapshots[1], "comparison_aborted")
        else:
            async with scan_admission(wait_seconds=min(request.queue_timeout_seconds, remaining)) as admitted:
                performance["queue_wait"] = (time.monotonic() - queue_started) * 1000
                remaining = deadline - time.monotonic()
                if not admitted or remaining <= 0:
                    expired = remaining <= 0
                    before = _unstarted_scan(snapshots[0], "comparison_timeout" if expired else "busy", "timed_out" if expired else "busy")
                    after = _unstarted_scan(snapshots[1], "comparison_aborted")
                else:
                    scan_started = time.monotonic()
                    before = await scan_changed_files(snapshots[0], admitted=True, timeout_seconds=min(SCAN_TIMEOUT_SECONDS, remaining))
                    performance["before_scan"] = (time.monotonic() - scan_started) * 1000
                    remaining = deadline - time.monotonic()
                    if before.execution_status != "completed":
                        after = _unstarted_scan(snapshots[1], "comparison_aborted")
                    elif remaining <= 0:
                        after = _unstarted_scan(snapshots[1], "comparison_timeout", "timed_out")
                    else:
                        scan_started = time.monotonic()
                        after = await scan_changed_files(snapshots[1], admitted=True, timeout_seconds=min(SCAN_TIMEOUT_SECONDS, remaining))
                        performance["after_scan"] = (time.monotonic() - scan_started) * 1000
    comparison_started = time.monotonic()
    result = compare_scan_results(
        before, after, before_paths, after_paths, path_mappings=mappings,
        before_sources={_normalize_path(item.path): item.content for item in request.before_files} if errors[0] is None else None,
        after_sources={_normalize_path(item.path): item.content for item in request.after_files} if errors[1] is None else None,
    )
    performance["comparison"] = (time.monotonic() - comparison_started) * 1000
    performance["total"] = (time.monotonic() - started) * 1000
    return result.model_copy(update={"before_files": manifests[0], "after_files": manifests[1], "performance_ms": performance})


async def generate_security_report(
    request: ComparisonRequest,
    format: ReportFormat = "markdown",
    detail: ReportDetail = "full",
) -> SecurityReportResponse:
    from .presentation import build_security_report

    comparison = await compare_changed_files(request)
    return build_security_report(comparison, format, detail)
