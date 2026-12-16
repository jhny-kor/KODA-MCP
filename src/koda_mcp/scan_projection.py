"""Keep the default scan response intact and offer a compact summary."""
from __future__ import annotations

from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, RootModel

from .contracts import ScanResponse, ScanSummary
from .presentation import summarize_scan

ScanDetail = Literal["full", "summary"]
NextActionCode = Literal[
    "supply_files",
    "correct_paths",
    "submit_supported_text",
    "reduce_batch",
    "retry_later",
    "inspect_scan_error",
    "add_reference_files",
    "review_unevaluated_scope",
    "view_full_findings",
    "review_coverage",
]


class ScanNextAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: NextActionCode
    message: str


class SingleScanSummary(ScanSummary):
    schema_version: Literal["koda-scan-summary-1"] = "koda-scan-summary-1"
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    details_omitted: Literal[True] = True
    mapping_notice: Literal["rule_mapping_not_formal_compliance"] = "rule_mapping_not_formal_compliance"
    # The single-scan wire model distinguishes no evaluation from zero findings.
    findings_count: int | None = Field(  # type: ignore[assignment]
        description="Null if not evaluated; otherwise the returned count, a lower bound when findings_truncated is true",
    )
    verification_counts: dict[Literal["confirmed", "needs_review", "unverified"], int]
    next_action: ScanNextAction


class ScanOutput(RootModel[ScanResponse | SingleScanSummary]):
    # The MCP wire result is still an object without a new wrapper key.
    model_config = ConfigDict(json_schema_extra={"type": "object"})


def _next_action(scan: ScanResponse) -> ScanNextAction:
    def action(code: NextActionCode, message: str) -> ScanNextAction:
        return ScanNextAction(code=code, message=message)

    if scan.execution_status == "rejected":
        if scan.error_code == "empty_files":
            return action("supply_files", "검사할 파일의 전체 텍스트를 하나 이상 제출하세요.")
        if scan.error_code in {"invalid_path", "duplicate_path"}:
            return action("correct_paths", "중복되지 않는 안전한 상대 경로를 사용하세요. 참고 파일에도 같은 규칙이 적용됩니다.")
        if scan.error_code == "unsupported_file_type":
            return action("submit_supported_text", "지원하지 않는 파일을 제외하고 검사할 전체 텍스트를 제출하세요.")
        if scan.error_code in {"too_many_files", "file_too_large", "request_too_large"}:
            return action("reduce_batch", "파일 수와 바이트 한도를 확인하세요. 파일별 한도를 지키는 전체 파일을 작은 요청으로 나누세요.")
        return action("inspect_scan_error", "요청 오류 코드와 검사 입력을 확인한 뒤 다시 제출하세요.")
    if scan.execution_status == "busy":
        return action("retry_later", "현재 검사 슬롯을 사용 중입니다. 잠시 후 같은 요청을 다시 시도하세요.")
    if scan.execution_status == "timed_out":
        return action("reduce_batch", "시간 제한에 도달했습니다. 필요한 전체 파일을 더 작은 요청으로 나누어 검사하세요.")
    if scan.execution_status == "failed" or scan.coverage_status == "not_evaluated":
        return action("inspect_scan_error", "검사가 완료되지 않았습니다. 요청 ID와 오류 코드로 서비스 상태를 확인하세요.")
    if scan.findings_truncated:
        return action("reduce_batch", "일부 발견사항이 한도를 넘어 생략됐습니다. 같은 기준으로 파일 묶음을 나누어 재검사하세요.")
    if "dependency_lockfile_presence_not_evaluated" in scan.coverage_gaps:
        return action("add_reference_files", "같은 디렉터리의 잠금 파일이 있다면 참고 파일로 첨부한 뒤 재검사하세요.")
    if scan.unevaluated_files:
        return action("review_unevaluated_scope", "미검사 파일과 이유를 확인하세요. 필요하면 검사할 수 있는 형태의 전체 소스를 제출하세요.")
    if scan.findings:
        return action("view_full_findings", "같은 입력과 기준으로 detail=full을 요청해 위치, 근거와 권고를 확인하세요.")
    return action("review_coverage", "제출한 범위에서 발견사항이 관찰되지 않았습니다. 검사에서 제외된 범위를 확인하세요.")


def project_scan(scan: ScanResponse, detail: ScanDetail = "full") -> ScanOutput:
    if detail == "full":
        return ScanOutput(root=scan)
    if detail != "summary":
        raise ValueError("unsupported scan detail")
    evaluated = scan.execution_status == "completed" and scan.coverage_status != "not_evaluated"
    summary = summarize_scan(scan).model_dump()
    if not evaluated:
        summary.update(findings_count=None, severity_counts={})
    return ScanOutput(root=SingleScanSummary(
        **summary,
        mapping_notice=scan.mapping_notice,
        verification_counts=dict(sorted(Counter(item.verification_status for item in scan.findings).items())) if evaluated else {},
        next_action=_next_action(scan),
    ))
