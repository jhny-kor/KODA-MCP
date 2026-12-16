"""Deterministic, escaped reports for server-produced comparison results."""
from __future__ import annotations

import html
import re
import unicodedata
from functools import partial

from koda_core.checks import secrets

from ._worker import _GENERIC_SECRET_RULE, _INLINE_SECRET_PATTERN, _mask_secret_match
from .contracts import (
    ChangeStatus,
    ComparisonResponse,
    FindingChange,
    ReportFormat,
    ScanFinding,
    ScanResponse,
    SnapshotFile,
)

_CHANGE_LABELS: dict[ChangeStatus, str] = {
    "new": "신규",
    "persistent": "잔존",
    "moved": "위치 이동",
    "not_detected": "이번 검사에서 미탐지",
    "needs_review": "검토 필요",
    "incomparable": "비교 불가",
}
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_STYLE = """
:root{color-scheme:light;--ink:#172b3a;--muted:#526575;--line:#cbd7df;--accent:#145f78}
*{box-sizing:border-box}body{margin:0;background:#edf2f5;color:var(--ink);
font:16px/1.7 system-ui,sans-serif}main{max-width:1080px;margin:32px auto;
padding:40px;background:white;border:1px solid var(--line);border-radius:12px}
h1,h2,h3,h4{line-height:1.35;scroll-margin-top:24px}h2{margin-top:40px;
padding-bottom:10px;border-bottom:2px solid var(--line)}h3{margin-top:30px}
p{margin:9px 0}a{color:var(--accent);text-underline-offset:3px}
nav{padding:16px 20px;background:#f2f7fa;border-radius:8px}nav a{display:inline-block;margin-right:20px}
code{font-family:ui-monospace,monospace;overflow-wrap:anywhere;white-space:pre-wrap}
pre{padding:16px;background:#f2f5f7;border:1px solid var(--line);border-radius:6px;
white-space:pre-wrap;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse;
font-variant-numeric:tabular-nums;margin:20px 0}th,td{border:1px solid var(--line);
padding:8px;text-align:right}th:first-child,td:first-child{text-align:left}
th{background:#edf4f7}caption{text-align:left;font-weight:600;margin-bottom:8px}
@media(max-width:700px){main{margin:0;padding:20px;border:0;border-radius:0}
table{font-size:12px}th,td{padding:4px}h1{font-size:26px}}
@media print{@page{margin:15mm}body{background:white;color:black;font-size:10pt}
main{margin:0;padding:0;max-width:none;border:0;border-radius:0}nav{display:none}
h1,h2,h3,h4{break-after:avoid}pre,tr{break-inside:avoid}thead{display:table-header-group}
a{color:inherit;text-decoration:none}pre,th{background:white}h2{margin-top:24px}}
"""


def _sanitize(value: object) -> str:
    """Use the scan's secret masks, preserving complete report field contents."""
    text = "".join(
        character for character in str(value)
        if character in "\n\t" or unicodedata.category(character) not in {"Cc", "Cf"}
    )
    text = _INLINE_SECRET_PATTERN.sub(
        lambda match: _mask_secret_match(match, _GENERIC_SECRET_RULE.secret_group), text,
    )
    for rule in secrets.SECRET_RULES:
        text = rule.pattern.sub(
            partial(_mask_secret_match, secret_group=rule.secret_group), text,
        )
    return text


class _Report:
    def __init__(self, format: ReportFormat, *, anchor_prefix: str = "") -> None:
        if format not in {"markdown", "html"}:
            raise ValueError("unsupported report format")
        self.format = format
        self.anchor_prefix = anchor_prefix
        self.parts: list[str] = []

    def data(self, value: object) -> str:
        text = _sanitize(value)
        if self.format == "html":
            return html.escape(text, quote=True)
        # Escape HTML before Markdown punctuation so encoded tags remain data.
        # Flatten data newlines to keep values inside their generated field.
        text = html.escape(text, quote=False).replace("\n", " ↵ ").replace("\t", "    ")
        return re.sub(r"([\\`*_{}\[\]()#+\-.!|~])", r"\\\1", text)

    def heading(self, level: int, title: str, anchor: str | None = None) -> None:
        if anchor is not None:
            anchor = self.anchor_prefix + anchor
        if self.format == "html":
            identifier = f' id="{anchor}"' if anchor else ""
            self.parts.append(f"<h{level}{identifier}>{title}</h{level}>")
        else:
            if anchor:
                self.parts.append(f'<a id="{anchor}"></a>\n')
            self.parts.append(f"{'#' * level} {title}\n")

    def link(self, anchor: str, label: object) -> str:
        # Anchors are generated only from static names and integer indexes.
        anchor = self.anchor_prefix + anchor
        content = self.data(label)
        if self.format == "html":
            return f'<a href="#{anchor}">{content}</a>'
        return f"[{content}](#{anchor})"

    def navigation(self) -> None:
        links = [self.link(anchor, label) for anchor, label in (
            ("priority", "우선 확인: 신규 critical / high"),
            ("summary", "비교 요약"),
            ("scope", "검사 상태·범위·출처"),
            ("findings", "발견사항별 상세"),
        )]
        if self.format == "html":
            self.parts.append('<nav aria-label="보고서 목차">' + " ".join(links) + "</nav>")
        else:
            self.note(" · ".join(links))

    def table(self, headers: list[str], rows: list[list[object]]) -> None:
        if self.format == "html":
            header = "".join(f'<th scope="col">{self.data(value)}</th>' for value in headers)
            body = "".join("<tr>" + "".join(f"<td>{self.data(value)}</td>" for value in row) + "</tr>" for row in rows)
            self.parts.append(f"<table><caption>심각도 × 변경 상태 (비교 레코드 수)</caption><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table>")
        else:
            self.parts.append("| " + " | ".join(self.data(value) for value in headers) + " |\n"
                              + "| " + " | ".join("---" for _ in headers) + " |\n"
                              + "\n".join("| " + " | ".join(self.data(value) for value in row) + " |" for row in rows) + "\n")

    def note(self, text: str) -> None:
        self.parts.append(f"<p>{text}</p>" if self.format == "html" else text + "\n")

    def field(self, label: str, value: object) -> None:
        content = self.data(value)
        if self.format == "html":
            self.parts.append(f"<p><strong>{label}:</strong> <code>{content}</code></p>")
        else:
            self.parts.append(f"- **{label}:** {content}\n")

    def snippet(self, source: str) -> None:
        if self.format == "html":
            self.parts.append(f"<pre><code>{self.data(source)}</code></pre>\n")
        else:
            source = _sanitize(source)
            longest = max((len(run) for run in re.findall(r"`+", source)), default=0)
            fence = "`" * max(3, longest + 1)
            self.parts.append(f"{fence}\n{source}\n{fence}\n")

    def finish(self) -> str:
        body = "\n".join(self.parts)
        if self.format == "html":
            return (
                '<!doctype html>\n<html lang="ko"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<title>KODA 보안 점검·조치 보고서</title>'
                f'<style>{_STYLE}</style></head><body><main>'
                f"\n{body}\n</main></body></html>"
            )
        return body + "\n"


def _scan_details(report: _Report, label: str, scan: ScanResponse) -> None:
    report.heading(3, label)
    for name, value in (
        ("실행 상태", scan.execution_status),
        ("점검 범위 상태", scan.coverage_status),
        ("선택 기준", scan.selected_standard),
        ("요청 ID", scan.request_id),
        ("접수 파일 수", scan.received_file_count),
        ("접수 참고 파일 수", scan.received_context_file_count),
        ("반환 발견사항 수", len(scan.findings)
         if scan.execution_status == "completed" and scan.coverage_status != "not_evaluated" else "미평가"),
        ("발견사항 생략 여부", scan.findings_truncated),
        ("오류 코드", scan.error_code or "없음"),
        ("임시 소스 상태", scan.temporary_source_state),
        ("기준 매핑 안내", scan.mapping_notice),
    ):
        report.field(name, value)
    if not scan.coverage_gaps:
        report.field("점검 누락·제한", "추가 기록 없음 (전체 보안성 검증을 의미하지 않음)")
    for gap in scan.coverage_gaps:
        report.field("점검 누락·제한", gap)
    if not scan.unevaluated_files:
        report.field("미검사 파일", "기록 없음")
    for item in scan.unevaluated_files:
        report.field("미검사 파일", f"{item.path} | 범위={item.scope} | 사유={item.reason}")
    for key, value in scan.engine.model_dump().items():
        report.field(f"검사 엔진 {key}", value)
    report.heading(4, "참고 파일 목록 (검사 대상과 별도)")
    _file_manifest(report, scan.context_files)
    report.heading(4, "성능 계측")
    if scan.performance is None:
        report.field("성능 계측", "기록 없음")
    else:
        for phase, elapsed in sorted(scan.performance.phase_ms.items()):
            report.field("단계별 시간 (ms)", f"{phase} | {elapsed}")
        for performance_file in scan.performance.files:
            for check, elapsed in sorted(performance_file.check_ms.items()):
                report.field("파일·검사별 시간 (ms)", f"{performance_file.path} | {check} | {elapsed}")
        report.field("최대 RSS (bytes)", scan.performance.peak_rss_bytes if scan.performance.peak_rss_bytes is not None else "기록 없음")
    report.heading(4, "기준 출처")
    if not scan.standard_references:
        report.field("기준 출처", "기록 없음")
    for reference in scan.standard_references:
        report.field("기준", f"{reference.standard_id} | {reference.labels.ko} | {reference.labels.en}")
        report.field("발행 기관", f"{reference.issuer.ko} | {reference.issuer.en}")
        report.field("발행일·판본", f"{reference.published_on} | {reference.version}")
        for link in reference.references:
            # Keep URLs as data: a malformed or hostile URL cannot create an
            # executable link even if a future caller supplies its own model.
            report.field("참고 출처", f"{link.labels.ko} | {link.labels.en} | {link.url}")


def _finding_details(report: _Report, label: str, finding: ScanFinding | None) -> None:
    report.heading(4, label)
    if finding is None:
        report.field("발견사항", "해당 스냅샷의 대응 발견사항 없음")
        return
    for name, value in (
        ("규칙", finding.rule_id),
        ("제목", finding.title),
        ("심각도", finding.severity),
        ("검증 상태 (verification_status)", finding.verification_status),
        ("파일", finding.path),
        ("위치", f"line={finding.line}, start_line={finding.start_line}, end_line={finding.end_line}"),
        ("탐지 근거", finding.reason),
        ("권고 조치", finding.recommendation),
        ("기준 매핑 생략 여부", finding.criteria_truncated),
    ):
        report.field(name, value)
    if finding.redacted_snippet is not None:
        report.field("문제 코드", "알려진 비밀값 마스킹 적용")
        report.snippet(finding.redacted_snippet)
    else:
        report.field("문제 코드", "제공되지 않음")
    if finding.evidence_trace:
        report.field("관찰 근거", "제출 범위에서 확인한 사실 · 데이터 흐름 판정 아님")
        for step in finding.evidence_trace:
            step_label = {
                "finding_location": "탐지 위치", "matched_setting": "설정값 확인",
                "dependency_manifest": "의존성 선언 확인", "lockfile_not_in_snapshot": "제출 범위에 잠금 파일 없음",
            }[step.role]
            report.field(step_label, f"{step.path}:{step.line}" if step.line is not None else step.path)
            if step.redacted_snippet and step.redacted_snippet != finding.redacted_snippet:
                report.snippet(step.redacted_snippet)
    if not finding.criteria:
        report.field("관련 점검 기준", "매핑 없음")
    for criterion in finding.criteria:
        report.field(
            "관련 점검 기준",
            f"{criterion.standard_id} | {criterion.criterion_id} | "
            f"{criterion.criterion_labels.ko} | {criterion.criterion_labels.en}",
        )
        report.field(
            "분류",
            f"{criterion.category_id} | {criterion.category_labels.ko} | {criterion.category_labels.en}",
        )
        report.field(
            "매핑 상세",
            f"종류={criterion.mapping_kind}, control_id={criterion.control_id}, "
            f"guide_id={criterion.guide_id}, CWE={', '.join(criterion.cwe_ids)}, "
            f"support_level={criterion.support_level}",
        )


def _file_manifest(report: _Report, files: list[SnapshotFile]) -> None:
    if not files:
        report.field("파일 목록", "메타데이터 없음 (요청 거부 또는 결과에 파일 목록 없음)")
    for item in files:
        report.field("파일", item.path)
        report.field("UTF-8 바이트 수", item.size_bytes)
        report.field("내용 SHA-256", item.content_sha256)


def _change_severity(change: FindingChange) -> str:
    return min((finding.severity for finding in (change.before, change.after) if finding is not None),
               key=_SEVERITIES.index, default="info")


def _append_comparison(report: _Report, comparison: ComparisonResponse) -> None:
    report.heading(1, "KODA 보안 점검·조치 보고서")
    report.note("이 보고서는 정적 점검 참고 자료이며 배포 차단이나 공식 준수 판정을 수행하지 않습니다.")
    report.note(
        "이번 검사에서 미탐지(not_detected)는 해결 검증 완료를 의미하지 않습니다. "
        "검사 실패·미검사·결과 생략·문맥 부족은 별도 확인해야 합니다. "
        "confirmed도 로컬 패턴·흐름 근거를 뜻하며 실제 악용 가능성을 증명하지 않습니다."
    )
    ordered_changes = sorted(comparison.changes, key=lambda change: _SEVERITIES.index(_change_severity(change)))
    report.navigation()
    report.heading(2, "우선 확인: 신규 critical / high", "priority")
    priority = [(index, change) for index, change in enumerate(ordered_changes, start=1)
                if change.status == "new" and _change_severity(change) in {"critical", "high"}]
    report.field("신규 critical / high 비교 레코드 수", len(priority))
    report.note("신규 항목의 근거와 권고 조치를 먼저 검토하십시오. 우선 확인 항목이 없어도 보안성이나 조치 완료를 보증하지 않습니다.")
    for index, change in priority:
        finding = change.after or change.before
        if finding is not None:
            report.note(report.link(f"finding-{index}", f"{finding.severity} | {finding.title} | {finding.path}:{finding.line}"))
    report.heading(2, "비교 요약", "summary")
    report.field("비교 상태", comparison.comparison_status)
    report.field("스키마", comparison.schema_version)
    report.field("참고 전용 / 차단 여부", f"{comparison.advisory_only} / {comparison.blocking}")
    for status, label in _CHANGE_LABELS.items():
        report.field(label, comparison.counts.get(status, 0))
    report.note("아래 표는 고유 취약점 수가 아닌 반환된 비교 레코드 수입니다. 각 레코드는 전후 중 높은 심각도로 한 번 집계합니다. 모호한 대응은 양쪽 발견사항을 별도 레코드로 포함할 수 있습니다.")
    report.table(["심각도", *_CHANGE_LABELS.values(), "합계"], [
        [severity, *[sum(_change_severity(change) == severity and change.status == status for change in ordered_changes)
                      for status in _CHANGE_LABELS],
         sum(_change_severity(change) == severity for change in ordered_changes)]
        for severity in _SEVERITIES
    ])
    for phase, elapsed in sorted(comparison.performance_ms.items()):
        report.field("비교 작업 시간 (ms)", f"{phase} | {elapsed}")
    if not comparison.comparison_gaps:
        report.field("비교 제한", "추가 기록 없음 (검사 범위 제한은 아래 참조)")
    for gap in comparison.comparison_gaps:
        report.field("비교 제한", gap)
    report.heading(2, "검사 상태·범위·출처", "scope")
    for label, files in (("수정 전 제공 파일", comparison.before_files), ("수정 후 제공 파일", comparison.after_files)):
        report.heading(3, label)
        _file_manifest(report, files)
    _scan_details(report, "수정 전 검사", comparison.before)
    _scan_details(report, "수정 후 재검사", comparison.after)
    report.heading(2, "발견사항별 점검·조치 상세", "findings")
    if not comparison.changes:
        report.note("반환된 발견사항이 없습니다. 검사 상태와 미검사 범위를 함께 확인하십시오.")
    for index, change in enumerate(ordered_changes, start=1):
        report.heading(3, f"{index}. {_change_severity(change)} · {_CHANGE_LABELS[change.status]}", f"finding-{index}")
        report.field("분류 사유", change.reason)
        _finding_details(report, "수정 전", change.before)
        _finding_details(report, "수정 후", change.after)


def render_security_report(comparison: ComparisonResponse, format: ReportFormat) -> str:
    """Render all returned changes and coverage limits without claiming fixes."""
    report = _Report(format)
    _append_comparison(report, comparison)
    return report.finish()
