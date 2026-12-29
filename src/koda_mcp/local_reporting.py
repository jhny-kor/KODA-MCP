"""Compact CLI/CI reports. Only the opt-in JSON format includes masked evidence."""
from __future__ import annotations

import html
import json
from collections import Counter
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote

from koda_core.models import SEVERITIES, SEVERITY_RANK

from .archive_scan import ArchiveScanResponse
from .comparison import CHANGE_STATUSES
from .contracts import ComparisonResponse, ScanFinding
from .reporting import _sanitize

Review = ArchiveScanResponse | ComparisonResponse
_NOTICE = (
    "Static review of selected files only. Check project context, dependencies and CVEs, "
    "cross-function data flow, runtime behavior and compliance separately."
)
# These baseline limits are always explained above. Keep specific gaps prominent.
_BASELINE_LIMITS = {
    "provided_files_only", "project_context_not_evaluated", "dependency_resolution_not_evaluated",
    "dependency_cve_not_evaluated", "interprocedural_dataflow_not_evaluated", "runtime_not_evaluated",
    "formal_compliance_not_evaluated",
}
_COMPARISON_NOTICE = "A not_detected entry shows a previous match. Verify the fix separately."
_MARKDOWN_LIMIT = 950 * 1024


def evaluation_failed(result: Review) -> bool:
    if isinstance(result, ComparisonResponse):
        if any(scan.execution_status != "completed" for scan in (result.before, result.after)):
            return True
        if "no_changes" in result.comparison_gaps:
            return False
        return (
            "no_supported_files" in result.comparison_gaps
            or (result.before.coverage_status == "not_evaluated" and "files_added" not in result.comparison_gaps)
            or (result.after.coverage_status == "not_evaluated" and "files_deleted" not in result.comparison_gaps)
        )
    return (
        result.execution_status not in ("completed", "partial")
        or (result.coverage_status == "not_evaluated" and not {"deleted_only", "no_changes"}.intersection(result.coverage_gaps))
    )


def _clean(value: str) -> str:
    return " ".join(_sanitize(value).splitlines()).replace("\t", " ")


def _count(value: int, noun: str) -> str:
    return f"{value} {noun}" if value == 1 else f"{value} {noun}s"


def _summary(result: Review) -> dict[str, str]:
    fields: dict[str, str] = {}
    severity: Counter[str]
    if isinstance(result, ComparisonResponse):
        fields["Comparison"] = result.comparison_status
        fields["Standard"] = result.after.selected_standard
        fields["Changes"] = " · ".join(f"{key} {result.counts.get(key, 0)}" for key in CHANGE_STATUSES)
        for label, scan in (("Before", result.before), ("After", result.after)):
            limit = "truncated" if scan.findings_truncated else "not truncated"
            fields[label] = (
                f"{scan.execution_status} · {scan.coverage_status} coverage · {_count(scan.received_file_count, 'file')} · "
                f"{_count(len(scan.findings), 'finding')} shown · {limit}"
            )
            if scan.error_code:
                fields[f"{label} error"] = scan.error_code
        gaps = list(dict.fromkeys([*result.comparison_gaps, *result.before.coverage_gaps, *result.after.coverage_gaps]))
        severity = Counter(item.severity for item in result.after.findings)
        severity_label = "After severity"
    else:
        fields["Execution"] = result.execution_status
        fields["Standard"] = result.selected_standard
        fields["Coverage"] = result.coverage_status
        if result.error_code:
            fields["Error"] = result.error_code
        fields["Files"] = f"{result.files_scanned} scanned · {sum(result.files_skipped.values())} skipped"
        if result.files_skipped:
            fields["Skipped"] = " · ".join(f"{k} {v}" for k, v in sorted(result.files_skipped.items()))
        count = f"at least {result.findings_total}" if result.findings_total_is_lower_bound else str(result.findings_total)
        if result.coverage_status == "not_evaluated":
            fields["Findings"] = "not_evaluated"
        else:
            fields["Findings"] = f"{count} · {len(result.findings)} shown" if result.findings_truncated else count
        gaps = result.coverage_gaps
        severity = Counter(result.severity_counts)
        severity_label = "Severity"
    if severity:
        fields[severity_label] = " · ".join(f"{name} {severity[name]}" for name in reversed(SEVERITIES))
    specific = [gap for gap in gaps if gap not in _BASELINE_LIMITS]
    if specific:
        fields["Coverage gaps"] = ", ".join(specific)
    return fields


def _rows(result: Review) -> Iterator[tuple[str, ScanFinding]]:
    if isinstance(result, ComparisonResponse):
        for change in result.changes:
            finding = change.after or change.before
            if finding:
                side = "after" if change.after else "before"
                yield f"{change.status} ({side})", finding
    else:
        for finding in result.findings:
            yield "current", finding


def _location(item: ScanFinding) -> str:
    return f"{item.path}:{item.start_line}" if item.start_line else item.path


def _markdown_value(value: str) -> str:
    # Keep untrusted paths inside a single code span, even in a GFM table.
    text = _clean(value)
    for char in "`|<>[]":
        text = text.replace(char, f"\\x{ord(char):02x}")
    return f"`{text}`"


def _summary_text(result: Review, markdown: bool) -> str:
    heading = "## " if markdown else ""
    lines = [f"{heading}KODA security review", "", _NOTICE]
    comparison = isinstance(result, ComparisonResponse)
    if comparison:
        lines.append(_COMPARISON_NOTICE)
    lines.append("")
    for label, value in _summary(result).items():
        lines.append(f"- **{label}** · {_markdown_value(value)}" if markdown else f"{label} · {_clean(value)}")
    lines.append("")
    if not (result.changes if isinstance(result, ComparisonResponse) else result.findings):
        lines.append("No rows to display. See the scope and status above.")
        return "\n".join(lines)
    if markdown:
        column = "Change" if comparison else "Finding"
        lines.extend([f"| Severity | {column} | Rule | Location | Verification |", "|---|---|---|---|---|"])
    size = len("\n".join(lines).encode("utf-8")) + 1
    for change, item in _rows(result):
        fields = [item.severity, change if comparison else item.title, item.rule_id, _location(item), item.verification_status]
        if markdown:
            row = "| " + " | ".join(map(_markdown_value, fields)) + " |"
            size += len(row.encode("utf-8")) + 1
            if size > _MARKDOWN_LIMIT - 100:
                lines.append("\nSome rows were omitted to fit the GitHub summary limit.")
                break
        else:
            row = "  ".join(map(_clean, fields)) + f"\n  {_clean(item.recommendation)}"
        lines.append(row)
    return "\n".join(lines)


_STYLE = """
*{box-sizing:border-box}
body{margin:0;color:#152d39;background:#f1f5f8;font:15px/1.55 system-ui,sans-serif}
main{max-width:940px;margin:32px auto;background:white;border:1px solid #d1dce2;
border-radius:14px;overflow:hidden}header,section{padding:28px 36px}
header{background:#123040;color:white}header small{color:#91e4db;letter-spacing:.16em}
h1{font-size:32px;line-height:1.15;margin:12px 0}h2{font-size:20px;margin:0 0 16px}
h3{margin:10px 0 4px;font-size:17px}p{margin:6px 0}header p{color:#dae9ee}
section+section{border-top:1px solid #d1dce2}dl{margin:0;display:grid;grid-template-columns:150px 1fr}
dt,dd{margin:0;padding:8px 0;border-bottom:1px solid #e1e8ed}dt{font-weight:600}
dd,article{overflow-wrap:anywhere;min-width:0}article{padding:18px 0;border-top:1px solid #d1dce2}
code{color:#14566b;white-space:pre-wrap}small{font-weight:600;color:#536776}
b{color:#16575d;text-transform:uppercase;letter-spacing:.06em}
.critical,.high{color:#a12d2d}.medium{color:#925000}
@media(max-width:640px){main{margin:0;border:0;border-radius:0}header,section{padding:20px}
h1{font-size:26px}dl{display:block}dt{padding-bottom:0;border:0}dd{padding-top:2px}}
@media print{body,header{background:white}main{margin:0;border:0}header,header p,header small{color:#152d39}
header,section{padding:12px}article{break-inside:avoid}}
"""


def _html(result: Review) -> str:
    def escape(value: str) -> str:
        return html.escape(_clean(value))

    current = result.after if isinstance(result, ComparisonResponse) else result
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        f"<title>KODA security review</title><style>{_STYLE}</style></head><body><main>",
        f"<header><small>KODA · {escape(current.engine.mcp_server_version)}</small>",
        f"<h1>Security review</h1><p>{_NOTICE}</p>",
    ]
    if isinstance(result, ComparisonResponse):
        parts.append(f"<p>{_COMPARISON_NOTICE}</p>")
    parts.append("</header><section><h2>Summary</h2><dl>")
    for label, value in _summary(result).items():
        if label in ("Comparison", "Coverage", "Coverage gaps", "Changes", "Before", "After", "Skipped"):
            value = value.replace("_", " ")
        parts.append(f"<dt>{escape(label)}</dt><dd>{escape(value)}</dd>")
    parts.append("</dl></section><section><h2>Findings</h2>")
    rows = sorted(_rows(result), key=lambda row: (
        row[0].endswith("(before)"), -SEVERITY_RANK[row[1].severity], row[1].path, row[1].line or 0,
    ))
    if not rows:
        parts.append("<p>No findings to display. Check the execution and coverage details above.</p>")
    for change, item in rows:
        parts.extend([
            (f'<article><small><b class="{item.severity}">{item.severity}</b> · '
             f'{escape(change)} · {escape(item.verification_status)}</small>'),
            f"<h3>{escape(item.title)}</h3><code>{escape(_location(item))} · {escape(item.rule_id)}</code>",
            f"<p>{escape(item.recommendation)}</p>",
        ])
        if item.criteria:
            criteria = ", ".join(f"{criterion.standard_id} / {criterion.criterion_id}" for criterion in item.criteria)
            parts.append(f"<small>Related criteria · {escape(criteria)}{' …' if item.criteria_truncated else ''}</small>")
        parts.append("</article>")
    return "\n".join([*parts, "</section></main></body></html>"])


def _sarif(result: Review) -> str:
    # A location from a removed line would incorrectly annotate the current tree.
    current = result.after if isinstance(result, ComparisonResponse) else result
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    indices: dict[str, int] = {}
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    for item in current.findings:
        if item.rule_id not in indices:
            indices[item.rule_id] = len(rules)
            rules.append({
                "id": item.rule_id, "shortDescription": {"text": _clean(item.title)},
                "help": {"text": _clean(item.recommendation)}, "properties": {"tags": ["security"]},
            })
        physical: dict[str, Any] = {"artifactLocation": {"uri": quote(item.path, safe="/")}}
        if item.start_line:
            physical["region"] = {"startLine": item.start_line, "endLine": item.end_line or item.start_line}
        results.append({
            "ruleId": item.rule_id, "ruleIndex": indices[item.rule_id], "level": levels[item.severity],
            "message": {"text": _clean(item.title)}, "locations": [{"physicalLocation": physical}],
            "properties": {"severity": item.severity, "verificationStatus": item.verification_status},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "KODA", "version": current.engine.mcp_server_version, "rules": rules}},
            "invocations": [{"executionSuccessful": not evaluation_failed(result) and current.execution_status == "completed"}],
            "properties": {"summary": _summary(result), "findingsTruncated": current.findings_truncated},
            "results": results,
        }],
    }, ensure_ascii=False, indent=2)


def render_review(result: Review, output_format: str) -> str:
    if output_format == "json":
        return result.model_dump_json(indent=2)
    if output_format == "sarif":
        return _sarif(result)
    if output_format == "html":
        return _html(result)
    if output_format in ("text", "markdown"):
        return _summary_text(result, output_format == "markdown")
    raise ValueError("unsupported format")
