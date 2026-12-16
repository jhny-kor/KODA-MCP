"""Adapt MCP observations to the vendored KODA Linux source HTML renderer."""
from __future__ import annotations

import hashlib
import html
import re
from base64 import b64encode
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .contracts import ComparisonResponse, ScanFinding, ScanResponse
from .linux_report_renderer import render_source_html_pair
from .reporting import _append_comparison, _Report, _sanitize

REPORT_FILENAME = "report.html"
DETAIL_FILENAME = "report-detail.html"
MAX_HTML_PAIR_BYTES = 8 * 1024 * 1024


def _finding_payload(item: ScanFinding) -> dict[str, object]:
    snippet = _sanitize(item.redacted_snippet) if item.redacted_snippet is not None else None
    return {
        "severity": item.severity,
        "verification_status": item.verification_status,
        "rule_id": item.rule_id,
        "title": _sanitize(item.title),
        "path": _sanitize(item.path),
        "line": item.line,
        "description": _sanitize(item.reason),
        "evidence": snippet if snippet is not None else _sanitize(item.reason),
        "recommendation": _sanitize(item.recommendation),
        "source_context": {"lines": [{"number": item.line, "text": snippet, "is_focus": True}]}
        if item.line is not None and snippet is not None else None,
    }


def _rule_mappings(scan: ScanResponse) -> dict[str, list[dict[str, object]]]:
    mappings: dict[str, list[dict[str, object]]] = defaultdict(list)
    labels = {reference.standard_id: reference.labels.model_dump() for reference in scan.standard_references}
    for item in scan.findings:
        if item.rule_id in mappings:
            continue
        values = mappings[item.rule_id]
        for criterion in item.criteria:
            if scan.selected_standard != "all" and scan.selected_standard != criterion.standard_id:
                continue
            values.append({
                # Linux's `all` is a category selector, whereas MCP uses it
                # as a standard selector. Preserve the actual labels below.
                "standard_id": scan.selected_standard,
                "standard_labels": labels.get(criterion.standard_id, criterion.standard_id),
                "official_id": criterion.criterion_id,
                "guide_id": criterion.guide_id,
                "control_title": criterion.criterion_labels.model_dump(),
                "cwe_ids": criterion.cwe_ids,
            })
    return dict(mappings)


def _payload(comparison: ComparisonResponse) -> dict[str, object]:
    scan = comparison.after
    evaluated = scan.execution_status == "completed" and scan.coverage_status != "not_evaluated"
    findings = scan.findings if evaluated else []
    severity = Counter(item.severity for item in findings)
    unknown = "미평가"
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return {
        "generated_display": generated,
        "scan": {"kind": "source", "path": "MCP 제출 파일 · 수정 후", "standard": scan.selected_standard,
                 "standard_category": "all"},
        "summary": {
            "displayed_finding_count": len(findings) if evaluated else unknown,
            "by_severity": {name: severity[name] if evaluated else unknown
                            for name in ("critical", "high", "medium", "low", "info")},
        },
        "findings_by_language": {"ko": [_finding_payload(item) for item in findings]},
        "standards": [{"id": ref.standard_id, "labels": ref.labels.model_dump()}
                      for ref in scan.standard_references],
        "rule_mappings": _rule_mappings(scan) if evaluated else {},
        # A per-finding mapping is not a SW49 control evaluation. Leaving the
        # optional Linux matrix absent avoids inventing PASS or coverage.
    }


def _script_policy(document: str) -> str:
    scripts = re.findall(r"<script>(.*?)</script>", document, flags=re.DOTALL)
    hashes = " ".join("'sha256-" + b64encode(hashlib.sha256(script.encode()).digest()).decode("ascii") + "'"
                      for script in scripts)
    policy = ("default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
              "base-uri 'none'; form-action 'none'; script-src " + (hashes or "'none'"))
    tag = f'<meta http-equiv="Content-Security-Policy" content="{html.escape(policy, quote=True)}">'
    return document.replace('<meta charset="utf-8">', '<meta charset="utf-8">' + tag, 1)


def render_linux_html_pair(comparison: ComparisonResponse) -> tuple[str, str]:
    """Return KODA Linux's source summary and detail, plus MCP scope evidence."""
    main, detail = render_source_html_pair(_payload(comparison), DETAIL_FILENAME)
    after = comparison.after
    evaluated = after.execution_status == "completed" and after.coverage_status != "not_evaluated"
    if not evaluated:
        empty_label = "수정 후 미평가 · 검사 상태와 오류를 확인하세요."
    elif after.findings_truncated:
        empty_label = "반환된 항목이 없습니다. 결과 한도와 검사 범위를 확인하세요."
    else:
        empty_label = "평가한 범위에서 반환된 발견사항이 없습니다. 안전성 또는 해결을 증명하지 않습니다."
    status_note = (
        '<aside class="koda-main-note mcp-report-scope" aria-label="MCP 검사 범위">'
        '<strong>MCP 제출 파일에 대한 부분 정적 검사</strong>'
        f'<p>수정 전 {html.escape(comparison.before.execution_status)} · 수정 후 {html.escape(after.execution_status)} '
        f'· 비교 {html.escape(comparison.comparison_status)}. '
        '아래 KODA Linux 표와 건수는 수정 후 반환된 발견사항입니다. '
        '저장소 전체, 런타임, 공식 준수 및 조치 완료를 판정하지 않습니다.</p>'
        + ('<p>발견사항이 잘렸습니다. 표시 건수는 전체 건수가 아닙니다.</p>' if after.findings_truncated else "")
        + '</aside>'
    )
    main = main.replace('href="__KODA_MARK__"', 'href="data:,"', 1).replace(
        '<section class="koda-main-cards">', status_note + '<section class="koda-main-cards">', 1,
    )
    main = main.replace('<span>전체 취약점</span>', '<span>반환 발견사항</span>', 1)
    main = main.replace('필터 결과 ${visible.toLocaleString()}건 / 전체',
                        '표시 그룹 내 발견사항 ${visible.toLocaleString()}건 / 전체', 1)
    if not evaluated:
        # Linux's native empty result controls assume an evaluated scan.
        # Retain the report shell and replace controls that would imply zero.
        main = re.sub(r'<div class="koda-main-note">.*?</div>', '', main, count=1, flags=re.DOTALL)
        for section in ("source-main-filters", "source-severity-panel"):
            main = re.sub(rf'<section class="{section}"[^>]*>.*?</section>', '', main, count=1, flags=re.DOTALL)
        detail = re.sub(r'<div class="toolbar">.*?</div><p><span id="visibleCount">0</span> / 0</p>',
                        '', detail, count=1, flags=re.DOTALL)
        # Detail's native script assumes its toolbar is present.
        detail = re.sub(r'<script>.*?</script>', '', detail, count=1, flags=re.DOTALL)
    main = main.replace('</main>', '<p>전후 비교·검사 제한·근거는 상세 보고서를 확인하세요.</p></main>', 1)
    main = main.replace('<td colspan="5">탐지된 취약점이 없습니다.</td>', f'<td colspan="5">{empty_label}</td>', 1)
    detail = detail.replace('<p class="empty">탐지된 취약점이 없습니다.</p>', f'<p class="empty">{empty_label}</p>', 1)
    body = _Report("html", anchor_prefix="mcp-")
    _append_comparison(body, comparison)
    appendix = (
        f'<section class="mcp-comparison" aria-label="MCP 전후 비교">{"".join(body.parts)}</section>'
    )
    style = ('<style>.mcp-report-scope,.mcp-comparison{margin:1.5rem 0;padding:1rem;border:1px solid #dce4ee;'
             'border-radius:12px;background:#fff;overflow-wrap:anywhere}.mcp-comparison pre{white-space:pre-wrap;'
             'overflow-wrap:anywhere}.mcp-comparison table{width:100%;border-collapse:collapse;font-size:.85em;'
             'table-layout:fixed}.mcp-comparison td,.mcp-comparison th{padding:.25em;border:1px solid #dce4ee;'
             'overflow-wrap:anywhere}.mcp-comparison nav a{margin-right:.65em}</style>')
    detail = detail.replace('</head>', style + '</head>', 1)
    detail = detail.replace('</main>', appendix + '</main>', 1)
    detail = re.sub(r'(<main\b[^>]*>)', lambda m: m[1] + status_note + f'<p><a href="{REPORT_FILENAME}">요약 보고서</a></p>', detail, count=1)
    return _script_policy(main), _script_policy(detail)
