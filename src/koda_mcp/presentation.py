"""Explicit response projections; full evidence remains the default."""
from __future__ import annotations

from collections import Counter

from .contracts import (
    ComparisonResponse,
    ComparisonSummary,
    ReportDetail,
    ReportFormat,
    ScanResponse,
    ScanSummary,
    SecurityReportResponse,
)


def summarize_scan(scan: ScanResponse) -> ScanSummary:
    data = scan.model_dump(exclude={"schema_version", "advisory_only", "blocking", "findings", "standard_references", "mapping_notice"})
    return ScanSummary(
        **data,
        findings_count=len(scan.findings),
        severity_counts=dict(sorted(Counter(finding.severity for finding in scan.findings).items())),
    )


def summarize_comparison(comparison: ComparisonResponse) -> ComparisonSummary:
    return ComparisonSummary(
        comparison_status=comparison.comparison_status,
        comparison_gaps=comparison.comparison_gaps,
        before=summarize_scan(comparison.before),
        after=summarize_scan(comparison.after),
        before_files=comparison.before_files,
        after_files=comparison.after_files,
        counts=comparison.counts,
        performance_ms=comparison.performance_ms,
    )


def build_security_report(
    comparison: ComparisonResponse,
    format: ReportFormat = "markdown",
    detail: ReportDetail = "full",
) -> SecurityReportResponse:
    from .reporting import render_security_report

    if detail not in {"full", "summary", "report"}:
        raise ValueError("unsupported report detail")
    response = SecurityReportResponse(
        format=format,
        media_type="text/markdown" if format == "markdown" else "text/html",
        comparison=comparison if detail == "full" else summarize_comparison(comparison),
        report=None,
        report_status="omitted" if detail == "summary" else "ready",
        detail=detail,
    )
    if detail == "summary":
        return response
    if format == "markdown":
        response.report = render_security_report(comparison, format)
        return response

    from .linux_report import (
        DETAIL_FILENAME,
        MAX_HTML_PAIR_BYTES,
        REPORT_FILENAME,
        render_linux_html_pair,
    )

    main, html_detail = render_linux_html_pair(comparison)
    if len(main.encode("utf-8")) + len(html_detail.encode("utf-8")) > MAX_HTML_PAIR_BYTES:
        response.report_status = "too_large"
        return response
    response.report = main
    response.report_detail = html_detail
    response.report_filename = REPORT_FILENAME
    response.report_detail_filename = DETAIL_FILENAME
    return response
