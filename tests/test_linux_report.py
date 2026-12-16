from __future__ import annotations

import hashlib
import json
import re
import unittest
from base64 import b64encode
from html import unescape
from unittest.mock import patch

from koda_mcp.comparison import compare_scan_results
from koda_mcp.contracts import ScanFinding
from koda_mcp.linux_report import (
    DETAIL_FILENAME,
    REPORT_FILENAME,
    render_linux_html_pair,
)
from koda_mcp.presentation import build_security_report
from koda_mcp.scan_service import _response
from koda_mcp.server import _report_tool_result


def _example(*, failed: bool = False, truncated: bool = False):
    finding = ScanFinding(
        rule_id="config.debug-enabled", severity="medium", verification_status="confirmed", path="app.py",
        line=3, start_line=3, end_line=3, title='Debug <sample> & "example"', reason="Debug mode is enabled",
        recommendation="Disable debug mode", redacted_snippet="app.run(debug=True)", criteria=[],
        criteria_truncated=False, evidence_status="observed", evidence_trace=[{
            "role": "matched_setting", "path": "app.py", "line": 3, "redacted_snippet": "app.run(debug=True)",
        }],
    )
    before = _response("before", 1, "all", execution_status="completed", coverage_status="partial",
                       temporary_source_state="deleted", error_code=None, coverage_gaps=[], findings=[finding])
    after = _response("after", 1, "all", execution_status="timed_out" if failed else "completed",
                      coverage_status="not_evaluated" if failed else "partial", temporary_source_state="deleted",
                      error_code="scan_timeout" if failed else None, coverage_gaps=["provided_files_only"],
                      findings=[] if failed else [finding], findings_truncated=truncated)
    return compare_scan_results(before, after, {"app.py"}, {"app.py"})


class LinuxReportTests(unittest.TestCase):
    def test_pair_uses_linux_layout_links_escaped_evidence_and_offline_policy(self):
        result = build_security_report(_example(truncated=True), format="html", detail="report")
        self.assertEqual(result.report_status, "ready")
        self.assertEqual((result.report_filename, result.report_detail_filename), (REPORT_FILENAME, DETAIL_FILENAME))
        main, detail = result.report or "", result.report_detail or ""
        self.assertIn('class="koda-main-hero"', main)
        self.assertIn('class="source-summary-table"', main)
        self.assertIn('href="report-detail.html"', main)
        self.assertIn('class="source_context source-context"', detail)
        self.assertIn('href="report.html"', detail)
        self.assertIn('aria-label="MCP 전후 비교"', detail)
        self.assertIn('href="#mcp-findings"', detail)
        self.assertEqual(detail.count('id="findings"'), 1)
        self.assertEqual(detail.count('id="mcp-findings"'), 1)
        self.assertIn("설정값 확인", detail)
        self.assertIn("표시 건수는 전체 건수가 아닙니다", main)
        for document in (main, detail):
            self.assertIn("Debug &lt;sample&gt; &amp; &quot;example&quot;", document)
            self.assertNotIn("<sample>", document)
            self.assertNotIn("__KODA_MARK__", document)
            self.assertNotRegex(document, r'(?:src|href)="https?://')
            policy = unescape(re.search(r'Content-Security-Policy" content="([^"]+)"', document)[1])
            for script in re.findall(r"<script>(.*?)</script>", document, re.DOTALL):
                self.assertIn("'sha256-" + b64encode(hashlib.sha256(script.encode()).digest()).decode() + "'", policy)

    def test_failed_after_is_unmeasured_in_both_documents(self):
        main, detail = render_linux_html_pair(_example(failed=True))
        for document in (main, detail):
            self.assertIn("수정 후 미평가", document)
            self.assertNotIn("탐지된 취약점이 없습니다", document)
            self.assertNotIn("미평가건", document)
        self.assertNotIn('id="source-main-filter-count"', main)
        self.assertNotIn('<section class="source-severity-panel">', main)
        self.assertNotIn('id="visibleCount"', detail)
        self.assertIn("scan_timeout", detail)

    def test_summary_skips_render_and_oversize_drops_both_documents(self):
        comparison = _example()
        with patch("koda_mcp.linux_report.render_linux_html_pair") as renderer:
            response = build_security_report(comparison, "html", "summary")
            renderer.assert_not_called()
        self.assertEqual(response.report_status, "omitted")
        self.assertIsNone(response.report_detail)
        with patch("koda_mcp.linux_report.MAX_HTML_PAIR_BYTES", 1):
            response = build_security_report(comparison, "html", "report")
        self.assertEqual(response.report_status, "too_large")
        self.assertIsNone(response.report)
        self.assertIsNone(response.report_detail)
        self.assertEqual(response.comparison.counts, comparison.counts)

    def test_wire_bound_keeps_equivalent_fallback_and_compare_metadata(self):
        response = build_security_report(_example(), "html", "full")
        with patch("koda_mcp.server.MAX_REPORT_WIRE_BYTES", 12_000):
            result = _report_tool_result(response)
        self.assertFalse(result.is_error)
        self.assertEqual(result.structured_content["report_status"], "too_large")
        self.assertIsNone(result.structured_content["report"])
        self.assertIsNone(result.structured_content["report_detail"])
        self.assertEqual(result.structured_content["comparison"]["counts"], response.comparison.counts)
        self.assertEqual(json.loads(result.content[0].text), result.structured_content)
