from __future__ import annotations

import unittest
from unittest import mock

from koda_mcp.comparison import compare_scan_results
from koda_mcp.contracts import ScanFinding, ScanPerformance, UnevaluatedFile
from koda_mcp.presentation import build_security_report, summarize_comparison
from koda_mcp.scan_service import _response


class PresentationTests(unittest.TestCase):
    def comparison(self, *, failed=False):
        findings = [ScanFinding(
            rule_id="secret.generic-assignment", severity="high", verification_status="needs_review",
            title="Secret", path="a.py", line=index + 1, start_line=index + 1, end_line=index + 1,
            redacted_snippet='password = "<redacted>"', reason="Review this assignment", recommendation="Use a secret store",
            criteria=[], criteria_truncated=False,
        ) for index in range(15)]
        before = _response(
            "before", 1, "all", execution_status="completed", coverage_status="partial",
            temporary_source_state="deleted", error_code=None, coverage_gaps=["provided_files_only"], findings=findings,
        )
        after = _response(
            "after", 1, "all", execution_status="timed_out" if failed else "completed",
            coverage_status="not_evaluated" if failed else "partial", temporary_source_state="deleted",
            error_code="scan_timeout" if failed else None,
            coverage_gaps=["not_evaluated"] if failed else ["provided_files_only"],
            unevaluated_files=[UnevaluatedFile(path="a.py", scope="code", reason="unsupported_code_file_type")],
        )
        before.performance = ScanPerformance(phase_ms={"total": 20.0}, peak_rss_bytes=1024)
        return compare_scan_results(before, after, {"a.py"}, {"a.py"})

    def test_summary_reduces_payload_and_preserves_limits_counts_and_engine(self):
        full = self.comparison()
        summary = summarize_comparison(full)
        self.assertLess(len(summary.model_dump_json()), len(full.model_dump_json()) * 0.6)
        self.assertEqual(summary.counts, full.counts)
        self.assertEqual(summary.before.findings_count, 15)
        self.assertEqual(summary.before.severity_counts, {"high": 15})
        self.assertEqual(summary.before.engine, full.before.engine)
        self.assertEqual(summary.after.unevaluated_files, full.after.unevaluated_files)
        self.assertEqual(summary.before.performance, full.before.performance)
        self.assertTrue(summary.details_omitted)
        self.assertNotIn("redacted_snippet", summary.model_dump_json())
        self.assertNotIn("changes", summary.model_dump())

    def test_summary_preserves_failure_and_truncation(self):
        full = self.comparison(failed=True)
        full.before.findings_truncated = True
        summary = summarize_comparison(full)
        self.assertEqual(summary.after.execution_status, "timed_out")
        self.assertEqual(summary.after.error_code, "scan_timeout")
        self.assertTrue(summary.before.findings_truncated)
        self.assertEqual(summary.comparison_status, "incomparable")

    def test_summary_does_not_render_report_and_full_remains_default(self):
        full = self.comparison()
        with mock.patch("koda_mcp.reporting.render_security_report", return_value="rendered") as renderer:
            summary = build_security_report(full, detail="summary")
            renderer.assert_not_called()
            self.assertIsNone(summary.report)
            report_only = build_security_report(full, detail="report")
            default = build_security_report(full)
        self.assertEqual(report_only.report, "rendered")
        self.assertEqual(report_only.comparison.schema_version, "koda-comparison-summary-1")
        self.assertEqual(default.comparison.schema_version, "koda-comparison-1")
        self.assertEqual(default.report, "rendered")


if __name__ == "__main__":
    unittest.main()
