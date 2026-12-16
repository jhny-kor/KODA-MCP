from __future__ import annotations

import unittest

from koda_mcp.contracts import ScanFinding, UnevaluatedFile
from koda_mcp.scan_projection import ScanOutput, project_scan
from koda_mcp.scan_service import _response


def result(*, status="completed", error_code=None, **updates):
    scan = _response(
        "test-request", 1, "sw-dev-security-49",
        execution_status=status, coverage_status="partial" if status == "completed" else "not_evaluated",
        temporary_source_state="deleted" if status == "completed" else "not_created",
        error_code=error_code, coverage_gaps=["provided_files_only"] if status == "completed" else ["not_evaluated"],
    )
    return scan.model_copy(update=updates)


class ScanProjectionTests(unittest.TestCase):
    @staticmethod
    def fixture_finding() -> ScanFinding:
        return ScanFinding(
            rule_id="config.debug-enabled", severity="medium", verification_status="confirmed",
            title="Debug enabled", path="app.py", line=3, start_line=3, end_line=3,
            redacted_snippet="app.run(debug=True)", reason="fixture reason", recommendation="fixture recommendation",
            criteria=[], criteria_truncated=False,
        )

    def test_full_is_unchanged_on_the_wire_and_summary_contains_no_evidence(self):
        scan = result(findings=[self.fixture_finding()])
        full = project_scan(scan)
        self.assertEqual(full.model_dump(mode="json"), scan.model_dump(mode="json"))
        self.assertEqual(ScanOutput.model_validate_json(full.model_dump_json()).root, scan)
        projected = project_scan(scan, "summary")
        data = projected.model_dump(mode="json")
        self.assertEqual(ScanOutput.model_validate_json(projected.model_dump_json()).root, projected.root)
        self.assertEqual(data["findings_count"], 1)
        self.assertEqual(data["severity_counts"], {"medium": 1})
        self.assertEqual(data["verification_counts"], {"confirmed": 1})
        self.assertEqual(data["engine"], scan.engine.model_dump(mode="json"))
        self.assertEqual(data["coverage_gaps"], scan.coverage_gaps)
        self.assertEqual(data["next_action"]["code"], "view_full_findings")
        self.assertTrue(data["details_omitted"])
        self.assertTrue(data["advisory_only"])
        self.assertFalse(data["blocking"])
        self.assertNotIn("findings", data)
        for evidence in ("app.run(debug=True)", "fixture reason", "fixture recommendation"):
            self.assertNotIn(evidence, projected.model_dump_json())

    def test_noncompletion_never_recommends_treating_findings_as_absent(self):
        for status, error, action in (
            ("rejected", "empty_files", "supply_files"),
            ("rejected", "duplicate_path", "correct_paths"),
            ("rejected", "unsupported_file_type", "submit_supported_text"),
            ("rejected", "request_too_large", "reduce_batch"),
            ("busy", "busy", "retry_later"),
            ("timed_out", "scan_timeout", "reduce_batch"),
            ("failed", "result_invalid", "inspect_scan_error"),
        ):
            with self.subTest(status=status, error=error):
                scan = result(status=status, error_code=error, findings=[self.fixture_finding()])
                projected = project_scan(scan, "summary")
                summary = projected.root
                self.assertEqual(summary.execution_status, status)
                self.assertEqual(summary.coverage_status, "not_evaluated")
                self.assertEqual(summary.error_code, error)
                self.assertEqual(summary.next_action.code, action)
                self.assertIsNone(projected.model_dump(mode="json")["findings_count"])
                self.assertEqual(summary.severity_counts, {})
                self.assertEqual(summary.verification_counts, {})

    def test_completed_but_not_evaluated_has_no_counts(self):
        scan = result(coverage_status="not_evaluated", findings=[self.fixture_finding()])
        summary = project_scan(scan, "summary").root
        self.assertIsNone(summary.findings_count)
        self.assertEqual(summary.severity_counts, {})
        self.assertEqual(summary.verification_counts, {})
        self.assertEqual(summary.next_action.code, "inspect_scan_error")

    def test_completed_summary_preserves_scope_and_truncation(self):
        unscanned = UnevaluatedFile(path="app.svelte", scope="code", reason="unsupported_code_file_type")
        cases = [
            ({"findings_truncated": True}, "reduce_batch"),
            ({"coverage_gaps": ["dependency_lockfile_presence_not_evaluated"]}, "add_reference_files"),
            ({"unevaluated_files": [unscanned]}, "review_unevaluated_scope"),
            ({}, "review_coverage"),
        ]
        for updates, action in cases:
            with self.subTest(action=action):
                scan = result(**updates)
                summary = project_scan(scan, "summary").root
                self.assertEqual(summary.next_action.code, action)
                self.assertEqual(summary.findings_truncated, scan.findings_truncated)
                self.assertEqual(summary.unevaluated_files, scan.unevaluated_files)
                self.assertEqual(summary.coverage_status, "partial")
                self.assertEqual(summary.findings_count, 0)
