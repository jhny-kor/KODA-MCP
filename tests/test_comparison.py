from __future__ import annotations

import asyncio
import hashlib
import tempfile
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from unittest import mock

from pydantic import ValidationError

from koda_mcp import scan_service
from koda_mcp.comparison import compare_changed_files, compare_scan_results
from koda_mcp.contracts import (
    ChangedFile,
    ComparisonRequest,
    PathMapping,
    ScanFinding,
    UnevaluatedFile,
)


def finding(line: int | None = 1, snippet: str = "danger(value)", **updates) -> ScanFinding:
    values = {
        "rule_id": "code.command-injection", "severity": "high", "verification_status": "needs_review",
        "title": "Command injection", "path": "app.py", "line": line, "start_line": line, "end_line": line,
        "redacted_snippet": snippet, "reason": "Local candidate", "recommendation": "Validate input",
        "criteria": [], "criteria_truncated": False,
    }
    values.update(updates)
    return ScanFinding(**values)


def scan(*findings: ScanFinding, **updates):
    response = scan_service._response(
        "test-request", 1, "sw-dev-security-49", execution_status="completed",
        coverage_status="partial", temporary_source_state="deleted", error_code=None,
        coverage_gaps=["provided_files_only"], findings=list(findings),
    )
    return response.model_copy(update=updates)


class ComparisonTests(unittest.TestCase):
    def compare(self, before, after, before_paths=None, after_paths=None):
        result = compare_scan_results(
            before, after,
            {"app.py"} if before_paths is None else before_paths,
            {"app.py"} if after_paths is None else after_paths,
        )
        # Every original occurrence is represented exactly once, including
        # ambiguous repeated evidence. No silent loss during pairing.
        self.assertCountEqual([change.before for change in result.changes if change.before], before.findings)
        self.assertCountEqual([change.after for change in result.changes if change.after], after.findings)
        self.assertEqual(sum(result.counts.values()), len(result.changes))
        return result

    def test_new_persistent_moved_and_not_detected(self):
        cases = (
            (scan(), scan(finding()), "new"),
            (scan(finding()), scan(finding()), "persistent"),
            (scan(finding()), scan(finding(line=9)), "moved"),
            (scan(finding()), scan(), "not_detected"),
        )
        for before, after, expected in cases:
            with self.subTest(expected=expected):
                result = self.compare(before, after)
                self.assertEqual(result.comparison_status, "completed")
                self.assertEqual([change.status for change in result.changes], [expected])
                if expected == "not_detected":
                    self.assertIn("해결 또는 안전을 검증한 것은 아닙니다", result.changes[0].reason)

    def test_line_number_alone_never_matches_changed_evidence(self):
        result = self.compare(scan(finding()), scan(finding(snippet="danger(other)")))
        self.assertEqual(result.counts["needs_review"], 1)
        self.assertEqual(result.counts["not_detected"], 0)
        self.assertIn("ambiguous_finding_identity", result.comparison_gaps)

    def test_duplicate_redacted_evidence_is_ambiguous(self):
        result = self.compare(scan(finding(), finding(line=2)), scan(finding(line=8)))
        self.assertEqual(result.counts["needs_review"], 3)
        self.assertEqual(result.counts["not_detected"], 0)
        self.assertEqual(result.counts["moved"], 0)

    def test_truncated_snippet_does_not_prove_movement(self):
        result = self.compare(scan(finding(snippet="danger(...")), scan(finding(line=3, snippet="danger(...")))
        self.assertEqual(result.counts["needs_review"], 1)

    def test_any_failed_scan_or_truncation_blocks_absence_claims(self):
        for side in ("before", "after"):
            for status in ("busy", "failed", "timed_out", "rejected", "truncated"):
                with self.subTest(side=side, status=status):
                    before, after = scan(finding()), scan()
                    updates = {"findings_truncated": True} if status == "truncated" else {
                        "execution_status": status, "coverage_status": "not_evaluated",
                    }
                    if side == "before":
                        before = before.model_copy(update=updates)
                    else:
                        after = after.model_copy(update=updates)
                    result = self.compare(before, after)
                    self.assertEqual(result.comparison_status, "incomparable")
                    self.assertEqual(result.counts["not_detected"], 0)
                    self.assertEqual(result.counts["incomparable"], 1)

    def test_engine_and_standard_changes_are_incomparable(self):
        before = scan(finding())
        for after in (
            scan(selected_standard="all"),
            scan(engine=before.engine.model_copy(update={"koda_source_tree_sha256": "different"})),
        ):
            result = self.compare(before, after)
            self.assertEqual(result.comparison_status, "incomparable")
            self.assertEqual(result.counts["not_detected"], 0)

    def test_omitted_or_renamed_file_is_not_a_fix(self):
        result = self.compare(scan(finding()), scan(finding(path="renamed.py")), after_paths={"renamed.py"})
        self.assertEqual(result.counts["incomparable"], 2)
        self.assertEqual(result.counts["not_detected"], 0)
        self.assertIn("file_scope_changed", result.comparison_gaps)

    def test_changed_scope_keeps_common_files_comparable(self):
        result = self.compare(scan(finding()), scan(), before_paths={"app.py", "other.py"})
        self.assertEqual(result.comparison_status, "partial")
        self.assertEqual(result.counts["not_detected"], 1)

    def test_skipped_file_is_not_a_fix_even_with_completed_scan(self):
        from koda_mcp.contracts import UnevaluatedFile
        after = scan(unevaluated_files=[UnevaluatedFile(path="app.py", scope="all_checks", reason="line_length_limit")])
        result = self.compare(scan(finding()), after)
        self.assertEqual(result.counts["incomparable"], 1)
        self.assertEqual(result.counts["not_detected"], 0)

    def test_line_less_finding_can_remain_present(self):
        item = finding(line=None, start_line=None, end_line=None, redacted_snippet=None)
        result = self.compare(scan(item), scan(item))
        self.assertEqual(result.counts["persistent"], 1)

    def test_multiple_changed_candidates_keep_all_occurrences(self):
        result = self.compare(
            scan(finding(snippet="a"), finding(line=2, snippet="b")),
            scan(finding(snippet="c"), finding(line=2, snippet="d")),
        )
        self.assertEqual(result.counts["needs_review"], 4)

    def test_clean_scans_keep_partial_coverage_and_no_safety_verdict(self):
        result = self.compare(scan(), scan())
        self.assertEqual(result.changes, [])
        self.assertEqual(result.before.coverage_status, "partial")
        self.assertTrue(result.advisory_only)
        self.assertFalse(result.blocking)

    def test_request_budgets_and_unknown_fields(self):
        file = {"path": "app.py", "content": ""}
        for args in (
            {"before_files": [], "after_files": [file]},
            {"before_files": [file] * 21, "after_files": [file]},
            {"before_files": [file], "after_files": [file], "baseline_id": "unknown"},
            {"before_files": [{"path": "a.py", "content": "x" * (3 * 1024 * 1024)}],
             "after_files": [{"path": "a.py", "content": "x" * (3 * 1024 * 1024)}]},
        ):
            with self.assertRaises(ValidationError):
                ComparisonRequest(**args)

    def test_invalid_snapshot_validation_does_not_echo_source(self):
        secret = "validation-private-source-sentinel"
        with self.assertRaises(ValidationError) as raised:
            ComparisonRequest(before_files=[], after_files=[ChangedFile(path="app.py", content=secret)])
        self.assertNotIn(secret, str(raised.exception))

    def test_sequential_scans_use_same_selected_standard(self):
        request = ComparisonRequest(before_files=[ChangedFile(path="app.py", content="old")],
                                    after_files=[ChangedFile(path="app.py", content="new")], standard="all")
        with mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock) as scanner:
            scanner.side_effect = [scan(selected_standard="all"), scan(selected_standard="all")]
            result = asyncio.run(compare_changed_files(request))
        self.assertEqual(scanner.await_count, 2)
        self.assertEqual([call.kwargs for call in scanner.await_args_list], [
            {"admitted": True, "timeout_seconds": scan_service.SCAN_TIMEOUT_SECONDS},
            {"admitted": True, "timeout_seconds": scan_service.SCAN_TIMEOUT_SECONDS},
        ])
        self.assertEqual([call.args[0].standard for call in scanner.await_args_list], ["all", "all"])
        self.assertEqual([call.args[0].files[0].content for call in scanner.await_args_list], ["old", "new"])
        self.assertEqual(result.comparison_status, "completed")

    def test_real_scan_moved_and_missing_results_are_redacted_and_cleaned(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(scan_service, "TEMP_ROOT_BASE", Path(directory) / "scan"):
            secret = "comparison-private-value-456789"
            before = f'password = "{secret}"\n'
            request = ComparisonRequest(
                before_files=[ChangedFile(path="app.py", content=before)],
                after_files=[ChangedFile(path="app.py", content="\n" + before)],
            )
            moved = asyncio.run(compare_changed_files(request))
            self.assertEqual(moved.before.execution_status, "completed")
            self.assertEqual(moved.after.execution_status, "completed")
            self.assertEqual(moved.counts["moved"], 1)
            self.assertEqual(moved.before_files[0].path, "app.py")
            self.assertEqual(moved.before_files[0].content_sha256, hashlib.sha256(before.encode()).hexdigest())
            self.assertEqual(moved.before_files[0].size_bytes, len(before.encode()))
            self.assertNotIn(secret, moved.model_dump_json())
            request.after_files = [ChangedFile(path="app.py", content="value = 1\n")]
            gone = asyncio.run(compare_changed_files(request))
            self.assertEqual(gone.counts["not_detected"], 1)
            self.assertFalse(any(scan_service.TEMP_ROOT_BASE.iterdir()))

    def test_invalid_paths_preserve_scanner_rejection(self):
        request = ComparisonRequest(
            before_files=[ChangedFile(path="../invalid.py", content="")],
            after_files=[ChangedFile(path="app.py", content="")],
        )
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(scan_service, "TEMP_ROOT_BASE", Path(directory) / "scan"):
            result = asyncio.run(compare_changed_files(request))
            self.assertEqual(result.before.error_code, "invalid_path")
            self.assertEqual(result.comparison_status, "incomparable")
            self.assertFalse(any(scan_service.TEMP_ROOT_BASE.glob("*")))

    def test_scope_exclusions_only_block_corresponding_rules(self):
        old = scan(finding(), finding(rule_id="secret.generic-assignment"), finding(rule_id="dependency.lock-file-missing"))
        after = scan(unevaluated_files=[UnevaluatedFile(path="app.py", scope="code", reason="unsupported_code_file_type")])
        result = self.compare(old, after)
        self.assertEqual(result.comparison_status, "partial")
        states = {change.before.rule_id: change.status for change in result.changes if change.before}
        self.assertEqual(states, {"code.command-injection": "incomparable", "secret.generic-assignment": "not_detected",
                                  "dependency.lock-file-missing": "not_detected"})
        unknown = self.compare(scan(finding(rule_id="unknown.rule")), after)
        self.assertEqual(unknown.counts["incomparable"], 1)
        for scope, rule in (("secrets", "secret.generic-assignment"), ("configuration_text", "config.debug")):
            with self.subTest(scope=scope):
                result = self.compare(scan(finding(rule_id=rule)), scan(unevaluated_files=[
                    UnevaluatedFile(path="app.py", scope=scope, reason="unsupported_code_file_type")]))
                self.assertEqual(result.counts["incomparable"], 1)

    def test_explicit_rename_matches_and_preserves_original_paths(self):
        result = compare_scan_results(scan(finding()), scan(finding(path="renamed.py")), {"app.py"}, {"renamed.py"},
                                      path_mappings={"app.py": "renamed.py"})
        self.assertEqual(result.comparison_status, "completed")
        self.assertEqual(result.counts["moved"], 1)
        self.assertEqual(result.changes[0].before.path, "app.py")
        self.assertEqual(result.changes[0].after.path, "renamed.py")
        skipped = compare_scan_results(scan(finding()), scan(unevaluated_files=[
            UnevaluatedFile(path="renamed.py", scope="code", reason="unsupported_code_file_type")]),
            {"app.py"}, {"renamed.py"}, path_mappings={"app.py": "renamed.py"})
        self.assertEqual(skipped.counts["incomparable"], 1)

    def test_distinct_redacted_neighbor_context_disambiguates_repeated_code(self):
        source = "# alpha\na = 1\ndanger(value)\na = 2\n# end alpha\n\n# beta\nb = 1\ndanger(value)\nb = 2\n# end beta\n"
        result = compare_scan_results(scan(finding(line=3), finding(line=9)), scan(finding(line=4), finding(line=10)),
                                      {"app.py"}, {"app.py"}, before_sources={"app.py": source},
                                      after_sources={"app.py": "\n" + source})
        self.assertEqual(result.counts["moved"], 2)
        self.assertEqual(len(result.changes), 2)
        self.assertNotIn("fingerprint", result.model_dump_json())

    def test_masked_neighbor_context_cannot_disambiguate_repeated_code(self):
        secret = "private-context-value-1234"
        source = f'password = "{secret}"\na = 1\ndanger(value)\na = 2\n# end\n'
        result = compare_scan_results(scan(finding(line=3), finding(line=3)), scan(finding(line=4)),
                                      {"app.py"}, {"app.py"}, before_sources={"app.py": source},
                                      after_sources={"app.py": "\n" + source})
        self.assertEqual(result.counts["needs_review"], 3)
        self.assertEqual(result.counts["moved"], 0)
        self.assertNotIn(secret, result.model_dump_json())

    def test_both_snapshots_prevalidate_before_any_scan(self):
        request = ComparisonRequest(before_files=[ChangedFile(path="app.py", content="valid")],
                                    after_files=[ChangedFile(path="../bad.py", content="private-source")])
        with mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock) as scanner, \
                mock.patch("koda_mcp.comparison.scan_admission") as admission:
            result = asyncio.run(compare_changed_files(request))
        scanner.assert_not_awaited()
        admission.assert_not_called()
        self.assertEqual(result.before.error_code, "comparison_aborted")
        self.assertEqual(result.after.error_code, "invalid_path")
        self.assertEqual(result.before_files[0].content_sha256, hashlib.sha256(b"valid").hexdigest())
        self.assertEqual(result.after_files, [])
        self.assertNotIn("private-source", result.model_dump_json())

    def test_invalid_path_mappings_rejected_before_scanning_without_echo(self):
        for mappings in (
            [("missing.py", "new.py")], [("app.py", "missing.py")],
            [("app.py", "new.py"), ("app.py", "new.py")],
            [("app.py", "new.py"), ("other.py", "new.py")],
            [("app.py", "new.py"), ("src\\x.py", "renamed.py"), ("src/x.py", "final.py")],
            [("app.py", "other.py")], [("../private.py", "new.py")],
        ):
            with self.subTest(mappings=mappings):
                request = ComparisonRequest(
                    before_files=[ChangedFile(path=path, content="private-value") for path in ("app.py", "other.py", "src/x.py")],
                    after_files=[ChangedFile(path=path, content="") for path in ("new.py", "other.py", "renamed.py", "final.py")],
                    path_mappings=[PathMapping(before_path=old, after_path=new) for old, new in mappings],
                )
                with mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock) as scanner, \
                        self.assertRaisesRegex(ValueError, "^invalid_path_mappings$") as raised:
                    asyncio.run(compare_changed_files(request))
                scanner.assert_not_awaited()
                self.assertNotIn("private", str(raised.exception))

    def test_pair_holds_one_admission_and_passes_context_and_remaining_deadline(self):
        clock = [10.0]
        waits = []
        @asynccontextmanager
        async def admission(wait_seconds=0):
            waits.append(wait_seconds)
            yield True
        async def run_scan(request, **kwargs):
            clock[0] += 1
            return scan()
        request = ComparisonRequest(
            before_files=[ChangedFile(path="app.py", content="old")],
            after_files=[ChangedFile(path="app.py", content="new")],
            before_context_files=[ChangedFile(path="package-lock.json", content="{}")],
            after_context_files=[ChangedFile(path="package-lock.json", content="{}")],
            queue_timeout_seconds=10.0, total_timeout_seconds=5.0,
        )
        with mock.patch("koda_mcp.comparison.time", mock.Mock(monotonic=lambda clock=clock: clock[0])), \
                mock.patch("koda_mcp.comparison.scan_admission", side_effect=admission), \
                mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock, side_effect=run_scan) as scanner:
            result = asyncio.run(compare_changed_files(request))
        self.assertEqual(waits, [5.0])
        self.assertEqual([call.kwargs for call in scanner.await_args_list], [
            {"admitted": True, "timeout_seconds": 5.0}, {"admitted": True, "timeout_seconds": 4.0}])
        self.assertEqual([call.args[0].context_files[0].path for call in scanner.await_args_list],
                         ["package-lock.json", "package-lock.json"])
        self.assertEqual(result.performance_ms["total"], 2000.0)

    def test_admission_slot_remains_held_for_both_scans_and_is_released(self):
        async def run_scan(request, **kwargs):
            self.assertTrue(scan_service.SCAN_LOCK.locked())
            self.assertTrue(kwargs["admitted"])
            return scan()
        request = ComparisonRequest(before_files=[ChangedFile(path="app.py", content="old")],
                                    after_files=[ChangedFile(path="app.py", content="new")])
        with mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock, side_effect=run_scan) as scanner:
            asyncio.run(compare_changed_files(request))
        self.assertEqual(scanner.await_count, 2)
        self.assertFalse(scan_service.SCAN_LOCK.locked())

    def test_failure_before_after_aborts_second_scan(self):
        request = ComparisonRequest(before_files=[ChangedFile(path="app.py", content="old")],
                                    after_files=[ChangedFile(path="app.py", content="new")])
        for status, error in (("failed", "scanner_error"), ("busy", "busy"), ("timed_out", "scan_timeout")):
            with self.subTest(status=status), mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock) as scanner:
                scanner.return_value = scan(execution_status=status, coverage_status="not_evaluated", error_code=error)
                result = asyncio.run(compare_changed_files(request))
                self.assertEqual(scanner.await_count, 1)
                self.assertEqual(result.after.error_code, "comparison_aborted")
                self.assertEqual(result.after.coverage_status, "not_evaluated")
                self.assertEqual(result.comparison_status, "incomparable")
                self.assertEqual(len(result.after_files), 1)

    def test_expired_budget_before_admission_skips_all_scans(self):
        request = ComparisonRequest(before_files=[ChangedFile(path="app.py", content="old")],
                                    after_files=[ChangedFile(path="app.py", content="new")], total_timeout_seconds=1.0)
        ticks = iter([0.0, 2.0, 2.0, 2.0, 2.0, 2.0])
        with mock.patch("koda_mcp.comparison.time", mock.Mock(monotonic=lambda: next(ticks, 2.0))), \
                mock.patch("koda_mcp.comparison.scan_admission") as admission, \
                mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock) as scanner:
            result = asyncio.run(compare_changed_files(request))
        admission.assert_not_called()
        scanner.assert_not_awaited()
        self.assertEqual(result.before.execution_status, "timed_out")
        self.assertEqual(result.before.error_code, "comparison_timeout")
        self.assertEqual(result.after.error_code, "comparison_aborted")

    def test_expired_budget_after_before_scan_does_not_start_after(self):
        clock = [0.0]
        async def run_scan(request, **kwargs):
            clock[0] = 2.0
            return scan()
        request = ComparisonRequest(before_files=[ChangedFile(path="app.py", content="old")],
                                    after_files=[ChangedFile(path="app.py", content="new")], total_timeout_seconds=1.0)
        with mock.patch("koda_mcp.comparison.time", mock.Mock(monotonic=lambda clock=clock: clock[0])), \
                mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock, side_effect=run_scan) as scanner:
            result = asyncio.run(compare_changed_files(request))
        self.assertEqual(scanner.await_count, 1)
        self.assertEqual(result.before.execution_status, "completed")
        self.assertEqual(result.after.execution_status, "timed_out")
        self.assertEqual(result.after.error_code, "comparison_timeout")
        self.assertEqual(result.after.coverage_status, "not_evaluated")

    def test_queue_rejection_and_total_expiry_skip_all_scans(self):
        for expired in (False, True):
            clock = [0.0]
            @asynccontextmanager
            async def admission(wait_seconds=0, *, expired=expired, clock=clock):
                if expired:
                    clock[0] = 2.0
                yield False
            request = ComparisonRequest(before_files=[ChangedFile(path="app.py", content="old")],
                                        after_files=[ChangedFile(path="app.py", content="new")], total_timeout_seconds=1.0)
            with self.subTest(expired=expired), \
                    mock.patch("koda_mcp.comparison.time", mock.Mock(monotonic=lambda clock=clock: clock[0])), \
                    mock.patch("koda_mcp.comparison.scan_admission", side_effect=admission), \
                    mock.patch("koda_mcp.comparison.scan_changed_files", new_callable=mock.AsyncMock) as scanner:
                result = asyncio.run(compare_changed_files(request))
            scanner.assert_not_awaited()
            self.assertEqual(result.before.error_code, "comparison_timeout" if expired else "busy")
            self.assertEqual(result.after.error_code, "comparison_aborted")

    def test_real_scans_compare_secrets_despite_unsupported_code_and_normalize_rename(self):
        secret = "real-unsupported-secret-98765"
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(scan_service, "TEMP_ROOT_BASE", Path(directory) / "scan"):
            request = ComparisonRequest(before_files=[ChangedFile(path="src\\old.yaml", content=f'password = "{secret}"\n')],
                                        after_files=[ChangedFile(path="src/new.yaml", content="clean = 1\n")],
                                        path_mappings=[PathMapping(before_path="src/old.yaml", after_path="src\\new.yaml")])
            result = asyncio.run(compare_changed_files(request))
            self.assertEqual(result.before.execution_status, "completed")
            self.assertEqual(result.after.execution_status, "completed")
            self.assertEqual(result.comparison_status, "partial")
            self.assertEqual(result.counts["not_detected"], 1)
            self.assertEqual(result.before_files[0].path, "src/old.yaml")
            self.assertNotIn(secret, result.model_dump_json())
            self.assertFalse(any(scan_service.TEMP_ROOT_BASE.glob("*")))


if __name__ == "__main__":
    unittest.main()
