from __future__ import annotations

import unittest
from html.parser import HTMLParser

from koda_mcp.contracts import (
    ComparisonResponse,
    FindingChange,
    ScanFinding,
    ScanResponse,
)
from koda_mcp.reporting import render_security_report


def _finding(**changes: object) -> ScanFinding:
    payload = {
        "rule_id": "code.sql-injection",
        "severity": "high",
        "verification_status": "confirmed",
        "title": "SQL 쿼리 문자열 결합",
        "path": "src/app.py",
        "line": 4,
        "start_line": 4,
        "end_line": 4,
        "redacted_snippet": 'cursor.execute("SELECT " + user_input)',
        "reason": "입력이 쿼리에 전달됨",
        "recommendation": "매개변수 쿼리를 사용하십시오.",
        "criteria": [{
            "standard_id": "sw-dev-security-49",
            "criterion_id": "S-01",
            "criterion_labels": {"ko": "SQL 삽입", "en": "SQL injection"},
            "mapping_kind": "direct_control",
            "category_id": "input",
            "category_labels": {"ko": "입력 검증", "en": "Input validation"},
            "control_id": "S-01",
            "guide_id": None,
            "cwe_ids": ["CWE-89"],
            "support_level": "partial",
        }],
        "criteria_truncated": False,
    }
    payload.update(changes)
    return ScanFinding.model_validate(payload)


def _scan(findings: list[ScanFinding], **changes: object) -> ScanResponse:
    payload = {
        "request_id": "test-request",
        "execution_status": "completed",
        "coverage_status": "partial",
        "selected_standard": "sw-dev-security-49",
        "received_file_count": 1,
        "findings_truncated": False,
        "temporary_source_state": "deleted",
        "error_code": None,
        "coverage_gaps": ["interfile_analysis_not_supported"],
        "findings": findings,
        "standard_references": [{
            "standard_id": "sw-dev-security-49",
            "labels": {"ko": "소프트웨어 개발보안", "en": "Development security"},
            "issuer": {"ko": "발행기관", "en": "Issuer"},
            "published_on": "2021-12-01",
            "version": "2021",
            "references": [{
                "labels": {"ko": "원문", "en": "Source"},
                "url": "https://example.com/source",
            }],
        }],
        "engine": {
            "mcp_server_version": "0.1.0",
            "mcp_sdk_version": "2.0.0",
            "koda_source_commit": "abc123",
            "koda_source_tree_sha256": "a" * 64,
        },
    }
    payload.update(changes)
    return ScanResponse.model_validate(payload)


def _comparison(finding: ScanFinding | None = None, **changes: object) -> ComparisonResponse:
    finding = finding or _finding()
    payload = {
        "comparison_status": "completed",
        "comparison_gaps": [],
        "before": _scan([finding]),
        "after": _scan([]),
        "changes": [FindingChange(status="not_detected", before=finding, reason="재검사에서 대응 결과 없음")],
        "counts": {"not_detected": 1},
    }
    payload.update(changes)
    return ComparisonResponse.model_validate(payload)


class _TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attributes.extend(attrs)


class ReportingTests(unittest.TestCase):
    def test_markdown_includes_readable_summary_evidence_and_provenance(self) -> None:
        report = render_security_report(_comparison(), "markdown")
        for expected in (
            "# KODA 보안 점검·조치 보고서", "SQL 쿼리 문자열 결합", "매개변수 쿼리를 사용하십시오",
            "해결 검증 완료를 의미하지 않습니다", "verification_status", "confirmed",
            "S\\-01", "CWE\\-89", "2021\\-12\\-01", "https://example\\.com/source",
            "interfile\\_analysis\\_not\\_supported", "abc123", "a" * 64,
            'cursor.execute("SELECT " + user_input)', "수정 전 검사", "수정 후 재검사",
        ):
            self.assertIn(expected, report)

    def test_html_escapes_all_hostile_fields_and_only_creates_internal_links(self) -> None:
        hostile = '<script>alert(1)</script><img src=x onerror="run()">'
        finding = _finding(title=hostile, path=hostile, reason=hostile, recommendation=hostile, redacted_snippet=hostile)
        comparison = _comparison(
            finding, comparison_gaps=[hostile],
            changes=[FindingChange(status="new", after=finding, reason=hostile)], counts={"new": 1},
        )
        comparison.before.standard_references[0].references[0].url = 'javascript:alert(1)" onclick="run()'
        comparison.before.engine.koda_source_commit = hostile
        report = render_security_report(comparison, "html")
        parsed = _TagCollector()
        parsed.feed(report)
        self.assertNotIn("script", parsed.tags)
        self.assertNotIn("img", parsed.tags)
        self.assertFalse(any(name.startswith("on") or name == "src" for name, _ in parsed.attributes))
        targets = [value for name, value in parsed.attributes if name == "href"]
        identifiers = [value for name, value in parsed.attributes if name == "id"]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(targets, ["#priority", "#summary", "#scope", "#findings", "#finding-1"])
        for target in targets:
            self.assertIn(target[1:], identifiers)
        self.assertIn("&lt;script&gt;", report)
        self.assertNotIn(hostile, report)

    def test_markdown_escapes_prose_and_keeps_hostile_snippet_inside_long_fence(self) -> None:
        hostile = '# forged\n[click](javascript:alert(1)) <script>run()</script> ``` **bold** | column'
        snippet = 'first\n```\n# forged\n``````\n<script>run()</script>'
        report = render_security_report(_comparison(_finding(title=hostile, redacted_snippet=snippet)), "markdown")
        self.assertIn('\\# forged ↵ \\[click\\]\\(javascript:alert\\(1\\)\\)', report)
        self.assertIn('&lt;script&gt;run\\(\\)&lt;/script&gt;', report)
        self.assertIn('```````\n' + snippet + '\n```````', report)
        # The hostile data cannot insert an unescaped Markdown heading outside
        # its fenced source block.
        outside_code = report.split('```````\n')[0]
        self.assertNotIn('\n# forged', outside_code)
        self.assertNotIn('[click](javascript:', outside_code)

    def test_known_secrets_are_redacted_in_every_output_format(self) -> None:
        secret = "SuperSecretCredential98765"
        token = "ghp_" + "abcdefghijklmnopqrstuvwxyz123456"
        finding = _finding(
            title=f'password="{secret}"',
            recommendation=f'password="{secret}" token {token}',
            redacted_snippet=f'password="{secret}"',
        )
        comparison = _comparison(finding, comparison_gaps=[f'password=\u200b"{secret}"'])
        for format in ("markdown", "html"):
            with self.subTest(format=format):
                report = render_security_report(comparison, format)
                self.assertNotIn(secret, report)
                self.assertNotIn(token, report)
                self.assertIn("redacted", report)

    def test_failed_and_truncated_scans_expose_all_limits(self) -> None:
        failed = _scan([], execution_status="timed_out", coverage_status="not_evaluated", error_code="scan_timeout")
        before = _scan(
            [_finding()], findings_truncated=True,
            unevaluated_files=[{"path": "ignored.xyz", "scope": "all_checks", "reason": "unsupported_text_file_type"}],
        )
        comparison = _comparison(
            before=before, after=failed, comparison_status="incomparable",
            comparison_gaps=["after_scan_incomplete", "before_findings_truncated"],
            changes=[FindingChange(status="incomparable", before=before.findings[0], reason="검사 미완료")],
            counts={"incomparable": 1},
        )
        report = render_security_report(comparison, "html")
        for expected in ("incomparable", "timed_out", "not_evaluated", "scan_timeout", "ignored.xyz", "all_checks", "unsupported_text_file_type", "before_findings_truncated", "True", "검사 미완료"):
            self.assertIn(expected, report)
        self.assertNotIn("해결됨", report)

    def test_renderer_preserves_every_returned_finding_and_long_recommendation(self) -> None:
        long_text = "긴 권고 조치 " * 200 + "END_OF_RECOMMENDATION"
        findings = [_finding(title=f"finding_{index}", recommendation=long_text) for index in range(30)]
        comparison = _comparison(
            after=_scan(findings),
            changes=[FindingChange(status="new", after=finding, reason="신규") for finding in findings],
            counts={"new": len(findings)},
        )
        report = render_security_report(comparison, "html")
        self.assertEqual(report.count("END_OF_RECOMMENDATION"), len(findings))
        for finding in findings:
            self.assertIn(finding.title, report)

    def test_unknown_format_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported report format"):
            render_security_report(_comparison(), "pdf")  # type: ignore[arg-type]

    def test_clean_files_remain_in_report_scope_with_content_identity(self) -> None:
        comparison = _comparison(
            before_files=[{"path": "clean.py", "content_sha256": "b" * 64, "size_bytes": 12}],
            after_files=[{"path": "clean.py", "content_sha256": "c" * 64, "size_bytes": 18}],
        )
        for format in ("markdown", "html"):
            report = render_security_report(comparison, format)
            self.assertIn("clean", report)
            self.assertIn("b" * 64, report)
            self.assertIn("c" * 64, report)
            self.assertIn("12", report)
            self.assertIn("18", report)

    def test_report_orders_records_by_highest_severity_without_mutating_comparison(self) -> None:
        changes = [
            FindingChange(status="new", after=_finding(severity="low", title="low item"), reason="new"),
            FindingChange(status="new", after=_finding(severity="high", title="high first"), reason="new"),
            FindingChange(status="persistent", before=_finding(severity="critical", title="critical before"),
                          after=_finding(severity="medium", title="medium after"), reason="same"),
            FindingChange(status="new", after=_finding(severity="high", title="high second"), reason="new"),
        ]
        comparison = _comparison(changes=changes, counts={"new": 3, "persistent": 1})
        snapshot = comparison.model_dump()
        for format in ("html", "markdown"):
            report = render_security_report(comparison, format)
            # Look only at the full detail section: priority links repeat titles.
            detail = report.split('id="findings"', 1)[1]
            self.assertLess(detail.index("critical before"), detail.index("high first"))
            self.assertLess(detail.index("high first"), detail.index("high second"))
            self.assertLess(detail.index("high second"), detail.index("low item"))
            self.assertIn("medium after", detail)
            summary = report.split('id="priority"', 1)[1].split('id="summary"', 1)[0]
            self.assertIn("high first", summary)
            self.assertIn("high second", summary)
            self.assertNotIn("low item", summary)
            self.assertNotIn("critical before", summary)
            self.assertIn("#finding-2", summary)
            self.assertIn("#finding-3", summary)
        self.assertEqual(comparison.model_dump(), snapshot)

    def test_severity_status_table_counts_comparison_records_including_ambiguous_sides(self) -> None:
        before = _finding(severity="critical")
        after = _finding(severity="medium")
        comparison = _comparison(changes=[
            FindingChange(status="needs_review", before=before, reason="ambiguous before"),
            FindingChange(status="needs_review", after=before, reason="ambiguous after"),
            FindingChange(status="persistent", before=before, after=after, reason="same"),
            FindingChange(status="new", after=_finding(severity="high"), reason="new"),
        ], counts={"needs_review": 2, "persistent": 1, "new": 1})
        markdown = render_security_report(comparison, "markdown")
        self.assertIn("| critical | 0 | 1 | 0 | 0 | 2 | 0 | 3 |", markdown)
        self.assertIn("| high | 1 | 0 | 0 | 0 | 0 | 0 | 1 |", markdown)
        self.assertIn("| medium | 0 | 0 | 0 | 0 | 0 | 0 | 0 |", markdown)
        for format in ("markdown", "html"):
            report = render_security_report(comparison, format)
            self.assertIn("고유 취약점 수가 아닌 반환된 비교 레코드 수", report)
            self.assertIn("모호한 대응은 양쪽 발견사항을 별도 레코드", report)
        html = render_security_report(comparison, "html")
        self.assertIn("<tr><td>critical</td><td>0</td><td>1</td><td>0</td><td>0</td><td>2</td><td>0</td><td>3</td></tr>", html)

    def test_offline_html_has_navigation_and_print_styles_with_safe_static_targets(self) -> None:
        report = render_security_report(_comparison(), "html")
        parsed = _TagCollector()
        parsed.feed(report)
        self.assertIn("nav", parsed.tags)
        self.assertIn("@media print", report)
        self.assertIn("@page", report)
        self.assertIn("white-space:pre-wrap", report)
        self.assertIn("thead{display:table-header-group}", report)
        self.assertNotIn("script", parsed.tags)
        self.assertNotIn("link", parsed.tags)
        self.assertFalse(any(name == "src" or name == "href" and not str(value).startswith("#")
                             for name, value in parsed.attributes))

    def test_partial_reports_preserve_limits_and_do_not_claim_proven_fixes(self) -> None:
        comparison = _comparison(comparison_status="partial", comparison_gaps=["scope_incomplete"])
        for format in ("markdown", "html"):
            report = render_security_report(comparison, format)
            self.assertIn("partial", report)
            self.assertIn("해결 검증 완료를 의미하지 않습니다", report)
            self.assertIn("scope", report)
            self.assertNotIn("해결됨", report)
            self.assertNotIn("조치 완료: True", report)

    def test_reference_manifests_and_performance_are_reported_as_escaped_data(self) -> None:
        reference = {"path": 'config/<img onerror="run()">.txt', "content_sha256": "d" * 64, "size_bytes": 45}
        scan = _scan([], received_context_file_count=1, context_files=[reference], performance={
            "phase_ms": {"worker_total": 12.5},
            "files": [{"path": reference["path"], "check_ms": {"secrets": 3.5}}],
            "peak_rss_bytes": 125000,
        })
        comparison = _comparison(after=scan, performance_ms={"total": 34.5})
        for format in ("markdown", "html"):
            report = render_security_report(comparison, format)
            for expected in ("접수 참고 파일 수", "참고 파일 목록 (검사 대상과 별도)", "d" * 64,
                             "45", "125000", "RSS", "bytes"):
                self.assertIn(expected, report)
            for value in ("12.5", "3.5", "34.5"):
                self.assertIn(value.replace(".", "\\.") if format == "markdown" else value, report)
            self.assertNotIn('<img onerror="run()">', report)


if __name__ == "__main__":
    unittest.main()
