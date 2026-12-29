"""CLI contract using only synthetic files and responses."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from koda_mcp import cli
from koda_mcp.archive_scan import ArchiveScanResponse
from koda_mcp.contracts import ScanFinding
from koda_mcp.scan_service import _engine


def _scan(**updates: object) -> ArchiveScanResponse:
    finding = ScanFinding(
        path="folder/한 글 #1.py", line=4, start_line=4, end_line=5,
        rule_id="config.debug-enabled", severity="medium", verification_status="confirmed",
        title="Debug mode appears enabled", reason="reason_sentinel", recommendation="Turn debug off.",
        redacted_snippet="snippet_sentinel", criteria=[], criteria_truncated=False,
    )
    result = ArchiveScanResponse(
        request_id="test", selected_standard="all", execution_status="completed", coverage_status="partial",
        files_scanned=1, findings_total=1, severity_counts={"medium": 1}, findings=[finding], engine=_engine(),
    )
    return result.model_copy(update=updates)


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name)

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                status = cli.main(list(args))
            except SystemExit as exc:
                status = int(exc.code or 0)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_preflight_metadata_and_guidance_need_no_files(self) -> None:
        status, data, _ = self.run_cli("preflight", "demo/package.json", "--format", "json")
        self.assertEqual(status, 0)
        result = json.loads(data)
        self.assertEqual(result["preflight_status"], "ready")
        self.assertEqual(result["unknown_size_count"], 1)
        self.assertIn("demo/package-lock.json", result["context_suggestions"][0]["candidate_context_paths"])
        status, data, _ = self.run_cli("preflight", "demo/package.json", "--context", "demo/package-lock.json")
        self.assertEqual(status, 0)
        self.assertIn("ready", data)
        self.assertNotIn("node_lockfile_not_provided", data)
        status, data, _ = self.run_cli("preflight", "../invalid.txt")
        self.assertEqual(status, 2)
        self.assertIn("invalid_path", data)
        status, data, _ = self.run_cli("guidance", "login", "--language", "en", "--format", "json")
        self.assertEqual(status, 0)
        self.assertIn("code.auth-disabled-endpoint", {item["rule_id"] for item in json.loads(data)["items"]})
        self.assertEqual(self.run_cli("guidance", "x" * 2001)[0], 2)

    def test_argument_validation_before_scanning(self) -> None:
        with mock.patch.object(cli, "scan_local") as scan:
            for args in (["--max-findings", "0"], ["--max-findings", "201"], ["--max-findings", "hi"],
                         ["--standard", "missing"], ["--format", "PDF"], ["--fail-on", "none"]):
                self.assertEqual(self.run_cli("scan", *args)[0], 2, args)
            scan.assert_not_called()

    def test_scan_git_and_multiple_artifacts_use_one_result(self) -> None:
        output = self.project / "test.sarif"
        summary = self.project / "test.md"
        with mock.patch.object(cli, "scan_local", return_value=_scan()) as scan:
            result = self.run_cli("scan", "--git-diff", "main", "--standard", "all", "--max-findings", "2",
                                  "--format", "sarif", "--output", str(output), "--markdown-output", str(summary))
        self.assertEqual(result, (0, "", ""))
        scan.assert_awaited_once_with(Path.cwd(), ".", standard="all", max_findings=2, git_diff="main")
        data = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "2.1.0")
        run = data["runs"][0]
        finding = run["results"][0]
        physical = finding["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "folder/%ED%95%9C%20%EA%B8%80%20%231.py")
        self.assertEqual(physical["region"], {"startLine": 4, "endLine": 5})
        self.assertEqual(finding["level"], "warning")
        self.assertEqual(run["tool"]["driver"]["rules"][finding["ruleIndex"]]["id"], finding["ruleId"])
        self.assertTrue(run["invocations"][0]["executionSuccessful"])
        self.assertIn("config.debug-enabled", summary.read_text(encoding="utf-8"))
        for path in (output, summary):
            contents = path.read_text(encoding="utf-8")
            self.assertNotIn("snippet_sentinel", contents)
            self.assertNotIn("reason_sentinel", contents)
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_output_escaping_and_metadata(self) -> None:
        response = _scan(files_skipped={"binary": 1}, findings_total=8, findings_truncated=True,
                         findings_total_is_lower_bound=True)
        response.findings[0].path = "x` | <script>![image](https://host)\n::warning::\033[31m.py"
        with mock.patch.object(cli, "scan_local", return_value=response):
            for fmt in ("markdown", "html", "text"):
                status, content, _ = self.run_cli("scan", "--format", fmt)
                self.assertEqual(status, 0)
                self.assertNotIn("snippet_sentinel", content)
                self.assertNotIn("reason_sentinel", content)
                self.assertNotIn("\n::warning", content)
                self.assertNotIn("\033", content)
                self.assertIn("binary", content)
                self.assertIn("at least 8", content)
                self.assertIn("1 shown", content)
                if fmt != "text":
                    self.assertNotIn("<script>", content)
                if fmt == "markdown":
                    self.assertNotIn("![image](", content)
                if fmt == "html":
                    self.assertIn("Content-Security-Policy", content)
                    self.assertIn("Turn debug off", content)

    def test_sarif_file_only_findings_and_failed_run(self) -> None:
        response = _scan()
        response.findings[0].line = response.findings[0].start_line = response.findings[0].end_line = None
        with mock.patch.object(cli, "scan_local", return_value=response):
            run = json.loads(self.run_cli("scan", "--format", "sarif")[1])["runs"][0]
        self.assertNotIn("region", run["results"][0]["locations"][0]["physicalLocation"])
        with mock.patch.object(cli, "scan_local", return_value=_scan(
                execution_status="failed", coverage_status="not_evaluated", error_code="busy", findings=[])):
            status, data, _ = self.run_cli("scan", "--format", "sarif")
        self.assertEqual(status, 2)
        self.assertFalse(json.loads(data)["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_invalid_outputs_cannot_overwrite_a_link_or_input(self) -> None:
        source = self.project / "app.py"
        source.write_text("pass", encoding="utf-8")
        link = self.project / "output"
        try:
            link.symlink_to(source)
        except OSError:
            self.skipTest("symlinks unavailable")
        with mock.patch.object(cli, "scan_local", return_value=_scan()):
            for dest in (source, link, self.project, self.project / "missing" / "output"):
                status, _, error = self.run_cli("scan", str(source), "--output", str(dest))
                self.assertEqual(status, 2)
                self.assertNotIn("Traceback", error)
                self.assertEqual(source.read_text(encoding="utf-8"), "pass")
            self.assertEqual(self.run_cli("scan", "--output", str(source), "--markdown-output", str(source))[0], 2)
            self.assertEqual(source.read_text(encoding="utf-8"), "pass")

    def test_exit_codes_and_no_changes(self) -> None:
        with mock.patch.object(cli, "scan_local", return_value=_scan()):
            for threshold, code in (("never", 0), ("high", 0), ("medium", 1), ("low", 1)):
                self.assertEqual(self.run_cli("scan", "--fail-on", threshold)[0], code)
        unverified = _scan()
        unverified.findings[0].verification_status = "unverified"
        with mock.patch.object(cli, "scan_local", return_value=unverified):
            self.assertEqual(self.run_cli("scan", "--fail-on", "info")[0], 0)
        with mock.patch.object(cli, "scan_local", return_value=_scan(execution_status="partial")):
            self.assertEqual(self.run_cli("scan")[0], 0)
            self.assertEqual(self.run_cli("scan", "--fail-on", "critical")[0], 2)
        for gap, code in (("no_changes", 0), ("deleted_only", 0), ("no_supported_files", 2)):
            empty = _scan(coverage_status="not_evaluated", files_scanned=0, coverage_gaps=[gap],
                          findings=[], findings_total=0, severity_counts={})
            with mock.patch.object(cli, "scan_local", return_value=empty):
                status, data, _ = self.run_cli("scan", "--git-diff")
                self.assertEqual(status, code)
                self.assertIn(gap, data)
                self.assertIn("not_evaluated", data)

    @unittest.skipUnless(os.name == "posix", "local paths need POSIX")
    def test_real_scan_current_directory_and_absolute_file(self) -> None:
        source = self.project / "demo.py"
        source.write_text("DEBUG = True\n", encoding="utf-8")
        for path in (self.project, source):
            status, data, err = self.run_cli("scan", str(path), "--format", "json", "--standard", "all")
            self.assertEqual(status, 0, err)
            response = json.loads(data)
            self.assertEqual(response["files_scanned"], 1)
            self.assertIn("config.debug-enabled", response["rule_counts"])
        self.assertEqual(self.run_cli("scan", str(self.project / "missing.py"))[0], 2)

    @unittest.skipUnless(os.name == "posix" and shutil.which("git"), "requires POSIX and Git")
    def test_git_compare_and_cli_module(self) -> None:
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(args, cwd=self.project, env=env, capture_output=True, check=False,
                                  encoding="utf-8", timeout=60)

        self.assertEqual(run("git", "init", "-q").returncode, 0)
        demo = self.project / "demo.py"
        demo.write_text("DEBUG = True\n", encoding="utf-8")
        self.assertEqual(run("git", "add", "demo.py").returncode, 0)
        self.assertEqual(run("git", "-c", "user.name=Unit", "-c", "user.email=test@example.invalid",
                             "commit", "-qm", "fixture").returncode, 0)
        command = (sys.executable, "-m", "koda_mcp.cli", "compare", "--base", "HEAD", "--standard", "all")
        empty = run(*command)
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertIn("no_changes", empty.stdout)
        demo.write_text("DEBUG = False\n", encoding="utf-8")
        resolved = run(*command, "--format", "sarif", "--markdown-output", "report.md", "--fail-on", "medium")
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        self.assertEqual(json.loads(resolved.stdout)["runs"][0]["results"], [])
        summary = (self.project / "report.md").read_text(encoding="utf-8")
        self.assertIn("not_detected", summary)
        self.assertIn("config.debug-enabled", summary)
        self.assertNotIn("DEBUG = True", summary)
