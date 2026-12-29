"""Check public examples, the action and release gates without network access or a GitHub token."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless((ROOT / "action.yml").is_file(), "public action omitted from offline source bundle")
class PublicationTests(unittest.TestCase):
    def test_package_description_links_work_outside_the_checkout(self):
        # PyPI resolves relative URLs against its own project page.
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        readme = re.search(r'^readme\s*=\s*"([^"]+)"$', project, re.MULTILINE)
        self.assertIsNotNone(readme)
        description = (ROOT / readme[1]).read_text(encoding="utf-8")
        links = re.findall(r"\]\(([^)]+)\)", description)
        self.assertTrue(links)
        for url in links:
            self.assertTrue(url.startswith("https://"), url)
            prefix = "https://github.com/jhny-kor/KODA-MCP/blob/main/"
            if url.startswith(prefix):
                self.assertTrue((ROOT / url.removeprefix(prefix).split("#")[0]).is_file(), url)

    def test_install_examples_agree_on_distribution_and_engine(self):
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        engine = re.search(r'^version = "([^"]+)"$', project, re.MULTILINE)[1]
        description = (ROOT / "docs/PYPI.md").read_text(encoding="utf-8")
        distribution = re.search(r"uvx --from koda-mcp-security==([\w.]+) koda scan \.", description)[1]
        self.assertRegex(distribution, rf"^{re.escape(engine)}(?:\.post[1-9][0-9]*)?$")
        package = f"koda-mcp-security=={distribution}"
        server = f"koda-mcp-security@{distribution}"
        for file in ("README.md", "README.ko.md", "docs/PYPI.md"):
            guide = (ROOT / file).read_text(encoding="utf-8")
            self.assertIn(f"uvx --from {package} koda scan .", guide, file)
            self.assertIn(f"python -m pip install {package}", guide, file)
            self.assertIn(f"uvx {server}", guide, file)
            if file.startswith("README"):
                self.assertIn(f"ghcr.io/jhny-kor/koda-mcp:{engine} ", guide, file)
        demo = (ROOT / "site/index.html").read_text(encoding="utf-8")
        command = re.search(r'<button id="copy"[^>]*>\s*<code>(.*?)</code>', demo, re.DOTALL)[1]
        self.assertEqual(re.sub(r"<[^>]+>", "", command), f"uvx --from {package} koda scan .")
        for file in ("codex/config.toml", "claude-code/mcp.json", "cursor/mcp.json", "vscode/mcp.json"):
            config = (ROOT / "examples" / file).read_text(encoding="utf-8")
            self.assertIn(f'["{server}"]', config, file)
        action = (ROOT / "examples/github-actions/koda.yml").read_text(encoding="utf-8")
        self.assertIn(f"uses: jhny-kor/KODA-MCP@v{engine}\n", action)

    def test_external_actions_are_immutable_and_publishing_is_explicit(self):
        files = list((ROOT / ".github/workflows").glob("*.yml"))
        self.assertGreaterEqual(len(files), 4)
        for file in [ROOT / "action.yml", *files]:
            source = file.read_text(encoding="utf-8")
            for action in re.findall(r"uses: (\S+)", source):
                if not action.startswith("./"):
                    self.assertRegex(action, r"^[\w-]+/[\w-]+@[a-f0-9]{40}$", file)
            self.assertNotIn("pull_request_target", source)
            if file.name.startswith("publish-") or file.name == "pages.yml":
                self.assertIn("workflow_dispatch:", source)
                self.assertNotRegex(source, r"(?m)^  (?:pull_request|push|release):")
                self.assertNotIn("contents: write", source)


@unittest.skipUnless((ROOT / ".github/run-koda.sh").is_file() and sys.version_info >= (3, 11)
                     and os.name == "posix" and shutil.which("bash"), "requires public action and Python safe path")
class ActionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / "synthetic project"
        self.workspace.mkdir()
        self.summary = self.root / "summary"
        self.output = self.root / "output"
        self.marker = self.root / "executed"
        (self.workspace / "sitecustomize.py").write_text(
            f"from pathlib import Path\nPath({str(self.marker)!r}).touch()\n", encoding="utf-8"
        )
        (self.workspace / "demo.py").write_text("app.run(debug=True)\n", encoding="utf-8")

    def run_action(self, **overrides):
        env = {
            **os.environ, "PYTHONPATH": str(self.workspace), "GITHUB_ACTION_PATH": str(ROOT),
            "GITHUB_STEP_SUMMARY": str(self.summary), "GITHUB_OUTPUT": str(self.output),
            "GITHUB_WORKSPACE": str(self.workspace), "RUNNER_TEMP": str(self.root),
            "KODA_FORMAT": "sarif", "KODA_STANDARD": "all", "KODA_MAX_FINDINGS": "20",
            "KODA_FAIL_ON": "never", "KODA_BASE": "", **overrides,
        }
        result = subprocess.run(
            ["bash", str(ROOT / ".github/run-koda.sh"), sys.executable],
            cwd=self.workspace, env=env, text=True, capture_output=True, timeout=60, check=False,
        )
        self.assertFalse(self.marker.exists(), "the action must not execute workspace modules")
        return result

    def report(self):
        key, value = self.output.read_text(encoding="utf-8").strip().split("=", 1)
        self.assertEqual(key, "report-path")
        path = Path(value)
        self.assertTrue(path.is_relative_to(self.root))
        self.assertFalse(path.is_relative_to(self.workspace))
        return path

    def test_advisory_summary_and_sarif_artifact(self):
        result = self.run_action()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(self.report().read_text(encoding="utf-8"))
        self.assertTrue(data["runs"][0]["results"])
        self.assertIn("demo.py", self.summary.read_text(encoding="utf-8"))
        self.assertNotIn("app.run", self.summary.read_text(encoding="utf-8"))
        self.assertNotIn("demo.py", result.stdout + result.stderr)

    def test_bad_input_cannot_choose_path_or_execute_shell(self):
        result = self.run_action(KODA_FORMAT=f"$(touch {self.marker})")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.output.exists())

    def test_missing_base_does_not_fall_back_to_full_scan(self):
        result = self.run_action(KODA_BASE="nonexistent")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(shutil.which("git"), "requires git")
    def test_pr_comparison_and_threshold_preserve_the_report(self):
        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "user.name=Example", "-c", "user.email=test@example.invalid",
                 "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", *args],
                cwd=self.workspace, text=True,
            ).strip()

        git("init", "-q")
        path = self.workspace / "demo.py"
        path.write_text("app.run(debug=False)\n", encoding="utf-8")
        git("add", "demo.py", "sitecustomize.py")
        git("commit", "-qm", "fixture")
        result = self.run_action(KODA_BASE="HEAD")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no_changes", self.summary.read_text(encoding="utf-8"))
        self.summary.unlink()
        self.output.unlink()
        (self.workspace / "image.png").write_bytes(b"image")
        skipped = self.run_action(KODA_BASE="HEAD")
        self.assertEqual(skipped.returncode, 0, skipped.stderr)
        self.assertIn("no_supported_files", self.summary.read_text(encoding="utf-8"))
        self.assertIn("not_evaluated", self.summary.read_text(encoding="utf-8"))
        self.summary.unlink()
        self.output.unlink()
        self.assertEqual(self.run_action(KODA_BASE="HEAD", KODA_FAIL_ON="high").returncode, 2)
        self.summary.unlink()
        self.output.unlink()
        path.write_text("app.run(debug=True)\n", encoding="utf-8")
        result = self.run_action(KODA_BASE=git("rev-parse", "HEAD"), KODA_FAIL_ON="info", KODA_FORMAT="markdown")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = self.report().read_text(encoding="utf-8")
        self.assertIn("demo.py", report)
        self.assertIn("new", report.lower())
        self.assertIn("Before", report)
        self.assertIn("After", report)
        self.assertIn("truncated", report)
        self.assertEqual(report, self.summary.read_text(encoding="utf-8"))


@unittest.skipUnless((ROOT / ".github/release.py").is_file() and sys.version_info >= (3, 11)
                     and shutil.which("git"), "requires the public release workflow, tomllib and git")
class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.project = self.root / "pyproject.toml"
        self.project.write_text('[project]\nversion = "1.2.3"\nreadme = "README.md"\n', encoding="utf-8")
        self.source = self.root / "src" / "example.py"
        self.source.parent.mkdir()
        self.source.write_text('VERSION = "1.2.3"\n', encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-qm", "release")
        self.git("tag", "v1.2.3")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Example", "-c", "user.email=test@example.invalid",
             "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args],
            cwd=self.root, text=True,
        ).strip()

    def release(self, post="", *, prepare="", success=True):
        output = self.root / "output"
        output.unlink(missing_ok=True)
        env = dict(os.environ, GITHUB_SHA=self.git("rev-parse", "HEAD"), GITHUB_OUTPUT=str(output),
                   PYPI_POST=post, RELEASE_VERSION=prepare)
        result = subprocess.run(
            [sys.executable, "-I", str(ROOT / ".github/release.py"), *(["--prepare"] if prepare else [])],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode == 0, success, result.stderr)
        if prepare or not success:
            self.assertFalse(output.exists())
        else:
            suffix = f".post{post}" if post else ""
            self.assertEqual(output.read_text(encoding="utf-8"), f"version=1.2.3{suffix}\n")

    def test_post_requires_its_own_tag_and_only_updates_build_metadata(self):
        self.release()
        self.project.write_text(self.project.read_text().replace("README", "PYPI"), encoding="utf-8")
        self.git("commit", "-qam", "new description")
        self.release(success=False)
        self.release("1", success=False)
        self.git("tag", "-a", "v1.2.3.post1", "-m", "post")
        self.release("1")
        original = self.project.read_text()
        self.release(prepare="1.2.3.post1")
        self.assertEqual(self.project.read_text(), original.replace("1.2.3", "1.2.3.post1"))
        self.assertEqual(self.source.read_text(), 'VERSION = "1.2.3"\n')

    def test_rejects_invalid_numbers_runtime_and_dependency_changes(self):
        for post in ("0", "01", "-1", "1\nversion=2"):
            self.release(post, success=False)
            self.release(prepare=f"1.2.3.post{post}", success=False)
        self.source.write_text("changed = True\n", encoding="utf-8")
        self.git("commit", "-qam", "runtime change")
        self.git("tag", "v1.2.3.post1")
        self.release("1", success=False)
        self.git("checkout", "v1.2.3", "--", "src")
        with self.project.open("a", encoding="utf-8") as stream:
            stream.write('dependencies = ["example"]\n')
        self.git("commit", "-qam", "dependency change")
        self.git("tag", "v1.2.3.post2")
        self.release("2", success=False)
