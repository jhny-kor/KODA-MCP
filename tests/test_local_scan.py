"""Only synthetic worktrees and archives are used for local adapter tests."""
from __future__ import annotations

import asyncio
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from koda_mcp import archive_scan

SENTINEL = "synthetic-placeholder-for-koda-tests"
SAMPLE = f'password = "{SENTINEL}"\n'.encode()
CLEAN = b"answer = 42\n"


class BatchRegressionTests(unittest.TestCase):
    def test_http_batch_failure_does_not_hide_completed_batches(self) -> None:
        """A failed batch remains visible even when another one succeeds."""
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            for n in range(archive_scan.BATCH_FILES + 1):
                archive.writestr(f"project/{n}.py", SAMPLE)
        original = archive_scan.scan_service._scan_admitted

        async def fail_second(*args):
            result = await original(*args)
            if len(args[1]) == 1:
                return result.model_copy(update={"execution_status": "failed"})
            return result

        caller = archive_scan.Caller("https://example.invalid", "test", "owner")
        request = archive_scan.ArchiveScanRequest(file_id="id", max_findings=2)
        with mock.patch.object(archive_scan, "_resolve_file", return_value={"id": "id"}), \
                mock.patch.object(archive_scan, "_download", return_value=(data.getvalue(), "project.zip")), \
                mock.patch.object(archive_scan.scan_service, "_scan_admitted", side_effect=fail_second):
            result = asyncio.run(archive_scan.scan_uploaded_archive(request, caller))
        self.assertEqual((result.execution_status, result.batches, result.batches_failed), ("partial", 2, 1))
        self.assertEqual(result.files_skipped, {"batch_failed": 1})
        self.assertEqual(result.files_scanned, archive_scan.BATCH_FILES)
        self.assertEqual(result.findings_total, archive_scan.BATCH_FILES)
        self.assertEqual(len(result.findings), 2)
        self.assertTrue(result.findings_truncated)
        self.assertEqual(result.temporary_source_state, "deleted")
        self.assertNotIn(SENTINEL, result.model_dump_json())
        self.assertEqual(result.archive.stripped_top_directory, "project")
        self.assertNotIn("project/", result.findings[0].path)


    def test_upload_cancelled_during_lookup_does_not_start_a_download(self) -> None:
        lookup_started = threading.Event()
        release = threading.Event()

        def resolve(*args):
            lookup_started.set()
            release.wait(5)
            return {"id": "id"}

        async def cancel() -> None:
            caller = archive_scan.Caller("https://example.invalid", "test", "owner")
            task = asyncio.create_task(archive_scan.scan_uploaded_archive(archive_scan.ArchiveScanRequest(), caller))
            self.assertTrue(await asyncio.to_thread(lookup_started.wait, 3))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            release.set()

        with mock.patch.object(archive_scan, "_resolve_file", side_effect=resolve), \
                mock.patch.object(archive_scan, "_download", return_value=(b"", "sample.py")) as download:
            asyncio.run(cancel())
        download.assert_not_called()
        self.assertFalse(archive_scan._ARCHIVE_LOCK.locked())


@unittest.skipUnless(os.name == "posix", "safe rooted reads require POSIX")
class LocalScanTests(unittest.TestCase):
    def setUp(self):
        from koda_mcp import local_scan

        self.local = local_scan
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "root"
        self.root.mkdir()
        self.outside = self.root.parent / "outside.py"
        self.outside.write_bytes(SAMPLE)

    def scan(self, target=".", **options):
        return asyncio.run(self.local.scan_local(self.root, target, **options))

    def test_explicit_file_directory_and_exclusions(self):
        src = self.root / "src"
        src.mkdir()
        (src / "demo.py").write_bytes(SAMPLE)
        (src / "한글.py").write_bytes(CLEAN)
        (self.root / "sample.py").write_bytes(CLEAN)
        (self.root / "vendor").mkdir()
        (self.root / "vendor" / "third.py").write_bytes(SAMPLE)
        for name, content in (("binary.py", b"\x00"), ("invalid.py", b"\xff"), ("bad.bin", SAMPLE),
                              ("large.py", b"x" * (512 * 1024 + 1)), ("bundle.min.js", SAMPLE)):
            (self.root / name).write_bytes(content)
        result = self.scan()
        self.assertEqual((result.files_scanned, result.findings_total), (3, 1))
        self.assertEqual(result.files_skipped, {"binary": 1, "not_utf8": 1, "unsupported_file_type": 1,
                                               "file_too_large": 1, "minified": 1, "excluded_directory": 1})
        self.assertEqual(result.findings[0].path, "src/demo.py")
        self.assertNotIn(SENTINEL, result.model_dump_json())
        self.assertNotIn(str(self.root), result.model_dump_json())
        self.assertEqual(self.scan("./src/").files_scanned, 2)
        self.assertEqual(self.scan("src/demo.py").files_scanned, 1)

    def test_no_reads_outside_root_or_through_links(self):
        (self.root / "link.py").symlink_to(self.outside)
        (self.root / "parent").symlink_to(self.root.parent)
        os.link(self.outside, self.root / "hard.py")
        os.mkfifo(self.root / "pipe.py")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "demo.py").write_bytes(SAMPLE)
        result = self.scan()
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.files_skipped, {"link": 3, "excluded_directory": 1, "special_file": 1})
        for target in ("../outside.py", str(self.outside), "link.py", "parent/outside.py", "hard.py", "pipe.py",
                       ".git/demo.py", "a/../b.py", "..\\outside.py", "C:/outside.py", "", "missing.py"):
            with self.subTest(target=target), self.assertRaises(self.local.LocalScanError):
                self.scan(target)

    def test_zip_and_tgz_share_http_reader(self):
        with zipfile.ZipFile(self.root / "src.zip", "w") as archive:
            archive.writestr("repo/demo.py", SAMPLE)
            archive.writestr("../escape.py", SAMPLE)
        with tarfile.open(self.root / "src.tgz", "w:gz") as archive:
            entry = tarfile.TarInfo("demo.py")
            entry.size = len(SAMPLE)
            archive.addfile(entry, io.BytesIO(SAMPLE))
        for target in ("src.zip", "src.tgz"):
            result = self.scan(target)
            self.assertEqual((result.files_scanned, result.findings_total), (1, 1))
            self.assertEqual(result.archive.name, target)
            self.assertEqual(result.findings[0].path, "demo.py")
        self.assertFalse((self.root.parent / "escape.py").exists())
        with mock.patch.object(archive_scan, "MAX_ARCHIVE_BYTES", 10):
            self.assertEqual(self.scan("src.zip").error_code, "archive_too_large")
        (self.root / "broken.zip").write_bytes(b"not an archive")
        self.assertEqual(self.scan("broken.zip").error_code, "archive_unreadable")

    def test_batches_keep_totals_and_enforce_limits(self):
        for n in range(75):
            (self.root / f"{n}.py").write_bytes(SAMPLE)
        result = self.scan(max_findings=3)
        self.assertEqual((result.batches, result.findings_total, len(result.findings)), (2, 75, 3))
        with mock.patch.object(archive_scan, "MAX_SCANNED_FILES", 4):
            result = self.scan()
        self.assertEqual((result.execution_status, result.files_scanned), ("partial", 4))
        self.assertIn("local_file_limit_reached", result.coverage_gaps)

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=Local Fixture", "-c", "user.email=test@example.invalid",
                               "-c", "commit.gpgsign=false", *args], cwd=self.root, capture_output=True,
                              check=True, text=True).stdout.strip()

    def create_git(self):
        if shutil.which("git") is None:
            self.skipTest("Git is unavailable")
        self.git("init", "-q")
        (self.root / ".gitignore").write_text("ignored.py\n")
        (self.root / "src").mkdir()
        (self.root / "src" / "before.py").write_bytes(SAMPLE)
        (self.root / "same.py").write_bytes(SAMPLE)
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        (self.root / "ignored.py").write_bytes(SAMPLE)

    def compare(self, **options):
        return asyncio.run(self.local.compare_git(self.root, **options))

    def test_git_base_untracked_and_unchanged(self):
        self.create_git()
        self.assertIn("no_changes", self.scan(git_diff="HEAD").coverage_gaps)
        self.assertEqual(self.compare().comparison_gaps, ["no_changes"])
        (self.root / "src" / "before.py").write_bytes(CLEAN)
        self.git("add", "src")
        (self.root / "new.py").write_bytes(SAMPLE)
        result = self.scan(git_diff="HEAD")
        self.assertEqual((result.files_scanned, result.findings_total), (2, 1))
        self.assertEqual(result.findings[0].path, "new.py")
        self.assertEqual(self.scan("src", git_diff="HEAD").files_scanned, 1)
        comparison = self.compare()
        self.assertEqual((comparison.counts["new"], comparison.counts["not_detected"]), (1, 1))
        self.assertIn("files_added", comparison.comparison_gaps)
        self.assertNotIn(SENTINEL, comparison.model_dump_json())
        self.git("commit", "-qm", "update")
        self.assertEqual(self.scan(git_diff="HEAD~1").files_scanned, 2)
        self.assertEqual(self.scan(git_diff="HEAD").files_scanned, 1)

    def test_git_add_delete_and_unsupported(self):
        self.create_git()
        added = self.root / "new.py"
        added.write_bytes(SAMPLE)
        comparison = self.compare()
        self.assertIn("files_added", comparison.comparison_gaps)
        self.assertEqual(comparison.counts["new"], 1)
        added.unlink()
        removed = self.root / "src" / "before.py"
        removed.unlink()
        result = self.scan(git_diff="HEAD")
        self.assertIn("deleted_only", result.coverage_gaps)
        comparison = self.compare()
        self.assertIn("files_deleted", comparison.comparison_gaps)
        self.assertEqual(comparison.counts["not_detected"], 0)
        removed.write_bytes(SAMPLE)
        (self.root / "nope.png").write_bytes(b"X")
        self.assertIn("no_supported_files", self.compare().comparison_gaps)

    def test_many_git_changes_cross_batches_without_hiding_counts(self):
        self.create_git()
        for n in range(60):
            (self.root / f"new-{n}.py").write_bytes(SAMPLE)
        comparison = self.compare(max_findings=5)
        self.assertEqual(comparison.after.received_file_count, 60)
        self.assertTrue(comparison.after.findings_truncated)
        self.assertEqual(len(comparison.after.findings), 5)
        self.assertIn("after_findings_truncated", comparison.comparison_gaps)

    def test_git_ignores_project_filters_and_git_environment(self):
        self.create_git()
        (self.root / ".gitattributes").write_text("*.py filter=unexpected diff=unexpected\n")
        (self.root / "same.py").write_bytes(CLEAN)
        for key in ("filter.unexpected.clean", "diff.unexpected.command", "core.fsmonitor"):
            self.git("config", key, "touch should-not-exist")
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.root.parent), "GIT_WORK_TREE": str(self.root.parent)}):
            self.assertEqual(self.scan(git_diff="HEAD").files_scanned, 1)
            self.assertEqual(self.compare().counts["not_detected"], 1)
        self.assertFalse((self.root / "should-not-exist").exists())
        for bad in ("--help", "../../outside", "HEAD:path", "HEAD; false", "missing-branch"):
            with self.subTest(base=bad), self.assertRaises(self.local.LocalScanError):
                self.scan(git_diff=bad)

    def test_git_will_not_discover_an_ancestor_or_follow_git_link(self):
        self.create_git()
        self.root = self.root / "src"
        for link in (False, True):
            if link:
                (self.root / ".git").symlink_to(self.root.parent / ".git")
            with self.assertRaises(self.local.LocalScanError):
                self.scan(git_diff="HEAD")

    def test_clean_git_checkout_with_unsupported_large_excluded_and_symlinks(self):
        self.create_git()
        (self.root / "binary.png").write_bytes(b"\0" * 131072)
        (self.root / "large.py").write_bytes(b"a" * (600 * 1024))
        (self.root / "vendor").mkdir()
        (self.root / "vendor" / "skip.py").write_bytes(CLEAN)
        (self.root / "link.py").symlink_to(self.outside)
        self.git("add", ".")
        self.git("commit", "-qm", "tracked extras")
        self.assertIn("no_changes", self.scan(git_diff="HEAD").coverage_gaps)
        self.assertEqual(self.compare().comparison_gaps, ["no_changes"])
        (self.root / "large.py").write_bytes(b"b" * (600 * 1024))
        result = self.scan(git_diff="HEAD")
        self.assertEqual(result.files_skipped, {"file_too_large": 1})
        self.assertIn("no_supported_files", result.coverage_gaps)
        self.assertNotIn("no_changes", result.coverage_gaps)

    def test_git_additions_stay_distinct_from_unsupported_previous_inputs(self):
        self.create_git()
        (self.root / "image.png").write_bytes(b"binary")
        self.git("add", ".")
        self.git("commit", "-qm", "asset")
        (self.root / "image.png").write_bytes(b"updated")
        (self.root / "added.py").write_bytes(SAMPLE)
        comparison = self.compare()
        self.assertIn("files_added", comparison.comparison_gaps)
        self.assertEqual(comparison.counts["new"], 1)
        self.assertIn("local_entries_skipped", comparison.comparison_gaps)

    def test_unreadable_detected_as_partial_instead_of_a_clean_scan(self):
        (self.root / "a.py").write_bytes(CLEAN)
        (self.root / "b.py").write_bytes(CLEAN)
        original = self.local._read

        def partial(root, name, *args, **kwargs):
            if name == "a.py":
                return archive_scan._Member(name, skipped="unreadable")
            return original(root, name, *args, **kwargs)

        with mock.patch.object(self.local, "_read", side_effect=partial):
            result = self.scan()
        self.assertEqual((result.execution_status, result.files_scanned), ("partial", 1))
        self.assertEqual(result.files_skipped, {"unreadable": 1})
        self.assertIn("local_entries_skipped", result.coverage_gaps)
        self.assertNotIn("file_selection_agent_controlled", result.coverage_gaps)

    def test_git_and_directory_source_bytes_are_bounded(self):
        self.create_git()
        with mock.patch.object(archive_scan, "MAX_UNCOMPRESSED_BYTES", 4):
            for git_diff in (None, "HEAD"):
                result = self.scan(git_diff=git_diff)
                self.assertEqual(result.execution_status, "partial")
                self.assertNotIn("no_changes", result.coverage_gaps)
                self.assertIn("local_file_limit_reached", result.coverage_gaps)

    def test_large_manifest_never_counts_skipped_code_as_a_fix(self):
        self.create_git()
        for n in range(archive_scan.LISTED_UNEVALUATED + 1):
            (self.root / f"generated-{n}.py").write_bytes(b"x" * 4000)
        (self.root / "src" / "before.py").write_bytes(b"x" * 4000)
        result = self.compare()
        self.assertEqual(result.counts["not_detected"], 0)
        self.assertEqual(result.counts["incomparable"], 1)
        self.assertIn("unevaluated_files_truncated", result.comparison_gaps)

    def test_sparse_checkout_is_not_reported_as_a_deletion(self):
        self.create_git()
        self.git("update-index", "--skip-worktree", "src/before.py")
        (self.root / "src" / "before.py").unlink()
        result = self.scan(git_diff="HEAD")
        self.assertIn("git_sparse_paths_excluded", result.coverage_gaps)
        self.assertNotIn("deleted_only", result.coverage_gaps)
        self.assertNotIn("files_deleted", self.compare().comparison_gaps)

    def test_git_binary_must_not_come_from_target(self):
        self.create_git()
        replacement = self.root / "git"
        replacement.write_text("#!/bin/sh\ntouch executed\n")
        replacement.chmod(0o700)
        with mock.patch.dict(os.environ, {"PATH": f"{self.root}:{os.environ['PATH']}"}):
            self.scan(git_diff="HEAD")
        self.assertFalse((self.root / "executed").exists())
