from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from pydantic import ValidationError

from koda_mcp.contracts import ChangedFile, ChangedFilesRequest
from koda_mcp.preflight import PreflightFile, PreflightRequest, preflight
from koda_mcp.scan_service import MAX_FILE_BYTES, MAX_FILES, validate_scan_request


class PreflightTests(unittest.TestCase):
    def test_only_metadata_is_used_and_context_is_not_a_scan_target(self):
        request = PreflightRequest(
            files=[
                PreflightFile(path="service\\package.json", size_bytes=12),
                PreflightFile(path="service/view.svelte"),
            ],
            context_files=[PreflightFile(path="service/package-lock.json", size_bytes=19)],
            standard="all",
        )
        with (
            mock.patch.object(Path, "stat", side_effect=AssertionError("unexpected file stat")),
            mock.patch.object(Path, "open", side_effect=AssertionError("unexpected file open")),
            mock.patch("koda_mcp.scan_service.ensure_worker_template", side_effect=AssertionError("unexpected worker")),
        ):
            result = preflight(request)

        self.assertEqual((result.preflight_status, result.coverage_status), ("ready", "not_evaluated"))
        self.assertEqual(result.selected_standard, "all")
        self.assertEqual(result.declared_total_bytes, 31)
        self.assertEqual(result.unknown_size_count, 1)
        self.assertEqual(result.files[0].path, "service/package.json")
        self.assertEqual(result.context_files[0].path, "service/package-lock.json")
        self.assertFalse(result.context_suggestions)
        self.assertIn("line_lengths_not_evaluated", result.coverage_gaps)
        self.assertNotIn("findings", result.model_dump())
        self.assertTrue(result.anticipated_unevaluated_files)
        self.assertNotIn("service/package-lock.json", {item.path for item in result.anticipated_unevaluated_files})

    def test_missing_sibling_context_is_a_suggestion_and_scoped_per_directory(self):
        result = preflight(PreflightRequest(
            files=[PreflightFile(path="a/package.json"), PreflightFile(path="b/package.json")],
            context_files=[PreflightFile(path="b/pnpm-lock.yaml")],
        ))
        self.assertEqual([item.path for item in result.context_suggestions], ["a/package.json"])
        suggestion = result.context_suggestions[0]
        self.assertEqual(suggestion.code, "node_lockfile_not_provided")
        self.assertIn("a/pnpm-lock.yaml", suggestion.candidate_context_paths)
        self.assertNotIn("a/bun.lockb", suggestion.candidate_context_paths)
        self.assertIsNone(result.error_code)

    def test_scan_validation_parity_for_path_type_and_size_errors(self):
        files = [("app.py", 0)]
        examples = [
            ([], []),
            ([("../secret", 0)], []),
            ([("C:\\app.py", 0)], []),
            ([("dir/e\N{COMBINING ACUTE ACCENT}.py", 0)], [("dir/é.py", 0)]),
            (files, [("context.PDF", 0)]),
            (files, [("context.txt", MAX_FILE_BYTES + 1)]),
            ([(f"batch/{i}.py", MAX_FILE_BYTES) for i in range(11)], []),
            (files, [(f"context/{i}.txt", 0) for i in range(MAX_FILES)]),
        ]
        for target, context in examples:
            with self.subTest(target=target, context=context):
                result = preflight(PreflightRequest(
                    files=[PreflightFile(path=path, size_bytes=size) for path, size in target],
                    context_files=[PreflightFile(path=path, size_bytes=size) for path, size in context],
                ))
                scan_error = validate_scan_request(ChangedFilesRequest(
                    files=[ChangedFile(path=path, content="x" * size) for path, size in target],
                    context_files=[ChangedFile(path=path, content="x" * size) for path, size in context],
                ))
                self.assertIsNotNone(scan_error)
                self.assertEqual(result.error_code, scan_error)
                self.assertEqual(result.preflight_status, "rejected")

    def test_content_and_invalid_size_are_not_preflight_metadata(self):
        for invalid in ({"content": "test source"}, {"size_bytes": -1}, {"size_bytes": True}):
            with self.subTest(invalid=invalid), self.assertRaises(ValidationError):
                PreflightFile.model_validate({"path": "app.py", **invalid})
