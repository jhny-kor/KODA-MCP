from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from koda_core.models import Finding
from koda_mcp._worker import MAX_SNIPPET_CHARS, _safe_finding, _scan_worker


class EvidenceTests(unittest.TestCase):
    def test_config_observation_uses_the_existing_masked_line(self):
        secret = "private-debug-fixture-value"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.conf").write_text(
                f'# header\nDEBUG=true # password="{secret}" \u202e\x1b' + "x" * 600 + "\n",
                encoding="utf-8",
            )
            result_path = root / ".result.json"
            _scan_worker(str(root), str(result_path), "all")
            result = json.loads(result_path.read_text(encoding="utf-8"))

        match = next(item for item in result["findings"] if item["rule_id"] == "config.debug-enabled")
        self.assertEqual(match["evidence_status"], "observed")
        self.assertEqual(match["evidence_trace"], [{
            "role": "matched_setting", "path": "app.conf", "line": 2,
            "redacted_snippet": match["redacted_snippet"],
        }])
        snippet = match["evidence_trace"][0]["redacted_snippet"]
        self.assertIn("<redacted>", snippet)
        self.assertNotIn(secret, snippet)
        self.assertNotIn("\u202e", snippet)
        self.assertNotIn("\x1b", snippet)
        self.assertLessEqual(len(snippet), MAX_SNIPPET_CHARS)

    def test_lockfile_evidence_is_anchored_to_the_supplied_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app").mkdir()
            (root / "app/package.json").write_text('{"dependencies":{"example":"1.0.0"}}', encoding="utf-8")
            result_path = root / ".result.json"
            _scan_worker(str(root), str(result_path), "all")
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result_path.unlink()

            (root / "app/package-lock.json").write_text("{}", encoding="utf-8")
            _scan_worker(str(root), str(result_path), "all", context_paths=("app/package-lock.json",))
            with_context = json.loads(result_path.read_text(encoding="utf-8"))

        rule = "dependency.node-missing-lockfile"
        match = next(item for item in result["findings"] if item["rule_id"] == rule)
        self.assertEqual(match["evidence_status"], "observed")
        self.assertEqual(match["evidence_trace"], [
            {"role": role, "path": "app/package.json", "line": None, "redacted_snippet": None}
            for role in ("dependency_manifest", "lockfile_not_in_snapshot")
        ])
        self.assertNotIn(rule, {item["rule_id"] for item in with_context["findings"]})

    def test_raw_core_trace_is_not_forwarded_or_used_to_invent_flow(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "local.py"
            path.write_text("enabled = True\n", encoding="utf-8")
            results = []
            for status, line in (("needs_review", 1), ("unverified", 1), ("confirmed", None)):
                finding = Finding(
                    rule_id="code.sample", category="code", severity="medium", title="Synthetic candidate",
                    path=path, line=line, verification_status=status,
                    trace=({"role": "source", "path": "/outside/path", "line": 1, "evidence": "not-publishable"},),
                )
                results.append(_safe_finding(finding, root, {"local.py"}, "all"))

        self.assertEqual(results[0]["evidence_status"], "observed")
        self.assertEqual(results[0]["evidence_trace"], [{
            "role": "finding_location", "path": "local.py", "line": 1, "redacted_snippet": "enabled = True",
        }])
        for result in results[1:]:
            self.assertEqual(result["evidence_status"], "unavailable")
            self.assertEqual(result["evidence_trace"], [])
        self.assertNotIn("/outside/path", json.dumps(results))
        self.assertNotIn("not-publishable", json.dumps(results))
