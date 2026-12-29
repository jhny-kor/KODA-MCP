"""Exercise the public entry point over real pipes, separate from the HTTP fixtures."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from mcp.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

from koda_mcp import scan_service
from koda_mcp.server import _build_mcp_server

SHARED = {
    "koda_preflight", "koda_get_security_guidance", "koda_scan_changed_files",
    "koda_compare_changed_files", "koda_generate_security_report",
}


def connect(*args: str) -> Client:
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "koda_mcp.stdio_server", *args],
        env={"PYTHONPATH": os.environ.get("PYTHONPATH", "")},
    )
    return Client(stdio_client(params), read_timeout_seconds=30)


class StdioTests(unittest.IsolatedAsyncioTestCase):
    def test_local_runtime_is_private_and_restored(self) -> None:
        previous, cwd = scan_service.TEMP_ROOT_BASE, Path.cwd()
        original = os.environ.get("PYTHONSAFEPATH")
        with patch.object(scan_service, "ensure_worker_template") as template:
            template.side_effect = lambda: self.assertEqual(Path.cwd(), scan_service.TEMP_ROOT_BASE.resolve())
            with scan_service.prepare_local_runtime():
                root = scan_service.TEMP_ROOT_BASE
                self.assertNotEqual(root, previous)
                self.assertEqual(Path.cwd(), cwd)
                self.assertEqual(os.environ["PYTHONSAFEPATH"], "1")
                template.assert_called_once()
        self.assertFalse(root.exists())
        self.assertEqual(scan_service.TEMP_ROOT_BASE, previous)
        self.assertEqual(os.environ.get("PYTHONSAFEPATH"), original)

    async def test_http_stays_isolated(self) -> None:
        with self.assertRaises(ValueError):
            _build_mcp_server(local_root=Path.cwd())
        http = _build_mcp_server()
        self.assertEqual({t.name for t in await http.list_tools()}, SHARED | {"koda_scan_uploaded_archive"})
        self.assertNotIn("koda_scan_local", http.instructions or "")

    async def test_stdio_default_uses_supplied_inputs_only(self) -> None:
        async with connect() as client:
            tools = (await client.list_tools()).tools
            self.assertEqual({t.name for t in tools}, SHARED)
            for tool in tools:
                self.assertIsNotNone(tool.output_schema)
                self.assertFalse(tool.input_schema["additionalProperties"])
            before = [{"path": "demo.py", "content": "app.run(debug=True)\n"}]
            after = [{"path": "demo.py", "content": "app.run(debug=False)\n"}]
            pair = {"before_files": before, "after_files": after}
            for name, args in (
                ("koda_preflight", {"files": [{"path": "demo.py"}]}),
                ("koda_get_security_guidance", {"task_summary": "web configuration"}),
                ("koda_scan_changed_files", {"files": before}),
                ("koda_compare_changed_files", pair),
                ("koda_generate_security_report", {**pair, "format": "html", "detail": "report"}),
            ):
                result = await client.call_tool(name, args)
                self.assertFalse(result.is_error, name)
                data = result.structured_content
                self.assertIsNotNone(data)
                if name == "koda_scan_changed_files":
                    self.assertEqual(data["execution_status"], "completed")
                    self.assertGreater(len(data["findings"]), 0)
                if name == "koda_generate_security_report":
                    self.assertIn("<html", data["report"])
                    self.assertIn("<html", data["report_detail"])
            denied = await client.call_tool("koda_scan_changed_files", {"files": before, "root": "/"})
            self.assertTrue(denied.is_error)

    @unittest.skipUnless(os.name == "posix", "rooted mode requires POSIX safe opens")
    async def test_explicit_root_is_fixed_by_operator(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "sample"
            root.mkdir()
            source = "app.run(debug=True)\n"
            (root / "demo.py").write_text(source)
            with zipfile.ZipFile(root / "sample.zip", "w") as z:
                z.writestr("demo.py", source)
            async with connect("--root", str(root)) as client:
                tools = (await client.list_tools()).tools
                self.assertEqual({t.name for t in tools}, SHARED | {"koda_scan_local"})
                for target in ("demo.py", "sample.zip", "."):
                    result = await client.call_tool("koda_scan_local", {"target": target})
                    self.assertFalse(result.is_error)
                    data = result.structured_content
                    self.assertEqual(data["files_scanned"], 1, data)
                    self.assertGreater(data["findings_total"], 0)
                    self.assertNotIn(temp, json.dumps(data))
                for args in ({"target": "../other.py"}, {"target": "/etc/hosts"}, {"root": "/"},
                             {"target": "demo.py", "max_findings": 201}):
                    result = await client.call_tool("koda_scan_local", args)
                    self.assertTrue(result.is_error or result.structured_content["coverage_status"] == "not_evaluated")

    def test_bad_root_fails_before_serving(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            for path in [str(Path(temp) / "missing"), str(Path(temp).anchor), str(Path.home())]:
                result = subprocess.run(
                    [sys.executable, "-m", "koda_mcp.stdio_server", "--root", path],
                    input=b"", capture_output=True, timeout=15, check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"--root", result.stderr)
