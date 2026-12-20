from __future__ import annotations

import asyncio
import os
import hashlib
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from koda_mcp import _worker, scan_service
from koda_mcp.contracts import ChangedFile, ChangedFilesRequest


def _request(files=None, context=None):
    return ChangedFilesRequest(
        files=files if files is not None else [ChangedFile(path="app.py", content="")],
        context_files=context or [],
        standard="all",
    )


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.patch = mock.patch.object(scan_service, "TEMP_ROOT_BASE", self.root / "requests")
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tempdir.cleanup()

    def test_context_changes_sibling_check_without_scanning_its_secrets(self):
        context_secret = "context-secret-sentinel-123"
        manifest = ChangedFile(path="web/package.json", content='{"dependencies":{"x":"1.0.0"}}')
        request = _request([manifest], [
            ChangedFile(path="web/package-lock.json", content="{}"),
            ChangedFile(path="secret.py", content=f'password = "{context_secret}"'),
        ])
        original = request.model_dump()
        with_context = asyncio.run(scan_service.scan_changed_files(request))
        without = asyncio.run(scan_service.scan_changed_files(_request([manifest])))
        self.assertEqual(with_context.execution_status, "completed")
        self.assertIn("dependency.node-missing-lockfile", {f.rule_id for f in without.findings})
        self.assertNotIn("dependency.node-missing-lockfile", {f.rule_id for f in with_context.findings})
        self.assertNotIn("dependency_lockfile_presence_not_evaluated", with_context.coverage_gaps)
        self.assertIn("dependency_lockfile_presence_not_evaluated", without.coverage_gaps)
        self.assertEqual(with_context.received_context_file_count, 2)
        self.assertTrue(all(f.path == manifest.path for f in with_context.findings))
        self.assertEqual(request.model_dump(), original)
        self.assertNotIn(context_secret, with_context.model_dump_json())
        self.assertEqual(with_context.context_files[1].content_sha256,
                         hashlib.sha256(request.context_files[1].content.encode()).hexdigest())
        self.assertFalse(list(scan_service.TEMP_ROOT_BASE.iterdir()))
        metrics = with_context.performance
        self.assertIsNotNone(metrics)
        self.assertEqual({row.path for row in metrics.files}, {manifest.path})
        self.assertEqual(set(metrics.phase_ms), {"validation", "write", "worker", "result", "cleanup", "total"})
        self.assertTrue(all(ms >= 0 for ms in metrics.phase_ms.values()))
        self.assertGreater(metrics.peak_rss_bytes, 0)

    def test_both_roles_share_path_and_size_budgets(self):
        cases = [
            (_request(context=[ChangedFile(path="app.py", content="")]), "duplicate_path"),
            (_request(context=[ChangedFile(path="../escape.py", content="")]), "invalid_path"),
            (_request(context=[ChangedFile(path="a.py", content="x" * (512 * 1024 + 1))]), "file_too_large"),
            (_request(context=[ChangedFile(path=f"a{i}.py", content="") for i in range(20)]), "too_many_files"),
            (_request(context=[ChangedFile(path=f"a{i}.py", content="x" * (512 * 1024)) for i in range(11)]), "request_too_large"),
        ]
        for request, error in cases:
            with self.subTest(error=error):
                self.assertEqual(scan_service.validate_scan_request(request), error)
                result = asyncio.run(scan_service.scan_changed_files(request))
                self.assertEqual(result.error_code, error)
                self.assertIsNotNone(result.performance)
        self.assertFalse(scan_service.TEMP_ROOT_BASE.exists())

    def test_external_admission_is_retained_and_direct_scan_stays_busy(self):
        async def run():
            async with scan_service.scan_admission() as admitted:
                self.assertTrue(admitted)
                busy = await scan_service.scan_changed_files(_request())
                self.assertEqual(busy.execution_status, "busy")
                result = await scan_service.scan_changed_files(_request(), admitted=True)
                self.assertEqual(result.execution_status, "completed")
                self.assertTrue(scan_service.SCAN_LOCK.locked())
            self.assertFalse(scan_service.SCAN_LOCK.locked())
        asyncio.run(run())

    def test_two_slots_admit_two_scans_and_a_queued_third(self):
        async def run():
            with mock.patch.object(scan_service, "SCAN_LOCK", scan_service._ScanSlots(2)):
                async with scan_service.scan_admission() as first, scan_service.scan_admission() as second:
                    self.assertEqual((first, second), (True, True))
                    self.assertTrue(scan_service.SCAN_LOCK.locked())
                    async with scan_service.scan_admission(0.02) as third:
                        self.assertFalse(third)
                self.assertFalse(scan_service.SCAN_LOCK.locked())
        asyncio.run(run())

    def test_concurrency_setting_is_validated(self):
        for value, expected in (("1", 1), ("2", 2), ("4", 4)):
            with mock.patch.dict(os.environ, {"KODA_MCP_MAX_CONCURRENT_SCANS": value}):
                self.assertEqual(scan_service._max_concurrent_scans(), expected)
        for value in ("0", "5", "two", "-1"):
            with mock.patch.dict(os.environ, {"KODA_MCP_MAX_CONCURRENT_SCANS": value}), self.assertRaises(RuntimeError):
                scan_service._max_concurrent_scans()

    def test_admission_queue_cap_cancellation_and_deadline(self):
        async def waiter(timeout=2):
            async with scan_service.scan_admission(timeout) as slot:
                return slot

        async def run():
            async with scan_service.scan_admission() as admitted:
                self.assertTrue(admitted)
                tasks = [asyncio.create_task(waiter()) for _ in range(4)]
                await asyncio.sleep(0.02)
                self.assertEqual(scan_service._ADMISSION_WAITERS, 4)
                self.assertFalse(await waiter())
                tasks[0].cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await tasks[0]
                self.assertEqual(scan_service._ADMISSION_WAITERS, 3)
                self.assertFalse(await waiter(0.02))
                self.assertEqual(scan_service._ADMISSION_WAITERS, 3)
            self.assertEqual(await asyncio.gather(*tasks[1:]), [True, True, True])
            self.assertEqual(scan_service._ADMISSION_WAITERS, 0)
            self.assertFalse(scan_service.SCAN_LOCK.locked())
        asyncio.run(run())

    def test_cancellation_terminates_worker_cleans_tree_and_propagates(self):
        started = threading.Event()
        stopped = threading.Event()

        class Process:
            exitcode = None
            def __init__(self, **kwargs):
                self.alive = False
            def start(self):
                self.alive = True
                started.set()
            def join(self, timeout=None):
                stopped.wait(timeout)
            def is_alive(self):
                return self.alive
            def terminate(self):
                self.alive = False
                self.exitcode = -15
                stopped.set()
        class Context:
            pass
        Context.Process = Process

        async def run():
            task = asyncio.create_task(scan_service.scan_changed_files(_request()))
            await asyncio.to_thread(started.wait, 2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertTrue(stopped.is_set())
            self.assertFalse(scan_service.SCAN_LOCK.locked())
            self.assertFalse(list(scan_service.TEMP_ROOT_BASE.iterdir()))
        with mock.patch.object(scan_service.multiprocessing, "get_context", return_value=Context()):
            asyncio.run(run())

    def test_custom_timeout_is_forwarded_and_worker_is_stopped(self):
        calls = []
        class Process:
            exitcode = None
            def __init__(self, **kwargs):
                self.alive = False
            def start(self):
                self.alive = True
            def join(self, timeout=None):
                calls.append(timeout)
            def is_alive(self):
                return self.alive
            def terminate(self):
                self.alive = False
                self.exitcode = -15
        class Context:
            pass
        Context.Process = Process
        with mock.patch.object(scan_service.multiprocessing, "get_context", return_value=Context()):
            result = asyncio.run(scan_service.scan_changed_files(_request(), timeout_seconds=0.125))
        self.assertEqual(result.execution_status, "timed_out")
        self.assertEqual(calls, [0.125, 2.0])
        self.assertIn("cleanup", result.performance.phase_ms)

    def test_worker_metrics_reject_extra_keys_invalid_values_and_paths(self):
        path = self.root / "result.json"
        good = {"files": [{"path": "app.py", "check_ms": {"code": 0.25}}], "peak_rss_bytes": 1000}
        invalid = [
            {**good, "source": "secret-sentinel"},
            {**good, "peak_rss_bytes": True},
            {**good, "files": [{"path": "context.py", "check_ms": {"code": 1}}]},
            {**good, "files": [{"path": "app.py", "check_ms": {"secret-sentinel": 1}}]},
            *[{**good, "files": [{"path": "app.py", "check_ms": {"code": value}}]}
              for value in (True, -1, float("inf"), float("nan"), "secret-sentinel")],
        ]
        for metrics in invalid:
            path.write_text(json.dumps({"version": 1, "status": "ok", "performance": metrics}))
            self.assertIsNone(scan_service._read_worker_performance(path, {"app.py"}))
        path.write_text(json.dumps({"version": 1, "status": "ok", "performance": good}))
        parsed = scan_service._read_worker_performance(path, {"app.py"})
        self.assertEqual(parsed.files[0].check_ms, {"code": 0.25})

    def test_peak_rss_uses_platform_units(self):
        import resource
        with mock.patch.object(resource, "getrusage") as usage:
            usage.return_value.ru_maxrss = 123
            with mock.patch.object(_worker.sys, "platform", "darwin"):
                self.assertEqual(_worker._peak_rss_bytes(), 123)
            with mock.patch.object(_worker.sys, "platform", "linux"):
                self.assertEqual(_worker._peak_rss_bytes(), 123 * 1024)
