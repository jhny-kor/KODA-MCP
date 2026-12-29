#!/usr/bin/env python3
"""Regenerate the linked Pages example from fixed text, without opening a project."""
from __future__ import annotations

import asyncio
from pathlib import Path

from koda_mcp.comparison import generate_security_report
from koda_mcp.contracts import ChangedFile, ComparisonRequest, ComparisonResponse


def snapshot(debug: bool) -> list[ChangedFile]:
    return [ChangedFile(path="app.py", content=(
        "from flask import Flask\n\napp = Flask(__name__)\n"
        f"app.run(debug={debug})\n"
    ))]


async def render() -> None:
    request = ComparisonRequest(before_files=snapshot(True), after_files=snapshot(False))
    result = await generate_security_report(request, format="html")
    change = result.comparison
    if not (result.report and result.report_detail and result.report_status == "ready"
            and isinstance(change, ComparisonResponse) and change.comparison_status == "completed"
            and [(f.rule_id, f.severity, f.line) for f in change.before.findings]
            == [("config.debug-enabled", "medium", 4)] and not change.after.findings):
        raise RuntimeError("Example no longer matches the demo. Review the result before publishing.")
    controls = {c.criterion_id for c in change.before.findings[0].criteria if c.standard_id == "sw-dev-security-49"}
    if controls != {"E-01", "P-02"}:
        raise RuntimeError("Update example control references")
    destination = Path(__file__).resolve().parents[1] / "site"
    destination.mkdir(exist_ok=True)
    (destination / "report.html").write_text(result.report, encoding="utf-8")
    (destination / "report-detail.html").write_text(result.report_detail, encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(render())
