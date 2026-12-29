#!/usr/bin/env python3
"""Exercise a deployed KODA server using only bundled Python's standard library."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import secrets
import sys
from pathlib import Path
from urllib.parse import urlsplit

TOOLS = {
    "koda_preflight", "koda_get_security_guidance", "koda_scan_changed_files",
    "koda_compare_changed_files", "koda_generate_security_report", "koda_scan_uploaded_archive",
}
RESULTS_UI_URI = "ui://koda/results.html"
APP_MIME_TYPE = "text/html;profile=mcp-app"


class ProbeCheckError(RuntimeError):
    """Probe-owned check messages that are safe to include in receipts."""


def request(url: str, headers: dict[str, str], payload: dict | None = None,
            method: str = "POST") -> tuple[int, dict[str, str], bytes]:
    target = urlsplit(url)
    if target.scheme not in {"http", "https"} or not target.hostname or target.username or target.password:
        raise ValueError("Probe URL must be HTTP(S), without credentials")
    connection_type = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    connection = connection_type(target.hostname, target.port, timeout=150)
    body = json.dumps(payload).encode() if payload is not None else None
    try:
        connection.request(method, target.path or "/", body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024:
            raise ProbeCheckError("Probe response exceeds safety limit")
        return response.status, dict(response.getheaders()), data
    finally:
        connection.close()


def probe(url: str, config_path: Path, token_path: Path) -> dict:
    # Imported helper is adjacent in both source and bundle layouts.
    from airgap_config import read_token
    config = json.loads(config_path.read_text())
    token = read_token(token_path)
    digest = hashlib.sha256(token.encode()).hexdigest()
    if not any(t["enabled"] and secrets.compare_digest(t["token_sha256"], digest) for t in config["tokens"]):
        raise ProbeCheckError("Client token does not match the installed configuration")
    headers = {"Host": config["public_host"], "Accept": "application/json, text/event-stream",
               "Content-Type": "application/json", "Origin": config["allowed_origins"][0]}
    target = urlsplit(url)
    health_url = target._replace(path="/healthz", query="", fragment="").geturl()
    status, _, data = request(health_url, {}, method="GET")
    if status != 200 or json.loads(data).get("status") != "ok":
        raise ProbeCheckError("Health check failed")
    for expected, changed in ((401, {}), (421, {"Host": "invalid.koda-probe.local"}),
                              (403, {"Authorization": "Bearer " + token, "Origin": "https://invalid.koda-probe.local"})):
        status, _, _ = request(url, {**headers, **changed}, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        if status != expected:
            raise ProbeCheckError("HTTP boundary check failed: expected " + str(expected) + ", got " + str(status))
    headers["Authorization"] = "Bearer " + token
    call_id = 0

    def rpc(method: str, params: dict | None = None) -> dict:
        nonlocal call_id
        call_id += 1
        message = {"jsonrpc": "2.0", "id": call_id, "method": method}
        if params is not None:
            message["params"] = params
        status, response_headers, data = request(url, headers, message)
        if status != 200:
            raise ProbeCheckError("MCP " + method + " failed with HTTP " + str(status))
        session = next((v for k, v in response_headers.items() if k.lower() == "mcp-session-id"), None)
        if session:
            headers["Mcp-Session-Id"] = session
        document = json.loads(data)
        if "error" in document or document.get("result", {}).get("isError"):
            raise ProbeCheckError("MCP " + method + " returned an error")
        return document["result"]

    initialized = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "koda-airgap-doctor", "version": "0.4.0"}})
    headers["MCP-Protocol-Version"] = initialized["protocolVersion"]
    status, _, _ = request(url, headers, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    if status not in (200, 202, 204):
        raise ProbeCheckError("MCP initialized notification failed")
    listed = rpc("tools/list")
    registered = {tool["name"]: tool for tool in listed["tools"]}
    if set(registered) != TOOLS or len(listed["tools"]) != len(TOOLS):
        raise ProbeCheckError(f"Expected exactly {len(TOOLS)} current KODA tools")
    if registered["koda_compare_changed_files"].get("_meta", {}).get("ui", {}).get("resourceUri") != RESULTS_UI_URI:
        raise ProbeCheckError("Comparison tool has no expected MCP Apps resource")
    contents = rpc("resources/read", {"uri": RESULTS_UI_URI}).get("contents", [])
    if (len(contents) != 1 or contents[0].get("uri") != RESULTS_UI_URI or
            contents[0].get("mimeType") != APP_MIME_TYPE or not contents[0].get("text")):
        raise ProbeCheckError("MCP Apps resource read failed")

    called_tools: set[str] = set()
    tool_calls = 0

    def tool(name: str, arguments: dict) -> dict:
        nonlocal tool_calls
        value = rpc("tools/call", {"name": name, "arguments": arguments})
        structured = value.get("structuredContent")
        if not isinstance(structured, dict):
            raise TypeError(name + " returned no structured result")
        called_tools.add(name)
        tool_calls += 1
        return structured

    # A doctor token must never read an Open WebUI user's files.
    archive = tool("koda_scan_uploaded_archive", {"file_id": "koda-doctor"})
    if (archive.get("error_code") != "user_credential_required"
            or archive.get("coverage_status") != "not_evaluated"
            or archive.get("execution_status") != "rejected"):
        raise ProbeCheckError("Shared token must not retrieve Open WebUI uploads")

    preflight = tool("koda_preflight", {"files": [{"path": "package.json", "size_bytes": 42}]})
    if (preflight.get("preflight_status") != "ready" or preflight.get("coverage_status") != "not_evaluated" or
            not preflight.get("context_suggestions")):
        raise ProbeCheckError("Preflight context suggestion check failed")
    guidance = tool("koda_get_security_guidance", {"task_summary": "폐쇄망 설치 검증", "language": "ko"})
    if not guidance.get("items"):
        raise ProbeCheckError("Guidance returned no criteria")
    fixture = 'from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n'
    before = [{"path": "old.py", "content": fixture}]
    after = [{"path": "new.py", "content": fixture}]
    context = [{"path": "requirements.txt", "content": "flask==3.1.0\n"}]
    scan_arguments = {"files": before, "context_files": context}
    scan = tool("koda_scan_changed_files", {**scan_arguments, "detail": "full"})
    if scan.get("execution_status") != "completed" or scan.get("received_context_file_count") != 1:
        raise ProbeCheckError("Actual scan/context check failed")
    debug = next((finding for finding in scan.get("findings", []) if finding.get("rule_id") == "config.debug-enabled"), {})
    if debug.get("evidence_status") != "observed" or debug.get("evidence_trace") != [{
        "role": "matched_setting", "path": "old.py", "line": 3, "redacted_snippet": "app.run(debug=True)",
    }]:
        raise ProbeCheckError("Actual scan evidence check failed")
    scan_summary = tool("koda_scan_changed_files", {**scan_arguments, "detail": "summary"})
    if (scan_summary.get("execution_status") != "completed" or scan_summary.get("details_omitted") is not True or
            "findings" in scan_summary or scan_summary.get("findings_count") != len(scan["findings"])):
        raise ProbeCheckError("Actual scan summary check failed")
    arguments = {"before_files": before, "after_files": after, "before_context_files": context,
                 "after_context_files": context, "path_mappings": [{"before_path": "old.py", "after_path": "new.py"}]}
    comparison = tool("koda_compare_changed_files", {**arguments, "detail": "summary"})
    if (comparison.get("comparison_status") != "completed" or not comparison.get("details_omitted") or
            comparison.get("counts", {}).get("moved", 0) < 1):
        raise ProbeCheckError("Comparison summary/rename check failed")
    report = tool("koda_generate_security_report", {**arguments, "format": "html", "detail": "report"})
    if (report.get("format") != "html" or report.get("media_type") != "text/html" or
            report.get("report_status") != "ready" or report.get("report_filename") != "report.html" or
            report.get("report_detail_filename") != "report-detail.html" or
            report.get("comparison", {}).get("comparison_status") != "completed"):
        raise ProbeCheckError("Actual HTML report generation failed")
    for field, linked_page in (("report", "report-detail.html"), ("report_detail", "report.html")):
        page = report.get(field)
        if (not isinstance(page, str) or not page.lstrip().lower().startswith("<!doctype html>") or
                f'href="{linked_page}"' not in page):
            raise ProbeCheckError("Actual HTML report cross-link check failed")
    return {
        "status": "passed", "health": 200, "boundaries": [401, 421, 403],
        "tools_listed": len(registered), "tools_called": len(called_tools), "tool_calls": tool_calls,
        "verified": ["preflight", "guidance", "scan", "context", "evidence", "scan_summary", "rename",
                     "comparison_summary", "html_report", "html_report_detail", "mcp_app_resource", "archive_shared_token_rejected"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8766/mcp")
    parser.add_argument("--config", type=Path, default=Path("/run/secrets/koda_mcp.json"))
    parser.add_argument("--token", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(probe(args.url, args.config, args.token), ensure_ascii=False))
    except Exception as exc:  # noqa: BLE001 - response and exception text may contain secrets
        # Deliberately exclude exception messages and response bodies: an upstream
        # server may include arbitrary supplied text or credentials in them.
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__,
                          "check": str(exc) if isinstance(exc, ProbeCheckError) else "transport_or_input"}), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
