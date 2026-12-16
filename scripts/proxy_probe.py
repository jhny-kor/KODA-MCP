#!/usr/bin/env python3
"""Check the PC HTTPS path through the bundled proxy using only the standard library."""
from __future__ import annotations

import argparse
import http.client
import json
import ssl
import sys
from pathlib import Path

from airgap_config import read_token
from airgap_probe import TOOLS, ProbeCheckError

FIXTURE = "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"


def probe(fqdn: str, port: int, cafile: Path, token_path: Path) -> dict:
    context = ssl.create_default_context(cafile=str(cafile))
    token = read_token(token_path)
    base = {"Host": fqdn, "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}

    def call(path: str, headers: dict, payload: dict | None = None, method: str = "POST") -> tuple[int, bytes]:
        connection = http.client.HTTPSConnection(fqdn, port, context=context, timeout=150)
        try:
            body = json.dumps(payload).encode() if payload is not None else None
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(20 * 1024 * 1024)
        finally:
            connection.close()

    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    authorized = {**base, "Authorization": "Bearer " + token}
    for expected, path, headers, payload, method in (
        (401, "/mcp", base, listing, "POST"),
        (421, "/mcp", {**authorized, "Host": "invalid.koda-probe.local"}, listing, "POST"),
        (404, "/healthz", base, None, "GET"),
    ):
        status, _ = call(path, headers, payload, method)
        if status != expected:
            raise ProbeCheckError(f"Proxy boundary check failed: expected {expected}, got {status}")
    status, data = call("/mcp", authorized, listing)
    if status != 200 or {tool["name"] for tool in json.loads(data)["result"]["tools"]} != TOOLS:
        raise ProbeCheckError("Authorized tools/list through proxy failed")
    status, data = call("/mcp", authorized, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "koda_scan_changed_files",
        "arguments": {"detail": "summary", "files": [{"path": "app.py", "content": FIXTURE}]}}})
    result = json.loads(data).get("result", {}).get("structuredContent", {}) if status == 200 else {}
    if result.get("execution_status") != "completed" or not result.get("findings_count"):
        raise ProbeCheckError("Scan through proxy failed")
    return {"status": "passed", "tls_verified": True, "boundaries": [401, 421, 404],
            "tools_listed": len(TOOLS), "scan": "completed"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fqdn", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--cafile", type=Path, required=True)
    parser.add_argument("--token", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(probe(args.fqdn, args.port, args.cafile, args.token)))
    except Exception as exc:  # noqa: BLE001 - never echo response bodies or token material
        check = str(exc) if isinstance(exc, ProbeCheckError) else ("tls_verification" if isinstance(exc, ssl.SSLError) else "transport_or_input")
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__, "check": check}), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
