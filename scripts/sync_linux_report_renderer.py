#!/usr/bin/env python3
"""Extract the Linux source HTML renderer, without its scanner or portal imports."""
from __future__ import annotations

import argparse
import ast
import hashlib
import subprocess
from pathlib import Path

REPORTING = "platforms/shared/python/security_scanner/reporting.py"
STANDARDS = "platforms/shared/python/security_scanner/standards.py"
RENDERER_SYMBOLS = (
    "TRANSLATIONS", "_KODA_LOGO_SVG", "_SOURCE_MAIN_EXTRA_CSS", "_SOURCE_DETAIL_EXTRA_CSS",
    "_SOURCE_MAIN_FILTER_SCRIPT", "_labels", "_payload_sw49", "_sw49_display_row",
    "_sw49_summary_lines", "_source_sw49_table_markup", "_render_html_main", "_source_report_findings",
    "_source_severity_label", "_source_verification_label", "_source_location", "_source_collapsible_lines",
    "_localized_mapping_value", "_standard_mapping_text", "_source_standard_text", "_source_main_filter_markup",
    "_render_html_detail", "_format_main_count",
)
STANDARD_SYMBOLS = ("DEFAULT_STANDARD", "DEFAULT_STANDARD_CATEGORY", "SW49_SUPPORT_LEVELS", "SW49_STATUSES")


def _git(repository: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repository), *args], encoding="utf-8")


def _extract(source: str, names: tuple[str, ...]) -> list[str]:
    indexed: dict[str, ast.AST] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef):
            indexed[node.name] = node
        elif isinstance(node, ast.Assign):
            indexed.update({target.id: node for target in node.targets if isinstance(target, ast.Name)})
    return [ast.get_source_segment(source, indexed[name]) or "" for name in names]


def render_source(repository: Path, revision: str) -> str:
    commit = _git(repository, "rev-parse", "--verify", f"{revision}^{{commit}}").strip()
    upstream = _git(repository, "show", f"{commit}:{REPORTING}")
    standards = _git(repository, "show", f"{commit}:{STANDARDS}")
    pair, = _extract(upstream, ("render_html_pair",))
    tail = pair[pair.index("    # File reports are Korean-only"):]
    if not tail.endswith("    return main_html, detail_html"):
        raise ValueError("Linux HTML export changed; review the extraction boundary")
    header = (
        '"""KODA Linux source HTML rendering subset. Generated; do not edit.\n\n'
        f"Upstream: sec-chk {commit}\n"
        f"Source: {REPORTING}\n"
        f"Source SHA-256: {hashlib.sha256(upstream.encode()).hexdigest()}\n"
        "Copyright 2026 jhny-kor. Apache-2.0; see LICENSE and NOTICE.\n"
        "Only source HTML presentation is included. The caller supplies a bounded payload.\n"
        '"""\nfrom __future__ import annotations\n\nimport html\nimport re\n\n'
    )
    wrapper = (
        'def render_source_html_pair(payload: dict[str, object], detail_href: str = "report-detail.html") -> tuple[str, str]:\n'
        '    kind = "source"\n' + tail
    )
    return header + "\n\n\n".join([*_extract(standards, STANDARD_SYMBOLS),
                                       *_extract(upstream, RENDERER_SYMBOLS), wrapper]) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("revision")
    args = parser.parse_args()
    destination = Path(__file__).resolve().parents[1] / "src/koda_mcp/linux_report_renderer.py"
    destination.write_text(render_source(args.repository, args.revision), encoding="utf-8")


if __name__ == "__main__":
    main()
