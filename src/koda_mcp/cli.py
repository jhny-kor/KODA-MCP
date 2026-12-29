"""Command-line interface for KODA's local-only, advisory checks."""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import get_args

from pydantic import ValidationError

from koda_core.models import SEVERITIES, SEVERITY_RANK

from . import __version__
from .archive_scan import MAX_RETURNED_FINDINGS
from .contracts import ComparisonResponse, GuidanceRequest, GuidanceResponse, StandardId
from .local_reporting import Review, evaluation_failed, render_review
from .local_scan import LocalScanError, compare_git, scan_local
from .preflight import PreflightFile, PreflightRequest, PreflightResponse, preflight
from .scan_service import get_security_guidance, prepare_local_runtime


def _limit(value: str) -> int:
    count = int(value)
    if not 1 <= count <= MAX_RETURNED_FINDINGS:
        raise argparse.ArgumentTypeError(f"expected 1 to {MAX_RETURNED_FINDINGS}")
    return count


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="koda", description="Local static security review",
        epilog="Try 'koda scan .' for a project, or 'koda compare --base HEAD' in a Git checkout.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Review a local directory, file, or source archive")
    scan.add_argument("target", nargs="?", default=".", help="Path to review (default current directory)")
    scan.add_argument("--git-diff", nargs="?", const="HEAD", metavar="BASE",
                      help="Review files changed since BASE (default HEAD), including untracked files")
    compare = commands.add_parser("compare", help="Compare a Git revision with the working tree")
    compare.add_argument("--base", default="HEAD", help="Git revision (default HEAD)")
    preview = commands.add_parser("preflight", help="Check relative filenames without reading their contents")
    preview.add_argument("paths", metavar="PATH", nargs="+")
    preview.add_argument("--context", metavar="PATH", nargs="+", default=[])
    guidance = commands.add_parser("guidance", help="Look up security guidance for a task")
    guidance.add_argument("task", metavar="TASK")
    guidance.add_argument("--language", choices=["ko", "en"], default="ko")
    for command in (scan, compare, preview, guidance):
        command.add_argument("--standard", choices=get_args(StandardId), default="sw-dev-security-49",
                             metavar="ID", help="Default sw-dev-security-49. Choices include " + ", ".join(get_args(StandardId)))
        formats = ["text", "json"]
        if command in (scan, compare):
            command.epilog = ("By default findings are advisory. Exit 2 indicates invalid input, an evaluation "
                              "or output error, or an incomplete scan when a threshold is set.")
            formats.extend(["html", "markdown", "sarif"])
            command.add_argument("--max-findings", type=_limit, default=50, metavar="N",
                                 help=f"Return 1 to {MAX_RETURNED_FINDINGS} findings per snapshot (default 50)")
            command.add_argument("--fail-on", choices=["never", *SEVERITIES], default="never",
                                 help="Exit 1 for current findings at or above this severity (default never)")
            command.add_argument("--markdown-output", type=Path, metavar="FILE",
                                 help="Also write a Markdown summary from the same run")
        command.add_argument("--format", choices=formats, default="text",
                             help="Default text. JSON includes detailed results.")
        command.add_argument("-o", "--output", type=Path, metavar="FILE", help="Write to FILE (default stdout)")
    return parser


def _check_destination(destination: Path, source: Path | None) -> None:
    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
        raise OSError("invalid output type")
    if source and source.exists() and destination.exists() and destination.samefile(source):
        raise OSError("refusing to overwrite input")


def _write(destination: Path | None, text: str) -> None:
    data = text.rstrip("\n") + "\n"
    if destination is None:
        sys.stdout.write(data)
        return
    # Keep reports private and avoid writing through links or leaving half a report.
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data.encode("utf-8"))
            file.close()
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


def _metadata(args: argparse.Namespace) -> tuple[int, str]:
    result: GuidanceResponse | PreflightResponse
    if args.command == "guidance":
        result = get_security_guidance(GuidanceRequest(
            task_summary=args.task, language=args.language, standard=args.standard,
        ))
        lines = [f"KODA guidance · {result.selected_standard}", *(
            f"{item.rule_id} · {item.title}\n  {item.recommendation}" for item in result.items
        )]
        code = 0
    else:
        result = preflight(PreflightRequest(
            files=[PreflightFile(path=name) for name in args.paths],
            context_files=[PreflightFile(path=name) for name in args.context],
            standard=args.standard,
        ))
        code = 0 if result.preflight_status == "ready" else 2
        lines = [
            f"KODA preflight · {result.preflight_status} · {result.selected_standard}",
            (f"{result.received_file_count} files · {result.received_context_file_count} context files · "
             "metadata only · not_evaluated"),
        ]
        if result.error_code:
            lines.append(result.error_code)
        for hint in result.context_suggestions:
            lines.append(f"{hint.code} · {hint.path} · {', '.join(hint.candidate_context_paths)}")
        for skipped in result.anticipated_unevaluated_files:
            lines.append(f"{skipped.reason} · {skipped.path} · {skipped.scope}")
    return code, result.model_dump_json(indent=2) if args.format == "json" else "\n".join(lines)


async def _review(args: argparse.Namespace) -> Review:
    root = Path.cwd()
    if args.command == "compare":
        return await compare_git(root, base=args.base, standard=args.standard, max_findings=args.max_findings)
    # The user selects the root on the command line. The scanner receives only
    # a relative path under that root, just like a root-restricted MCP call.
    if not args.target:
        raise LocalScanError("invalid_path")
    selected = Path(os.path.abspath(args.target))
    if not selected.is_relative_to(root):
        root = selected if not selected.is_symlink() and selected.is_dir() else selected.parent
    elif args.git_diff is not None and not (root / ".git").is_dir() and (selected / ".git").is_dir():
        root = selected
    return await scan_local(root, selected.relative_to(root).as_posix(), standard=args.standard,
                            git_diff=args.git_diff, max_findings=args.max_findings)


def _exit_status(result: Review, threshold: str) -> int:
    if evaluation_failed(result):
        # A change consisting entirely of e.g. images has no applicable checks.
        # Keep it visibly unevaluated, and fail closed for an explicit gate.
        if (threshold == "never" and isinstance(result, ComparisonResponse)
                and "outside_review_scope" in result.comparison_gaps):
            return 0
        return 2
    if threshold == "never":
        return 0
    current = result.after if isinstance(result, ComparisonResponse) else result
    if any(item.verification_status != "unverified" and SEVERITY_RANK[item.severity] >= SEVERITY_RANK[threshold]
           for item in current.findings):
        return 1
    # A time/worker limit can hide a finding even when the returned set is empty.
    return 2 if current.execution_status == "partial" else 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    output = None if args.output == Path("-") else args.output
    summary = getattr(args, "markdown_output", None)
    try:
        if summary and (summary == Path("-") or (output and output.resolve() == summary.resolve())):
            print("koda: choose a separate file for --markdown-output", file=sys.stderr)
            return 2
        source = Path(args.target) if args.command == "scan" else None
        for destination in (output, summary):
            if destination:
                _check_destination(destination, source)
        if args.command in ("scan", "compare"):
            with prepare_local_runtime():
                review = asyncio.run(_review(args))
            status = _exit_status(review, args.fail_on)
            text = render_review(review, args.format)
            if summary:
                _write(summary, text if args.format == "markdown" else render_review(review, "markdown"))
        else:
            status, text = _metadata(args)
        _write(output, text)
        return status
    except LocalScanError as exc:
        hint = {
            "git_base_unavailable": "Fetch the base commit first. In GitHub Actions set fetch-depth to 0.",
            "git_repository_required": "Run from a Git checkout root with a .git directory.",
            "invalid_path": "Choose an existing file or directory without links or excluded folders.",
            "posix_required": "Run the CLI on Linux or macOS, or use the Docker image.",
        }.get(str(exc), "")
        print(f"koda: {exc} {hint}".rstrip(), file=sys.stderr)
    except ValidationError:
        print("koda: invalid input. Check path, task length and standard.", file=sys.stderr)
    except (OSError, UnicodeError):
        print("koda: cannot read input or write the report. Use a separate, writable regular file.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
