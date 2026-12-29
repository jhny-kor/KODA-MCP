"""Local MCP transport. Filesystem access is an explicit process-start option."""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from . import __version__
from .scan_service import prepare_local_runtime
from .server import _build_mcp_server


def _project(value: str) -> Path:
    if os.name != "posix":
        raise argparse.ArgumentTypeError("use Docker or WSL for rooted access")
    try:
        root = Path(value).expanduser().resolve(strict=True)
        if value and root.is_dir() and root != root.parent and root != Path.home().resolve():
            return root
    except (OSError, RuntimeError, ValueError):
        pass
    raise argparse.ArgumentTypeError("choose an existing project directory, excluding home and filesystem root")


def main() -> None:
    parser = argparse.ArgumentParser(description="Start KODA over stdio for an MCP client. No HTTP listener.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--root", type=_project, metavar="PROJECT",
                        help="enable koda_scan_local under this trusted project only (default: supplied text only)")
    args = parser.parse_args()
    with prepare_local_runtime():
        _build_mcp_server(stdio=True, local_root=args.root).run(transport="stdio")


if __name__ == "__main__":
    main()
