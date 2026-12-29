"""Check release tags and set the distribution version in an isolated build checkout."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

PROJECT = Path("pyproject.toml")


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def check_post_release(base: str, current: dict) -> None:
    tag = f"refs/tags/v{base}^{{commit}}"
    git("merge-base", "--is-ancestor", tag, "HEAD")
    git("diff", "--quiet", tag, "HEAD", "--", "src", "MANIFEST.in", "setup.cfg", "setup.py",
        "requirements-linux-amd64-py312.lock", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt")
    previous = tomllib.loads(git("show", f"{tag}:pyproject.toml"))
    for metadata in (previous, current):
        for field in ("readme", "urls", "description"):
            metadata["project"].pop(field, None)
    if previous != current:
        raise SystemExit("A documentation post-release cannot change package settings")


def main() -> None:
    source = PROJECT.read_text(encoding="utf-8")
    metadata = tomllib.loads(source)
    base = metadata["project"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", base):
        raise SystemExit("Expected a stable major.minor.patch version")

    if sys.argv[1:] == ["--prepare"]:
        version = os.environ["RELEASE_VERSION"]
        if version == base:
            return
        if not re.fullmatch(re.escape(base) + r"\.post[1-9][0-9]*", version):
            raise SystemExit("Invalid post-release version")
        updated = source.replace(f'version = "{base}"', f'version = "{version}"', 1)
        metadata["project"]["version"] = version
        if tomllib.loads(updated) != metadata:
            raise SystemExit("Could not set the distribution version")
        PROJECT.write_text(updated, encoding="utf-8")
        return

    post = os.environ.get("PYPI_POST", "")
    if post and not re.fullmatch(r"[1-9][0-9]*", post):
        raise SystemExit("Expected a positive post-release number")
    version = f"{base}.post{post}" if post else base
    commit = git("rev-parse", "--verify", f"refs/tags/v{version}^{{commit}}")
    if commit != os.environ["GITHUB_SHA"] or commit != git("rev-parse", "HEAD"):
        raise SystemExit("The version tag must match this main commit")
    if post:
        check_post_release(base, metadata)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        print(f"version={version}", file=out)


if __name__ == "__main__":
    main()
