from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path
try:  # Private parser API (Python 3.11+); without it every rule simply runs ungated.
    from re import _constants as _sre, _parser as _sre_parser
except ImportError:  # pragma: no cover
    _sre = _sre_parser = None  # type: ignore[assignment]


TEXT_EXTENSIONS = {
    ".bash",
    ".c",
    ".cc",
    ".cfg",
    ".cs",
    ".conf",
    ".config",
    ".cpp",
    ".css",
    ".cxx",
    ".env",
    ".go",
    ".h",
    ".hpp",
    ".htm",
    ".html",
    ".hcl",
    ".ini",
    ".java",
    ".jsp",
    ".js",
    ".cjs",
    ".json",
    ".jsx",
    ".key",
    ".kt",
    ".m",
    ".md",
    ".mjs",
    ".php",
    ".pem",
    ".plist",
    ".ps1",
    ".psm1",
    ".properties",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".sql",
    ".svelte",
    ".swift",
    ".toml",
    ".tf",
    ".tfvars",
    ".ts",
    ".tsx",
    ".txt",
    ".vue",
    ".xml",
    ".yaml",
    ".yml",
    ".zsh",
}

TEXT_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".gitignore",
    ".htaccess",
    ".npmrc",
    "Dockerfile",
    "dockerfile",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "Makefile",
    "requirements.txt",
}


def is_text_candidate(path: Path) -> bool:
    if path.name in TEXT_FILENAMES:
        return True
    if path.name.startswith(".env."):
        return True
    return path.suffix.lower() in TEXT_EXTENSIONS


def read_text_lines(path: Path, max_size: int) -> list[str] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    if stat.st_size > max_size:
        return None
    return _read_text_lines_cached(str(path), max_size, stat.st_mtime_ns, stat.st_size)


def clear_read_text_cache() -> None:
    _read_text_lines_cached.cache_clear()


@lru_cache(maxsize=4096)
def _read_text_lines_cached(path_value: str, max_size: int, mtime_ns: int, size: int) -> list[str] | None:
    del mtime_ns
    try:
        if size > max_size:
            return None
        with Path(path_value).open("rb") as handle:
            data = handle.read()
    except OSError:
        return None

    if b"\x00" in data[:4096]:
        return None

    text = data.decode("utf-8", errors="replace")
    return text.splitlines()


def find_line_containing(lines: list[str], needle: str) -> int | None:
    for index, line in enumerate(lines, start=1):
        if needle in line:
            return index
    return None


def normalized_relpath(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = path
    return str(rel).replace(os.sep, "/")


# re.IGNORECASE also matches U+0130 and U+0131 to "i", which casefold() does not.
_FOLD_DOTTED_I = str.maketrans({"\u0130": "i", "\u0131": "i"})


@lru_cache(maxsize=1024)
def required_literals(pattern: re.Pattern[str]) -> frozenset[str] | None:
    """Casefolded strings one of which every match must contain, or None if none is implied.

    Derived from the parsed pattern: a literal run, or a group, branch or repeat (min >= 1)
    whose every alternative requires one. Lookarounds and classes imply nothing.
    """

    def sequence(items: object) -> set[str] | None:
        best: set[str] | None = None
        run = ""

        def consider(candidate: set[str] | None) -> None:
            nonlocal best
            if candidate and (best is None or min(map(len, candidate)) > min(map(len, best))):
                best = candidate

        for op, value in items:  # type: ignore[attr-defined]
            if op is _sre.LITERAL:
                run += chr(value)
                continue
            consider({run.translate(_FOLD_DOTTED_I).casefold()} if run else None)
            run = ""
            if op is _sre.SUBPATTERN:
                consider(sequence(value[3]))
            elif op is _sre.ATOMIC_GROUP:
                consider(sequence(value))
            elif op is _sre.BRANCH:
                alternatives = [sequence(branch) for branch in value[1]]
                consider(None if any(item is None for item in alternatives) else set().union(*alternatives))
            elif op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT, _sre.POSSESSIVE_REPEAT) and value[0] >= 1:
                consider(sequence(value[2]))
        consider({run.translate(_FOLD_DOTTED_I).casefold()} if run else None)
        return best

    if _sre_parser is None:
        return None
    found = sequence(_sre_parser.parse(pattern.pattern, pattern.flags))
    return frozenset(found) if found else None





def gate_text(lines: list[str]) -> str:
    """The file folded for required_literals checks."""
    return "\n".join(lines).translate(_FOLD_DOTTED_I).casefold()


def may_contain(literals: frozenset[str] | None, text: str) -> bool:
    return literals is None or any(literal in text for literal in literals)


def may_match(pattern: re.Pattern[str], folded: str) -> bool:
    """False only when the pattern cannot match anywhere in the text that gate_text folded."""
    return may_contain(required_literals(pattern), folded)
