from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, TargetConfig
from .common import gate_text, is_text_candidate, may_contain, read_text_lines, required_literals


PLACEHOLDER_RE = re.compile(
    r"^(changeme|change-me|example|sample|dummy|fake|placeholder|test|todo|none|null|"
    r"your[_-]?(key|token|secret|password)|x{4,}|0{8,})$",
    re.IGNORECASE,
)
SAFE_SECRET_REFERENCE_RE = re.compile(
    r"(?i)\b(os\.getenv|os\.environ|process\.env|getenv|config\.get|settings\.|"
    r"decouple\.config|argparse|args\.|argv\.|required\s*=\s*true)\b"
)


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    secret_group: int = 0
    recommendation: str = "Move the secret into a local secret store or environment variable and rotate it if it was real."
    # None: every text file. Otherwise file kinds from _file_kind (suffix, ".env" or "dockerfile").
    file_kinds: frozenset[str] | None = None
    # Also reject values that reference something else ($VAR, ${...}, %VAR%, ENV_NAME).
    strict_value: bool = False


# Secret-like names for the extended assignment rules below. Longer forms first.
_SECRET_NAME = (
    r"(?:password|passwd|pwd|secret[_-]?key|client[_-]?secret|secret|api[_-]?key|"
    r"access[_-]?token|auth[_-]?token|private[_-]?key|token)"
)
# DB_PASSWORD, spring.datasource.password, $env:API_KEY, dbPassword (lowercase prefix + capital).
_PREFIXED_NAME = (
    r"[$@]?(?:\$env:)?(?:self\.|this\.)?['\"]?"
    # Segment and separator classes must not overlap, or the repeat backtracks exponentially.
    r"(?:(?:[A-Za-z0-9$]+[._-]+)+|(?-i:[a-z][a-z0-9]*)(?=(?-i:[A-Z])))?" + _SECRET_NAME + r"['\"]?"
)
# export/ENV/set (shell, Dockerfile, batch) and declarations (const, String, private static final ...).
_DECLARATION = (
    r"(?:(?:export|readonly|local|declare(?:\s+-\w+)*|set|env|arg|const|let|var|val|final|static|"
    r"private|public|protected|internal|string|str)\s+)*"
)
# Unquoted values are literals only in configuration and script files.
_UNQUOTED_VALUE_KINDS = frozenset(
    {".properties", ".env", ".ini", ".conf", ".cfg", ".toml", ".yaml", ".yml", ".sh", ".bash", ".zsh", "dockerfile"}
)


SECRET_RULES = (
    SecretRule(
        "secret.private-key",
        "Private key material",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    SecretRule(
        "secret.aws-access-key",
        "AWS access key ID",
        "high",
        re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}\b"),
    ),
    SecretRule(
        "secret.github-token",
        "GitHub token",
        "high",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b"),
    ),
    SecretRule(
        "secret.openai-key",
        "OpenAI API key",
        "high",
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    ),
    SecretRule(
        "secret.slack-token",
        "Slack token",
        "high",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    SecretRule(
        "secret.generic-assignment",
        "Hard-coded secret-like assignment",
        "medium",
        re.compile(
            r"(?i)^\s*(?:self\.)?['\"]?(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
            r"auth[_-]?token|client[_-]?secret|private[_-]?key)['\"]?\s*[:=]\s*['\"]?([^'\"\s#;,]{8,})"
        ),
        secret_group=2,
    ),
    # The rule above only knows a bare name at line start; these cover prefixed names,
    # declarations and SQL/PowerShell literals under the same rule ID and mappings.
    SecretRule(
        "secret.generic-assignment",
        "Hard-coded secret-like assignment",
        "medium",
        re.compile(r"(?i)^\s*" + _DECLARATION + _PREFIXED_NAME + r"\s*(?::=|[:=])\s*(['\"])([^'\"\s]{8,})\1"),
        secret_group=2,
        strict_value=True,
    ),
    SecretRule(
        "secret.generic-assignment",
        "Hard-coded secret-like assignment",
        "medium",
        re.compile(r"(?i)^\s*" + _DECLARATION + _PREFIXED_NAME + r"\s*[:=]\s*([^'\"\s#;,]{8,})"),
        secret_group=1,
        file_kinds=_UNQUOTED_VALUE_KINDS,
        strict_value=True,
    ),
    SecretRule(
        "secret.generic-assignment",
        "Hard-coded secret-like assignment",
        "medium",
        re.compile(r"(?i)\bdefine\s*\(\s*['\"]\w*" + _SECRET_NAME + r"['\"]\s*,\s*(['\"])([^'\"\s]{8,})\1"),
        secret_group=2,
        file_kinds=frozenset({".php"}),
        strict_value=True,
    ),
    SecretRule(
        "secret.generic-assignment",
        "Hard-coded secret-like assignment",
        "medium",
        re.compile(
            r"(?i)\b(?:IDENTIFIED\s+BY|PASSWORD\s*=?)\s*N?(['\"])([^'\"\s]{8,})\1"
        ),
        secret_group=2,
        file_kinds=frozenset({".sql"}),
        strict_value=True,
    ),
    SecretRule(
        "secret.generic-assignment",
        "Hard-coded secret-like assignment",
        "medium",
        re.compile(r"(?i)\bConvertTo-SecureString\s+(?:-String\s+)?(['\"])([^'\"]{8,})\1\s+-AsPlainText"),
        secret_group=2,
        file_kinds=frozenset({".ps1", ".psm1"}),
        strict_value=True,
    ),
    SecretRule(
        # SW49 S-13: credential-like assignments left inside comments. The
        # generic-assignment rule is anchored to line starts, so commented-out
        # credentials need their own comment-aware pattern. Evidence is redacted
        # by the shared _redact_line path like every other secret rule.
        "secret.sensitive-comment",
        "Sensitive data in a comment",
        "medium",
        re.compile(
            r"(?i)^\s*(?:#|//|/\*|\*|<!--|;)\s*.*?\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
            r"auth[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*['\"]?([^'\"\s#;,]{8,})"
        ),
        secret_group=2,
        recommendation="Remove credentials from comments and rotate the value if it was ever real.",
    ),
)


# A rule whose required literals appear nowhere in the file is skipped for the whole file.
_RULE_LITERALS = {rule.pattern: required_literals(rule.pattern) for rule in SECRET_RULES}


def check_file(path: Path, target: TargetConfig) -> list[Finding]:
    if not is_text_candidate(path):
        return []

    lines = read_text_lines(path, target.max_file_size_bytes)
    if lines is None:
        return []

    findings: list[Finding] = []
    kind = _file_kind(path)
    folded = gate_text(lines)
    rules = [
        rule
        for rule in SECRET_RULES
        if (rule.file_kinds is None or kind in rule.file_kinds) and may_contain(_RULE_LITERALS[rule.pattern], folded)
    ]
    for line_number, line in enumerate(lines, start=1):
        reported: set[str] = set()
        for rule in rules:
            for match in rule.pattern.finditer(line):
                secret_value = match.group(rule.secret_group)
                # The generic variants overlap; one finding per line. Provider rules report every key.
                if rule.rule_id == "secret.generic-assignment" and rule.rule_id in reported:
                    continue
                if rule.rule_id in ("secret.generic-assignment", "secret.sensitive-comment") and _looks_like_secret_reference(line, secret_value):
                    continue
                if rule.strict_value and _looks_like_value_reference(secret_value):
                    continue
                if _looks_like_placeholder(secret_value):
                    continue
                reported.add(rule.rule_id)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category="secrets",
                        severity=rule.severity,
                        title=rule.title,
                        path=path,
                        line=line_number,
                        evidence=_redact_line(line.strip(), secret_value),
                        description="A secret-like value appears in a local project file.",
                        recommendation=rule.recommendation,
                        verification_status=(
                            "needs_review"
                            if rule.rule_id in ("secret.generic-assignment", "secret.sensitive-comment")
                            else "confirmed"
                        ),
                        verification_note=(
                            "비밀값 형태의 휴리스틱 탐지입니다. 실제 자격증명인지 저장소와 사용 문맥을 확인해야 합니다."
                            if rule.rule_id in ("secret.generic-assignment", "secret.sensitive-comment")
                            else "비밀 제공자 고유 형식 또는 개인 키 본문을 확인했습니다."
                        ),
                    )
                )
    return findings


def _file_kind(path: Path) -> str:
    name = path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    if name == ".env" or name.startswith(".env."):
        return ".env"
    return path.suffix.lower()


_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")


def _looks_like_value_reference(value: str) -> bool:
    """$VAR, ${VAR}, %VAR%, {{ var }}, <placeholder>, #{expr} or an ENV_NAME, not a literal."""
    return (
        value.startswith(("$", "%", "{{", "<", "#{", "@"))
        or "(" in value
        or bool(_ENV_NAME_RE.match(value))
        or bool(_KEY_NAME_VALUE_RE.match(value))
    )


# ACCESS_TOKEN = "access_token", csrfToken = "X-CSRF-TOKEN": a parameter, header or storage key name.
_KEY_NAME_VALUE_RE = re.compile(r"(?i)^(?=[a-z_.-]*(?:password|passwd|pwd|secret|token|key))[a-z][a-z_.-]*$")


def _looks_like_placeholder(value: str) -> bool:
    cleaned = value.strip().strip("'\"").strip()
    if not cleaned:
        return True
    if PLACEHOLDER_RE.match(cleaned):
        return True
    lowered = cleaned.lower()
    return lowered.startswith(("example_", "sample_", "dummy_", "fake_"))


def _looks_like_secret_reference(line: str, value: str) -> bool:
    if SAFE_SECRET_REFERENCE_RE.search(line):
        return True
    stripped = value.strip().strip("'\"")
    lowered = stripped.lower()
    if "(" in stripped or ")" in stripped:
        return True
    return lowered.startswith(("os.", "process.", "config.", "settings.", "self.", "args.", "argv."))


def _redact_line(line: str, secret_value: str) -> str:
    return line.replace(secret_value, _redact_value(secret_value))


def _redact_value(value: str) -> str:
    if len(value) <= 8:
        return "<redacted>"
    return f"{value[:4]}...{value[-4:]} ({len(value)} chars)"
