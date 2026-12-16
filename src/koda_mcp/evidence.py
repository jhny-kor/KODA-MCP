"""Describe facts the bundled checks already observed in submitted files."""
from __future__ import annotations

from typing import Literal, TypedDict

EvidenceStatus = Literal["observed", "unavailable"]
EvidenceRole = Literal["finding_location", "matched_setting", "dependency_manifest", "lockfile_not_in_snapshot"]


class EvidenceStepPayload(TypedDict):
    role: EvidenceRole
    path: str
    line: int | None
    redacted_snippet: str | None


def evidence_fields(
    rule_id: str,
    verification_status: str,
    path: str,
    line: int | None,
    redacted_snippet: str | None,
) -> tuple[EvidenceStatus, list[EvidenceStepPayload]]:
    """Use the already checked path, line and masked snippet; infer no flow.

    A trace is limited to the fact(s) the rule checked. In particular, an
    absent lockfile is only absent from the submitted scan tree. Its step is
    anchored to the manifest, not to an invented file or line.
    """
    if verification_status == "unverified":
        return "unavailable", []
    if line is not None and redacted_snippet is not None:
        role: EvidenceRole = "finding_location"
        if verification_status == "confirmed" and rule_id == "config.debug-enabled":
            role = "matched_setting"
        return "observed", [{"role": role, "path": path, "line": line, "redacted_snippet": redacted_snippet}]
    if (verification_status == "confirmed" and rule_id == "dependency.node-missing-lockfile"
            and line is None and path.rsplit("/", 1)[-1] == "package.json"):
        return "observed", [
            {"role": "dependency_manifest", "path": path, "line": None, "redacted_snippet": None},
            {"role": "lockfile_not_in_snapshot", "path": path, "line": None, "redacted_snippet": None},
        ]
    return "unavailable", []
