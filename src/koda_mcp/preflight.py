"""Describe which submitted file metadata fits the scan request contract."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from koda_core.checks import code_patterns, common, dependencies

from .contracts import StandardId, UnevaluatedFile
from .scan_service import (
    _FORBIDDEN_EXTENSIONS,
    MAX_ANALYZED_LINE_BYTES,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_REQUEST_BYTES,
    _InvalidFileSet,
    _normalize_path,
)

PreflightError = Literal[
    "empty_files", "too_many_files", "duplicate_path", "invalid_path",
    "unsupported_file_type", "file_too_large", "request_too_large",
]


class PreflightFile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    path: str
    size_bytes: int | None = Field(default=None, ge=0, description="Declared UTF-8 content bytes, when known")


class PreflightRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    files: list[PreflightFile]
    context_files: list[PreflightFile] = Field(default_factory=list)
    standard: StandardId = "sw-dev-security-49"


class PreflightLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_files: int = MAX_FILES
    max_file_bytes: int = MAX_FILE_BYTES
    max_request_bytes: int = MAX_REQUEST_BYTES
    max_analyzed_line_bytes: int = MAX_ANALYZED_LINE_BYTES


class ContextSuggestion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: Literal["node_lockfile_not_provided"] = "node_lockfile_not_provided"
    path: str
    candidate_context_paths: list[str]
    message: str = (
        "제출 목록에 같은 디렉터리의 잠금 파일이 없습니다. 프로젝트에 잠금 파일이 있다면 "
        "사용 중인 텍스트 잠금 파일을 context_files로 첨부하세요."
    )


class PreflightResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["koda-preflight-1"] = "koda-preflight-1"
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    preflight_status: Literal["ready", "rejected"]
    coverage_status: Literal["not_evaluated"] = "not_evaluated"
    selected_standard: StandardId
    received_file_count: int
    received_context_file_count: int
    declared_total_bytes: int = Field(default=0, description="Sum of supplied sizes; unknown sizes are excluded")
    unknown_size_count: int = 0
    limits: PreflightLimits = Field(default_factory=PreflightLimits)
    error_code: PreflightError | None = None
    files: list[PreflightFile] = Field(default_factory=list)
    context_files: list[PreflightFile] = Field(default_factory=list)
    anticipated_unevaluated_files: list[UnevaluatedFile] = Field(default_factory=list)
    context_suggestions: list[ContextSuggestion] = Field(default_factory=list)
    coverage_gaps: list[str] = Field(default_factory=lambda: [
        "metadata_only",
        "file_contents_not_evaluated",
        "actual_file_sizes_not_evaluated",
        "line_lengths_not_evaluated",
        "project_context_not_evaluated",
    ])


def _anticipated_unevaluated(path: Path) -> list[UnevaluatedFile]:
    if not common.is_text_candidate(path):
        # Filename-specific dependency/configuration checks can still run.
        return [
            UnevaluatedFile(path=path.as_posix(), scope=scope, reason="unsupported_text_file_type")
            for scope in ("code", "secrets", "configuration_text")
        ]
    if path.suffix.lower() not in code_patterns.CODE_EXTENSIONS and path.name not in code_patterns.CODE_FILENAMES:
        return [UnevaluatedFile(path=path.as_posix(), scope="code", reason="unsupported_code_file_type")]
    return []


def _lockfile_suggestion(path: Path, provided_paths: set[str]) -> ContextSuggestion | None:
    if path.name != "package.json":
        return None
    siblings = [(path.parent / name).as_posix() for name in sorted(dependencies.LOCKFILES)]
    if any(sibling in provided_paths for sibling in siblings):
        return None
    # The old Bun lockfile is recognized by the engine but is binary, so do not
    # ask the caller to upload it as a text context file.
    return ContextSuggestion(
        path=path.as_posix(),
        candidate_context_paths=[sibling for sibling in siblings if not sibling.endswith(".lockb")],
    )


def preflight(request: PreflightRequest) -> PreflightResponse:
    """Validate supplied metadata and preview path-based scope without scanning."""
    response = PreflightResponse(
        preflight_status="rejected",
        selected_standard=request.standard,
        received_file_count=len(request.files),
        received_context_file_count=len(request.context_files),
    )
    if not request.files:
        response.error_code = "empty_files"
        return response
    if len(request.files) + len(request.context_files) > MAX_FILES:
        response.error_code = "too_many_files"
        return response

    requested = [*request.files, *request.context_files]
    response.declared_total_bytes = sum(item.size_bytes for item in requested if item.size_bytes is not None)
    response.unknown_size_count = sum(item.size_bytes is None for item in requested)
    normalized: list[PreflightFile] = []
    seen: set[str] = set()
    declared_bytes = 0
    for item in requested:
        try:
            path = _normalize_path(item.path)
        except (_InvalidFileSet, UnicodeEncodeError):
            response.error_code = "invalid_path"
            return response
        if path in seen:
            response.error_code = "duplicate_path"
            return response
        seen.add(path)
        if Path(path).suffix.lower() in _FORBIDDEN_EXTENSIONS:
            response.error_code = "unsupported_file_type"
            return response
        if item.size_bytes is not None:
            if item.size_bytes > MAX_FILE_BYTES:
                response.error_code = "file_too_large"
                return response
            declared_bytes += item.size_bytes
            if declared_bytes > MAX_REQUEST_BYTES:
                response.error_code = "request_too_large"
                return response
        normalized.append(PreflightFile(path=path, size_bytes=item.size_bytes))

    response.preflight_status = "ready"
    response.files = normalized[:len(request.files)]
    response.context_files = normalized[len(request.files):]
    for item in response.files:
        file_path = Path(item.path)
        response.anticipated_unevaluated_files.extend(_anticipated_unevaluated(file_path))
        suggestion = _lockfile_suggestion(file_path, seen)
        if suggestion is not None:
            response.context_suggestions.append(suggestion)
    return response
