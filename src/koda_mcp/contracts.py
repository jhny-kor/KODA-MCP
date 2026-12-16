from __future__ import annotations

from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    field_validator,
    model_validator,
)

StandardId = Literal[
    "all",
    "sw-dev-security-49",
    "cwe-top-25-2025",
    "owasp-top-10-2025",
    "owasp-asvs-5",
    "owasp-proactive-controls",
    "sw-dev-security-7-types",
    "kisa-secure-coding-guide",
]


def _utf8_size(value: str) -> int:
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("value must be valid UTF-8") from exc


class GuidanceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    task_summary: str = Field(min_length=1)
    language: Literal["ko", "en"] = "ko"
    standard: StandardId = "sw-dev-security-49"

    @field_validator("task_summary")
    @classmethod
    def validate_task_summary(cls, value: str) -> str:
        if "\x00" in value or _utf8_size(value) > 2000:
            raise ValueError("task_summary must be 1-2000 UTF-8 bytes without NUL")
        return value


class ChangedFile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    path: str
    content: str

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("content must not contain NUL")
        _utf8_size(value)
        return value


class ChangedFilesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    files: list[ChangedFile]
    context_files: list[ChangedFile] = Field(default_factory=list)
    standard: StandardId = "sw-dev-security-49"


class LocalizedLabels(BaseModel):
    model_config = ConfigDict(extra="forbid")

    en: str
    ko: str


class StandardLink(BaseModel):
    model_config = ConfigDict(extra="forbid")

    labels: LocalizedLabels
    url: str


class StandardReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    standard_id: str
    labels: LocalizedLabels
    issuer: LocalizedLabels
    published_on: str
    version: str
    references: list[StandardLink]


class StandardCriterion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    standard_id: str
    criterion_id: str = Field(description="Official control ID when direct, otherwise the exact related category ID")
    criterion_labels: LocalizedLabels
    mapping_kind: Literal["direct_control", "related_category"] = Field(
        description="direct_control is a detector-to-control mapping; related_category is contextual only"
    )
    category_id: str
    category_labels: LocalizedLabels
    control_id: str | None
    guide_id: str | None
    cwe_ids: list[str]
    support_level: Literal["partial", None]


class GuidanceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    title: str
    recommendation: str
    criteria: list[StandardCriterion] = Field(description="Mapped criteria ordered with direct controls first")
    criteria_truncated: bool = Field(description="True when lower-priority related mappings were omitted")


class GuidanceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["koda-advisory-1"] = "koda-advisory-1"
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    selected_standard: StandardId
    items: list[GuidanceItem]
    standard_references: list[StandardReference] = Field(description="Edition and primary-source metadata for criteria")
    mapping_notice: Literal["rule_mapping_not_formal_compliance"] = Field(
        default="rule_mapping_not_formal_compliance",
        description="Mappings support explanation and are not a formal violation or compliance decision",
    )
    coverage_notice: str = "static_guidance_not_project_review"


class EvidenceStep(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    role: Literal["finding_location", "matched_setting", "dependency_manifest", "lockfile_not_in_snapshot"]
    path: str
    line: int | None = Field(default=None, ge=1)
    redacted_snippet: str | None = Field(default=None, max_length=500)


class ScanFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    verification_status: Literal["confirmed", "needs_review", "unverified"] = Field(
        description="confirmed means local pattern/flow evidence, not proven exploitability; needs_review is a candidate; unverified is an evaluation gap",
    )
    title: str
    path: str
    line: int | None
    start_line: int | None
    end_line: int | None
    redacted_snippet: str | None = Field(
        max_length=500,
        description="Exact detected source line with known secret values replaced by <redacted>",
    )
    reason: str = Field(max_length=500, description="Redacted local verification rationale, or detector description when no specific rationale exists")
    recommendation: str
    criteria: list[StandardCriterion] = Field(description="Mapped criteria ordered with direct controls first")
    criteria_truncated: bool = Field(description="True when lower-priority related mappings were omitted")
    evidence_status: Literal["observed", "unavailable"] = "unavailable"
    evidence_trace: list[EvidenceStep] = Field(
        default_factory=list, max_length=2,
        description="Observed facts within the submitted snapshot; not a data-flow trace",
    )


class ScanEngine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mcp_server_version: str
    mcp_sdk_version: str
    koda_source_commit: str
    koda_source_tree_sha256: str


class UnevaluatedFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    scope: Literal["code", "secrets", "configuration_text", "all_checks"]
    reason: Literal["unsupported_code_file_type", "unsupported_text_file_type", "line_length_limit"]


class SnapshotFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    content_sha256: str
    size_bytes: int


class FilePerformance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    check_ms: dict[str, float]


class ScanPerformance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    phase_ms: dict[str, float]
    files: list[FilePerformance] = Field(default_factory=list)
    peak_rss_bytes: int | None = None


class ScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["koda-advisory-1"] = "koda-advisory-1"
    request_id: str
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    execution_status: Literal["completed", "rejected", "busy", "timed_out", "failed"]
    coverage_status: Literal["partial", "not_evaluated"]
    selected_standard: StandardId
    received_file_count: int
    findings_truncated: bool
    temporary_source_state: Literal["not_created", "deleted"]
    error_code: Literal[
        "empty_files",
        "too_many_files",
        "duplicate_path",
        "invalid_path",
        "unsupported_file_type",
        "file_too_large",
        "request_too_large",
        "busy",
        "scan_timeout",
        "scanner_error",
        "result_invalid",
        "comparison_aborted",
        "comparison_timeout",
        None,
    ]
    coverage_gaps: list[str]
    unevaluated_files: list[UnevaluatedFile] = Field(
        default_factory=list,
        description="Files with an unevaluated scope; code-only exclusions may still receive secret/configuration checks",
    )
    findings: list[ScanFinding]
    standard_references: list[StandardReference] = Field(description="Edition and primary-source metadata for criteria")
    mapping_notice: Literal["rule_mapping_not_formal_compliance"] = Field(
        default="rule_mapping_not_formal_compliance",
        description="Mappings support explanation and are not a formal violation or compliance decision",
    )
    engine: ScanEngine
    received_context_file_count: int = 0
    context_files: list[SnapshotFile] = Field(default_factory=list)
    performance: ScanPerformance | None = None


class PathMapping(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    before_path: str
    after_path: str


class ComparisonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    before_files: list[ChangedFile] = Field(min_length=1, max_length=20)
    after_files: list[ChangedFile] = Field(min_length=1, max_length=20)
    before_context_files: list[ChangedFile] = Field(default_factory=list, max_length=20)
    after_context_files: list[ChangedFile] = Field(default_factory=list, max_length=20)
    path_mappings: list[PathMapping] = Field(default_factory=list, max_length=20)
    queue_timeout_seconds: float = Field(default=2.0, ge=0, le=10)
    total_timeout_seconds: float = Field(default=120.0, gt=0, le=120)
    standard: StandardId = "sw-dev-security-49"

    @model_validator(mode="after")
    def validate_combined_size(self) -> ComparisonRequest:
        # Both snapshots share the existing request budget; each scan still
        # applies its own path, type and per-file limits before writing files.
        files = self.before_files + self.after_files + self.before_context_files + self.after_context_files
        if sum(_utf8_size(item.content) for item in files) > 5 * 1024 * 1024:
            raise ValueError("combined snapshots must not exceed 5 MiB")
        return self


ChangeStatus = Literal["new", "persistent", "moved", "not_detected", "needs_review", "incomparable"]


class FindingChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: ChangeStatus
    before: ScanFinding | None = None
    after: ScanFinding | None = None
    reason: str


class ComparisonResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["koda-comparison-1"] = "koda-comparison-1"
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    comparison_status: Literal["completed", "partial", "incomparable"]
    comparison_gaps: list[str]
    before: ScanResponse
    after: ScanResponse
    before_files: list[SnapshotFile] = Field(default_factory=list)
    after_files: list[SnapshotFile] = Field(default_factory=list)
    changes: list[FindingChange]
    counts: dict[ChangeStatus, int]
    performance_ms: dict[str, float] = Field(default_factory=dict)


class ScanSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    execution_status: str
    coverage_status: str
    selected_standard: StandardId
    received_file_count: int
    received_context_file_count: int
    findings_count: int
    severity_counts: dict[str, int]
    findings_truncated: bool
    temporary_source_state: str
    error_code: str | None
    coverage_gaps: list[str]
    unevaluated_files: list[UnevaluatedFile]
    context_files: list[SnapshotFile]
    engine: ScanEngine
    performance: ScanPerformance | None


class ComparisonSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["koda-comparison-summary-1"] = "koda-comparison-summary-1"
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    details_omitted: Literal[True] = True
    comparison_status: Literal["completed", "partial", "incomparable"]
    comparison_gaps: list[str]
    before: ScanSummary
    after: ScanSummary
    before_files: list[SnapshotFile]
    after_files: list[SnapshotFile]
    counts: dict[ChangeStatus, int]
    performance_ms: dict[str, float]


class ComparisonOutput(RootModel[ComparisonResponse | ComparisonSummary]):
    # A root object keeps MCP SDK union handling from adding a new "result"
    # envelope to the existing wire contract.
    model_config = ConfigDict(json_schema_extra={"type": "object"})


ReportFormat = Literal["markdown", "html"]
ComparisonDetail = Literal["full", "summary"]
ReportDetail = Literal["full", "summary", "report"]


class SecurityReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["koda-report-1"] = "koda-report-1"
    advisory_only: Literal[True] = True
    blocking: Literal[False] = False
    format: ReportFormat
    media_type: Literal["text/markdown", "text/html"]
    comparison: ComparisonResponse | ComparisonSummary
    report: str | None
    detail: ReportDetail = "full"
    report_detail: str | None = None
    report_status: Literal["ready", "omitted", "too_large"] = "ready"
    report_filename: str | None = None
    report_detail_filename: str | None = None
