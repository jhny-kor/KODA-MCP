# KODA MCP Security Reference Contract (0.4.0)

## Purpose and surface

KODA performs advisory static checks on supplied files. This contract describes runtime `0.4.0`. The PyPI distribution `0.4.0.post1` reports `0.4.0` from both entry points. The GitHub release and Action use `v0.4.0`. The public Docker image and Linux amd64 offline bundle use `0.4.0`. The tag `v0.4.0.post1` identifies the source commit for the PyPI build.

| Entry point | Inputs | Tools or outputs |
| --- | --- | --- |
| `koda-mcp-security` over stdio | Text and metadata from the client | Five common MCP tools, no listening port |
| `koda-mcp-security --root PROJECT` | Also a relative target under the operator's project | Five common tools plus `koda_scan_local` |
| Authenticated Streamable HTTP at `/mcp` | Text, metadata and the authenticated user's own Open WebUI upload | Five common tools plus `koda_scan_uploaded_archive` |
| `koda` CLI and GitHub Action | Local files, explicitly named archives and Git checkouts | Terminal output, summary or report files |

Only the HTTP service looks up Open WebUI identities or uploads. It accepts no host filesystem root. The public Docker image starts stdio by default. The offline Docker image serves HTTP. See the [quick start](README.md), [Korean guide](README.ko.md) and [Action reference](docs/PUBLISHING.md).

## HTTP tools and inputs

The first five tools also work over stdio. All tools default to `standard="sw-dev-security-49"` and reject unknown argument names. Tools with a `detail` option default to `full`.

| Tool | Input | Output |
| --- | --- | --- |
| `koda_get_security_guidance` | `task_summary` (1–2,000 UTF-8 bytes), `language` (`ko` by default or `en`) | Up to eight guidance items from the supported guidance rules, with recommendations and mappings |
| `koda_preflight` | `files` and optional `context_files` containing `path` and optional `size_bytes` | Metadata validation, expected exclusions and suggested reference files. No file reads or content evaluation |
| `koda_scan_changed_files` | `files`, optional `context_files`, `detail` of `full` or `summary` | Detailed scan or compact counts and next action |
| `koda_compare_changed_files` | Two snapshots, optional references, path mappings and timeouts, `detail` of `full` or `summary` | Fresh scans, comparison and coverage, or a compact comparison |
| `koda_generate_security_report` | Comparison inputs, `format` of `markdown` (default) or `html`, `detail` of `full`, `summary` or `report` | Fresh comparison and report bodies, or a summary without rendering |
| `koda_scan_uploaded_archive` | Optional `file_id`, `file_name`, `path_prefix`, `detail` of `full` or `summary`, `max_findings` (0–200, default 50), `total_timeout_seconds` (10–140, default 120) | Bounded batch scan of an Open WebUI upload |

### Supplied text and comparisons

- Each file is `{path, content}` with a safe relative path and complete UTF-8 text without NUL. Each snapshot has at least one target and at most 20 files including references. Each file is limited to 512 KiB. The content limit is 5 MiB across all files in a scan or both versions in a comparison or report. HTTP separately limits the serialized request body to 8 MiB.
- Repeated normalized paths in one snapshot are invalid. Reference files support sibling checks and receive no independent scan. Preflight uses declared metadata only. `preflight_status=ready` still has `coverage_status=not_evaluated`.
- Comparisons take `before_files` and `after_files`, optional `before_context_files` and `after_context_files`, and up to 20 explicit one-to-one `path_mappings` using `before_path` and `after_path`. Mappings must refer to submitted targets. Supply complete versions, including unchanged lines.
- `queue_timeout_seconds` defaults to 2 (0–10). `total_timeout_seconds` defaults to 120 (positive, at most 120). Validation and waiting count against the comparison budget. The two scans run sequentially in one slot for up to 60 seconds each. A failed first scan or exhausted budget prevents the second scan. Cleanup and rendering may finish later.
- A single scan waits up to 2 seconds. At most four requests may wait. `KODA_MCP_MAX_CONCURRENT_SCANS` allows 1–4 slots, default 1. The offline installer sets two slots and two CPUs if the Docker daemon reports at least two CPUs, otherwise one of each.

### Open WebUI uploads

The server first checks for a static KODA Bearer token. The upload tool requires a verified Open WebUI session or personal API key and an allowed role. A static service token receives `user_credential_required`. Configure the trusted Open WebUI backend in `openwebui_api_keys.url` and restart KODA. When deploying the HTTPS proxy, the bundled `patch.sh` accepts `--openwebui-url` alongside the proxy parameters. The `--origin` option on `install.sh` sets the browser origin. See the [deployment guide](deploy/README-airgap.ko.md#34-open-webui-사용자-인증).

Open WebUI passes tool arguments to the MCP server. A chat attachment is not automatically part of those arguments. Check attachment processing and model visibility in the deployed client. [Open WebUI MCP documentation](https://docs.openwebui.com/features/tools/mcp/#what-an-mcp-tool-receives)

Prefer the exact attachment `file_id`. This takes precedence over `file_name`. Without an ID, KODA searches by the supplied name pattern or by `*.zip`, `*.tar.gz`, `*.tgz` and `*.tar`. It requests up to five pages of 1,000 entries per pattern and chooses the newest matching upload owned by the caller among the returned entries. This can select an upload from another chat. Even administrators can only scan their own uploads. KODA requests content with the caller's credential. `path_prefix` restricts the selection inside the archive. An explicitly selected supported text upload can also be scanned as `archive.format=single_file`.

One archive scan runs at a time per service process. A concurrent archive request receives `busy`. A separate reader attempts a 448 MiB address-space limit and processes the archive in memory. Only validated batches go to workers through private temporary files. Each batch waits up to 30 seconds for a normal slot. Other requests can run between batches.

### Local access and Git

`--root` must resolve to an existing project directory other than the user's home or the filesystem root. The client cannot change it. `koda_scan_local` accepts `target` (default `.`), `git_diff` (default `false`), `standard` and `max_findings` (1–200, default 50). Set `git_diff=true` only with `target="."` for current changes against HEAD. This tool returns a batch result, without before/after comparison or an upload lookup.

Directory scans may read Git-ignored files. They skip symbolic links, multiply linked regular files, excluded dependency and build directories, and unsupported input. Select a ZIP, TAR, TAR.GZ or TGZ file explicitly to inspect its contents. Local file access requires a POSIX environment such as macOS or Linux. Use a trusted checkout with its own `.git` directory for Git mode. Linked worktrees with a `.git` file are unsupported.

Git mode compares raw bytes at the local base revision with the working tree, including non-ignored untracked files. It includes staged edits as they appear in the working tree. It skips sparse paths, runs no project filters and does not fetch missing revisions. `koda scan . --git-diff [BASE]` checks current changed files. `koda compare --base BASE` checks both sides. Both default to HEAD. A Git comparison can identify findings in a newly added file as `new`. Deletions do not establish a fix.

### Batch limits and coverage

- Archive input defaults to 64 MiB. `KODA_MCP_MAX_ARCHIVE_MB` accepts integers from 1 to 128. ZIP central directories are limited to 32 MiB. The reader budgets 1 GiB of decompressed data, counting skipped TAR member sizes too.
- Batch scans have limits of 100,000 entries, 20,000 selected files per side and 512 KiB per file. Local scans share a 120-second budget across the operation. Local Git enumeration also bounds individual listing outputs to 32 MiB. Batches close at 50 files or after reaching 5 MiB of text.
- `files_skipped` counts reasons including unsafe paths, exclusions, unsupported types and oversized files. Some binary key files can receive filename-only checks. Review `coverage_gaps`, `batches_failed` and `unevaluated_file_count`. At most 100 unevaluated records are returned.
- Oversized or unreadable archives can be rejected before scanning. Time or file limits, failed batches or a reader failure after processing started can give `execution_status=partial`. An empty evaluation has `coverage_status=not_evaluated`.
- `findings_total`, `severity_counts` and `rule_counts` aggregate successful batches. `findings_total_is_lower_bound=true` means at least one batch truncated its own results. `findings_truncated=true` means the returned detail list is shorter than the counted total. These flags are independent. Upload `detail=summary` and `max_findings=0` return an empty findings list while keeping counts and bounded file metadata. This schema has no `details_omitted` flag.

## CLI and GitHub Action

`koda preflight` and `koda guidance` support text and JSON. `koda scan` and `koda compare` also support standalone HTML, Markdown and SARIF 2.1.0. The CLI writes to stdout by default. Use `--output FILE` and optionally `--markdown-output OTHER_FILE` for two artifacts from the same scan. JSON can contain masked snippets. The other CLI formats omit source snippets. SARIF includes only current returned findings. CLI HTML is one file. The MCP HTML report consists of two linked files.

Use `--max-findings` to return 1–200 detailed findings per snapshot (default 50). `--fail-on` defaults to `never` and accepts `info`, `low`, `medium`, `high` or `critical`. The threshold examines current findings including persistent ones and excludes `unverified` entries.

| Exit | Meaning |
| --- | --- |
| 0 | Advisory completion, including no changes. A comparison flagged `outside_review_scope` also returns 0 by default and reports no coverage. |
| 1 | A current finding reaches the selected threshold. |
| 2 | Invalid input, output or evaluation error. An explicit threshold also fails a comparison entirely outside review scope or a partial current scan that has no threshold match. |

The Action compares the PR checkout with the base SHA by default. An empty `base` selects a directory scan. It appends a Markdown job summary and returns `report-path`. Artifact retention and GitHub code scanning uploads require separate workflow steps.

## Required behavior

1. Preserve the shared KODA engine's detections when applying standard selection, masking and output limits. Supported selectors are `sw-dev-security-49`, `cwe-top-25-2025`, `owasp-top-10-2025`, `owasp-asvs-5`, `owasp-proactive-controls`, `sw-dev-security-7-types`, `kisa-secure-coding-guide` and `all`.
2. A single standard filters out unmapped rules. Return up to five mapped criteria for each retained finding, prioritizing the selected standard. Set `criteria_truncated=true` for omitted mappings. `all` disables the standard filter and includes all supported mappings for each retained finding. Input and output limits still apply. Use `direct_control` for direct mappings and `related_category` for contextual links. Preserve control IDs, titles and source references in detailed results. Mappings cannot certify compliance.
3. Return line-level findings separately with `start_line`, `end_line`, `redacted_snippet`, `reason`, recommendation and criteria. File-level findings may have no line or snippet. Replace recognized secrets with `<redacted>` and never reconstruct masked values. Do not echo complete input files. Treat filenames, snippets and reports as sensitive, untrusted data. A model client can forward them to its provider.
4. A line over 2,000 UTF-8 bytes excludes the target file from checks and produces `line_length_limit`. A worker returns up to 200 findings in a result limited to 2 MiB. Inspect execution and coverage statuses, skipped scopes and truncation even when no findings are displayed.
5. Compare corresponding paths, rule IDs and redacted evidence. Submitted text comparisons also use surrounding context when available. Ambiguous matches remain `needs_review`. The other change states are `new`, `persistent`, `moved`, `not_detected` and `incomparable`. Omission, deletion or `not_detected` never proves remediation.
6. `comparison_status=completed` means the available partial static observations were compared. `partial` preserves comparable scopes and lists gaps. `incomparable` requires explicit reasons. Failed, truncated or unevaluated checks cannot establish a fix.
7. Summaries of a single text scan or comparison set `details_omitted=true` and preserve status, counts, engine, standard, coverage, truncation and available performance data. A single scan summary has `findings_count=null` when unevaluated and includes `next_action`. Comparisons preserve validated snapshot manifests, including paths, hashes and byte counts. A summary omits per-finding evidence.
8. Generate reports from fresh scans. Escape untrusted content and keep rendered files usable offline. Within the response limits, `full` returns detailed comparison and body, `report` returns compact comparison and body, and `summary` returns a compact comparison with `report_status=omitted` and skips rendering. The compact comparison has its own `details_omitted` field.
9. Return Markdown as `report`. For HTML, save `report` as `report.html` and `report_detail` as `report-detail.html` in the same directory. The pair uses the KODA Linux renderer. The summary counts returned findings from the after scan. The detail file includes the comparison and scope. If the pair exceeds 8 MiB or the estimated MCP report payload exceeds 20 MiB minus 64 KiB of framing headroom, `report_status=too_large` omits the bodies. The comparison may also be reduced to a summary. No result IDs or server-side report files are retained.
10. Evidence steps record observed locations or missing references in the supplied scope. `confirmed` describes local evidence. It cannot establish exploitability or a complete cross-function data-flow trace.
11. A supporting MCP Apps host can render `ui://koda/results.html` for the text scan, comparison and report tools. The static resource uses no external assets or tool calls. Normal text and structured results remain available. Verify actual host rendering and downloads independently.
12. HTTP accepts `GET`, `POST` and `DELETE` at `/mcp` with the exact configured Host and Bearer authentication. The query string must be empty. When present, Origin must match an allowed HTTPS origin. Internal `GET /healthz` requires no authentication. The example HTTPS proxy excludes it.
13. Start isolated worker infrastructure before reading HTTP authentication settings. Remove temporary inputs after each scan. Preserve execution, timing and peak RSS metadata when available. Audit logs include a token identifier, aggregate counts, status and timing. For uploads they can also include file ID, SHA-256, byte count and scanned-file count. Keep raw tokens, paths and source out of audit logs.

## Deployment and acceptance

The Linux amd64 air-gap archive ships the application and proxy images, installer, patch tool, doctor, Compose files, operational guides, lock and wheel hashes, SBOMs, licenses and internal checksums. Verify the adjacent SHA-256 file and an independently approved digest before extraction. Operational tokens, token digests, TLS private keys and production settings stay outside the bundle.

The installer loads local images and checks that the server configuration is an ordinary file owned by UID 10001 with mode 0400. It mounts the configuration from an absolute path and keeps only runtime files in the installed release. It starts the KODA Compose project and probes health, authentication, the six HTTP tools and the offline app resource. The shared-token upload probe verifies refusal. Separately confirm user authentication, attachment retrieval, tool permissions and a real model request in the target Open WebUI.

The optional `--persist-openwebui` path adds a separate network override and recreates only the Open WebUI service when Compose metadata can be validated. A pending manual attachment requires operator follow-up. Preserve settings, model networks, volumes and user IDs. Follow the [offline installation guide](docs/AIRGAP-QUICKSTART.ko.md).

Keep the previous deployment available for recovery until the new installation passes validation and activation. Then clean up unreferenced older KODA images, managed releases and temporary recovery files. Preserve the current deployment and resources referenced by running or stopped containers. Never force image removal, prune global resources or delete volumes. Record cleanup results in `cleanup-result.json`. A cleanup error preserves the verified service. Image virtual sizes do not measure reclaimed disk space.

Validate contracts, comparison ambiguity, incomplete results, queues, report escaping, local path boundaries, Git and archive fixtures, installer failures, checksums, image architecture and UID, isolated networking and actual MCP calls. Target CA and FQDN checks, Open WebUI registration and model calls require separate environment-specific validation.

## Non-goals

- Formal certification, proof of remediation or complete project coverage.
- Runtime analysis, DAST, dependency CVE resolution, remote cloning or Git history crawling.
- External analysis APIs, a dependency update service or server-side source and report history.
- Installing Docker, Open WebUI or LLMs, or writing Open WebUI management database entries.
- Global Docker daemon changes, volume deletion or entire-stack replacement.
