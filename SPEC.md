# KODA MCP Security Reference Contract (0.4.0)

## Purpose and surface

The authenticated Open WebUI service exposes six tools over Streamable HTTP. It accepts complete text supplied by the caller and can retrieve the signed-in user's own attachment from the configured Open WebUI. It never accepts a server filesystem root. Authentication, private networking and startup order are unchanged.

The local stdio server exposes the five common tools. It has no HTTP listener, Open WebUI credential or upload tool. Only an operator-supplied `--root PROJECT` enables a sixth tool, `koda_scan_local`. This tool accepts a project-relative target, a boolean `git_diff` (HEAD against the working tree at the root), a standard and a maximum of 1–200 findings. It returns the same bounded batch result shape as archive scans. Inputs may include ignored files when scanning directories directly. Git mode includes tracked and non-ignored untracked files. Use trusted standalone checkouts with local Git metadata. Treat results and filenames as sensitive, untrusted data.

The `koda` CLI supports preflight, guidance, local scans, and Git comparisons. Reports are written only at the user's request. Its SARIF reflects current findings only. Action jobs consume the CLI and operate on local, checked-out data. See the [local guide](README.md) for limits and exit codes. An optional MCP App shows results in compatible clients.

## HTTP tools and inputs

| Tool | Input | Output |
| --- | --- | --- |
| `koda_get_security_guidance` | `task_summary`, `language="ko"`, `standard` | Advisory rules, recommendations and standards mappings |
| `koda_preflight` | Target and reference file paths, optional declared byte sizes, `standard` | Checks submission metadata before a scan, predicts scope exclusions, suggests relevant references, does not read or scan files |
| `koda_scan_changed_files` | `files[]`, optional `context_files[]`, `standard`, `detail=full\|summary` | Detailed partial scan or compact summary with status and next action |
| `koda_compare_changed_files` | `before_files[]`, `after_files[]`, optional snapshot context files, path mappings, queue/total timeouts, `standard`, `detail=full\|summary` | Fresh before/after scans and comparison, or compact summary |
| `koda_generate_security_report` | Comparison inputs, `format=markdown\|html`, `detail=full\|summary\|report` | Fresh comparison and rendered report, or summary without rendering |
| `koda_scan_uploaded_archive` | Open WebUI `file_id` or `file_name` pattern, optional `path_prefix`, `standard`, `detail=full\|summary`, `max_findings` (0–200), `total_timeout_seconds` (10–140) | Whole-archive scan: counts for every finding, skipped entries by reason, top findings |

`koda_scan_uploaded_archive` requires a caller authenticated through Open WebUI (`Session` or a personal `sk-` key); shared service tokens get `user_credential_required`. The server fetches the archive from the configured Open WebUI with that caller's credential, so Open WebUI decides access, and additionally scans only files the caller uploaded (admins included); without `file_id` it picks the caller's newest own `.zip`/`.tar.gz`/`.tgz`/`.tar` upload. One archive scan runs at a time server-wide (others get `busy`). A reader process with a 448 MiB address-space limit walks the archive in memory (no extraction to disk) and sends batches of at most 50 files / 5 MiB that the server validates again; each batch takes a regular admission slot (waiting up to 30 s), so other scans interleave. Only counters and the top `max_findings` findings are kept. Links, `..` paths, dependency/build directories, files over 512 KiB, binaries and unsupported types are skipped and counted. Limits: archive `KODA_MCP_MAX_ARCHIVE_MB` (default 64, 1–128), 100,000 entries (zip central directory 32 MiB), 20,000 scanned files, 1 GiB decompressed; hitting one returns `execution_status=partial`.

Each file is `{path, content}` with a safe relative path and complete UTF-8 text. Each snapshot has at least one scan target and at most 20 total target/reference files, with at most 512 KiB per file. A single scan has at most 5 MiB content; comparison/report share 5 MiB across both snapshots and their reference files. Duplicate target/reference paths within a snapshot are rejected. Explicit one-to-one `path_mappings` contain `before_path` and `after_path` and must refer to supplied targets.

Comparison defaults are `queue_timeout_seconds=2` (range 0–10) and `total_timeout_seconds=120` (positive, at most 120). At most four requests may wait. Both inputs are validated before scanning. The scans execute sequentially in one admission slot, each at most 60 seconds. The server admits `KODA_MCP_MAX_CONCURRENT_SCANS` slots (1–4, default 1; the installer sets 2 with 2 container CPUs when Docker reports at least two CPUs, else 1). The total budget includes input validation and queue time; process cleanup and report rendering may finish after that budget. A failed first scan or exhausted budget prevents the second scan. Single scans wait up to 2 seconds in the same bounded queue before returning busy.

## Required behavior

1. Preserve KODA core finding detection without suppressing or rewriting matches. The MCP layer applies standard selection, mappings, masking and output limits.
2. Default all tools to `sw-dev-security-49`; allow explicit supported external standards. `all` preserves every core finding and all available supported mappings. Do not expose a KODA-local assessment standard.
3. Use audited mappings with exact control IDs, titles, mapping strength and source references. Mappings explain a rule match rather than certify compliance.
4. Return each detected line separately with `start_line`, `end_line`, `redacted_snippet`, `reason`, recommendation and mapped criteria. Never reconstruct masked values. Known secret values become `<redacted>`.
5. Preserve engine identity, file hashes and byte counts, execution status, coverage gaps, unevaluated scopes and truncation. Do not return complete source files.
6. Compare using explicit file correspondence, rule IDs, redacted evidence and local context. Repeated ambiguous evidence remains `needs_review`.
7. Classify changes as `new`, `persistent`, `moved`, `not_detected`, `needs_review` or `incomparable`. Missing files do not imply deletion or remediation. `not_detected` never proves a fix.
8. Preserve useful comparison results for evaluated check scopes even when another scope is unsupported. Failed, timed-out, rejected, truncated or unevaluated results must not become fixed findings.
9. `comparison_status=completed` means the partial static results were compared; `partial` preserves valid results plus exclusions, and `incomparable` requires explicit reasons.
10. `detail=summary` intentionally omits findings and evidence, sets `details_omitted=true`, and preserves statuses, counts, standards, engines, hashes, limitations and performance. Omitted details do not mean zero findings.
11. Report `full` includes detailed comparison and body; `report` includes compact comparison and body; `summary` omits all documents and skips rendering. Markdown retains the comparison report. HTML reuses the KODA Linux source report renderer to return linked `report.html` and `report-detail.html` bodies, with explicit MCP scope and comparison evidence. Escape all untrusted content and keep the artifacts offline. Report generation is bounded and oversized HTML is omitted with an explicit status.
12. Generate reports by fresh inspection of supplied snapshots, without accepting caller-authored findings as authoritative. Return body strings instead of saving server-side reports or result IDs.
13. Record phase/file/check timings and worker peak RSS when available. Keep raw source, file paths and tokens out of performance/audit logs.
14. For HTTP, preserve bearer authentication, exact Host/HTTPS Origin checks, request/output bounds, isolated ephemeral workers, cleanup and closed-network operation.
15. Show verified, bounded evidence steps anchored to submitted paths. A matched location or a missing reference in the submitted snapshot does not establish a cross-function data-flow trace.
16. MCP Apps uses a static, transport-scoped `ui://koda/results.html` resource with no remote assets or tool calls. A supporting host can render the existing findings and download the returned documents; preserve the normal MCP text and JSON results for other hosts. Distinguish local protocol/browser verification from rendering on the installed Open WebUI version.

## Deployment and acceptance

The versioned Linux amd64 air-gap archive contains an already-built image, installer, read-only doctor, Compose, operational documentation, lock/wheel hashes, SBOM, licenses and internal checksums. Its adjacent SHA-256 file verifies the archive before extraction. No operational token, token digest, TLS private key or configuration is included.

The installer loads local images, checks an absolute configuration path owned by UID 10001 with mode 0400, starts the existing KODA Compose project, and verifies health, authenticated MCP, the six tools and the offline app resource. An optional Open WebUI persistence path adds a separate network override and recreates only its service after validating known Compose metadata. Unknown metadata produces a manual-pending result rather than a claim of durable connectivity. It preserves existing settings, model networks, volumes and user UIDs.

Install only runtime configuration, Compose, doctor/helpers and release metadata. After deployment and connection checks succeed and the new release is activated, automatically remove unreferenced older KODA images, managed older releases and temporary recovery files. Preserve the current image/release and resources referenced by any running or stopped container. Never force image removal, run global prune or delete volumes. Keep the old deployment available until validation completes; failed validation must not trigger cleanup. Record deletion/protection/failure results in `cleanup-result.json`. Cleanup errors preserve the verified service. No successful-install backup or rollback retention is required; image virtual sizes must not be reported as measured reclaimed disk space.

Fresh validation must cover contracts, comparison scopes/ambiguity, failed/truncated states, summaries, report escaping, queues/timeouts, contexts, path mappings, installer failures, archive checksums, Linux image architecture/UID, isolated network behavior and actual MCP calls. Health/auth/tool probes and Open WebUI UI/model invocation are separate acceptance claims. Target CA/FQDN, actual UI registration/permissions and model tool usage remain unverified until exercised in that environment.

## Non-goals

- Formal security certification or proof of complete remediation.
- Complete project coverage, runtime analysis, DAST, CVE resolution, remote clones or Git history crawling.
- External analysis APIs or a dependency update service. Only the HTTP integration uses the configured Open WebUI API.
- Returning unredacted secrets or preserving original source/report history.
- Installing Docker, Open WebUI or LLMs; writing Open WebUI management DB entries.
- Global Docker daemon changes, volume deletion or entire-stack replacement.
