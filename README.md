# KODA Security MCP

[한국어](README.ko.md) · [Interactive example](https://jhny-kor.github.io/KODA-MCP/) · [GitHub Marketplace](https://github.com/marketplace/actions/koda-security-review) · [PyPI](https://pypi.org/project/koda-mcp-security/) · [Releases](https://github.com/jhny-kor/KODA-MCP/releases) · [Offline installation](docs/AIRGAP-QUICKSTART.ko.md)

Review code locally, compare changes, and generate security reports from an MCP client, a terminal or a pull request. The same engine powers the authenticated Open WebUI service for offline networks.

[![Before and after a Flask configuration change](https://raw.githubusercontent.com/jhny-kor/KODA-MCP/v0.4.0/examples/reports/review-en.gif)](https://jhny-kor.github.io/KODA-MCP/)

## Quick start

With [uv](https://docs.astral.sh/uv/getting-started/installation/) installed, open a terminal in a project you own and run the command below. The first run downloads KODA and its dependencies from PyPI. Scanning runs locally without an API key or model. Folder scans can include files ignored by Git.

```sh
uvx --from koda-mcp-security==0.4.0.post1 koda scan .
```

For regular use, install both the CLI and the MCP server in an isolated environment.

```sh
uv tool install koda-mcp-security==0.4.0.post1
koda --version
koda-mcp-security --version
```

The [PyPI distribution](https://pypi.org/project/koda-mcp-security/0.4.0.post1/) `0.4.0.post1` corrects the description and links. Both commands report engine version `0.4.0`. Existing `0.4.0` installations can stay in place. The [GitHub release](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0), Action, container and offline bundle still use `0.4.0`.

If you already have a Python 3.10+ virtual environment, use `python -m pip install koda-mcp-security==0.4.0.post1`. Local file access works on macOS and Linux. On Windows use WSL or the [Linux container](#docker). Git comparisons need Git and a checkout with its own `.git` directory.

To run directly from the GitHub release tag, use `uvx --from git+https://github.com/jhny-kor/KODA-MCP.git@v0.4.0 koda scan .`.

## Connect an MCP client

With uv installed, choose the command for your client. Codex adds the server to your user settings. Claude Code keeps it private to you in the current project.

```sh
codex mcp add koda -- uvx koda-mcp-security@0.4.0.post1
```

```sh
claude mcp add --scope local --transport stdio koda -- uvx koda-mcp-security@0.4.0.post1
```

If you prefer configuration files, merge just the `koda` entry from the example. Claude Code asks for approval before starting a server from a shared `.mcp.json`.

| Client | Configuration | Reference |
| --- | --- | --- |
| Codex | [`~/.codex/config.toml`](examples/codex/config.toml) | [Codex MCP](https://developers.openai.com/codex/mcp) |
| Claude Code | [`.mcp.json`](examples/claude-code/mcp.json) | [Claude Code MCP](https://code.claude.com/docs/en/mcp) |
| Cursor | [`.cursor/mcp.json`](examples/cursor/mcp.json) | [Cursor MCP](https://cursor.com/docs/context/mcp) |
| VS Code | [`.vscode/mcp.json`](examples/vscode/mcp.json) | [VS Code MCP](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers) |
| Open WebUI | [Streamable HTTP settings](examples/open-webui/README.md) | [Private deployment](deploy/README-airgap.ko.md) |

If already installed, set the command to `koda-mcp-security` with no arguments. The process waits for MCP messages on stdin. It opens no port. The default five tools work on information provided by your client.

- Check paths and limits with `koda_preflight` and look up criteria with `koda_get_security_guidance`.
- Review complete text files with `koda_scan_changed_files`. Send at least one target. The combined limit is 20 target and reference files, 512 KiB per file and 5 MiB in total.
- Rescan two versions with `koda_compare_changed_files` or `koda_generate_security_report`. The 5 MiB limit spans both snapshots. HTML produces linked summary and detail documents. [See an example](https://jhny-kor.github.io/KODA-MCP/report-detail.html).

Try asking your assistant to **review the supplied app.py with KODA, compare the edited version, and explain anything it could not evaluate**.

For local files, append `"--root", "/absolute/path/to/your-project"` to the server arguments. Only enable this for trusted clients and projects. This adds `koda_scan_local` for a relative file, folder, ZIP or tar archive. Use `{"target":".","git_diff":true}` to check changes against HEAD. The model cannot select a different root. This option is unavailable on HTTP.

**Privacy.** Local directory scans include supported files even if ignored by Git. Limit the root carefully. KODA returns filenames and may return masked snippets to the calling client. An AI client can forward them to its model provider. Use the standalone CLI for local review without a model. Share reports only with intended recipients.

## Command line

```sh
koda preflight service/package.json
koda guidance 'Flask deployment' --language en
koda scan src --standard owasp-top-10-2025
koda scan source.zip --format html --output review.html
koda scan . --git-diff
koda compare --base HEAD --format markdown --output changes.md
koda scan . --standard all --format sarif --output results.sarif
```

- `scan` accepts a directory, file or explicitly selected `.zip`, `.tar`, `.tar.gz` or `.tgz`. Directories skip links, dependencies, build output, binaries and unsupported files. Check skipped counts. Default archive input is limited to 64 MiB. A batch review has a 120-second budget and can stop early.
- Git mode compares raw bytes in the base commit with the working tree, including non-ignored untracked files. Run it at the repository root. It does not fetch, run project filters or interpret a patch. A deletion or `not_detected` does not prove a fix.
- `scan` and `compare` export text, JSON, standalone HTML, Markdown and SARIF 2.1.0. JSON includes masked evidence. SARIF lists the current findings only. Request 1–200 detailed findings per snapshot with `--max-findings` (default 50). Always check truncation, skipped inputs and coverage gaps.
- Exit code **0** means advisory completion, including no changes. A comparison limited to excluded folders or unsupported formats also finishes with 0 and explicitly reports no coverage unless a threshold is set. **1** means the optional `--fail-on high` or another selected threshold matched a current finding. **2** indicates an input, evaluation or output problem. With a threshold, an incomplete scan may also exit 2.

The default standard is `sw-dev-security-49`. Select `cwe-top-25-2025`, `owasp-top-10-2025`, `owasp-asvs-5`, `owasp-proactive-controls`, `sw-dev-security-7-types`, `kisa-secure-coding-guide` or `all`. A single standard filters unmapped rules. `all` keeps all core findings and their supported mappings. Results are partial static observations. They cannot establish formal compliance, runtime safety or dependency CVE coverage.

## Docker

The [public image](https://github.com/jhny-kor/KODA-MCP/pkgs/container/koda-mcp) supports Linux amd64 and arm64. Docker pulls it on the first run. Use `-i` without a TTY for MCP.

```sh
docker run --rm -i --read-only --tmpfs /tmp --network none ghcr.io/jhny-kor/koda-mcp:0.4.0
```

To review your own files from the CLI, run this in the project to inspect. Mount only that project, read-only.

```sh
docker run --rm --read-only --tmpfs /tmp --network none \
  --user "$(id -u):$(id -g)" -v "$PWD:/workspace:ro" \
  --entrypoint koda ghcr.io/jhny-kor/koda-mcp:0.4.0 scan .
```

## GitHub Actions

To copy the installation snippet, open the Marketplace listing and select **Use latest version**.

Copy [the PR workflow](examples/github-actions/koda.yml) into `.github/workflows/koda.yml`. It checks out history without persisting credentials, compares the PR checkout to the base SHA, writes a Markdown job summary and saves SARIF as an artifact. Findings are advisory by default. Review errors still fail the step. Pin the KODA release to a reviewed commit SHA when required.

Use [the Action reference](docs/PUBLISHING.md) to change thresholds, export HTML or customize the comparison. Uploading to code scanning is a separate step. Do not mix partial PR results with full scans under the same SARIF category.

## Open WebUI in an offline network

Follow the [Linux amd64 installation guide](docs/AIRGAP-QUICKSTART.ko.md) with the [offline bundle and checksum](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0). The service listens at `http://koda-mcp:8766/mcp` on a private Docker network, or `https://<KODA_FQDN>/mcp` through your proxy. The bundle includes the HTTP server and its dependencies. No public registry or package index is needed inside the air gap.

HTTP adds `koda_scan_uploaded_archive` to the five shared tools. To inspect an upload, configure Open WebUI identity verification and pass the file ID with the uploader's session or API key. Shared KODA service tokens cannot retrieve uploads. Check [authentication and upload requirements](examples/open-webui/README.md). The [request diagram](docs/koda-mcp-flow.png) shows the separate path for submitted text files.

## Development

Install the package in a virtual environment with `python -m pip install -e .`, then run `python -m unittest discover -s tests -p 'test_*.py'`. Regenerate only the synthetic example with `python scripts/render_example.py`.

[API contract](SPEC.md) · [Release notes](docs/RELEASE-0.4.0.ko.md) · [Publishing guide](docs/PUBLISHING.md) · [Apache-2.0](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
