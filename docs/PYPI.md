# KODA Security MCP

[한국어 안내](https://github.com/jhny-kor/KODA-MCP/blob/main/README.ko.md) · [Interactive example](https://jhny-kor.github.io/KODA-MCP/) · [GitHub](https://github.com/jhny-kor/KODA-MCP)

Review local code, compare Git changes and generate security reports in a terminal or an MCP client. The CLI runs locally without a model or API key.

## Review a project

With [uv](https://docs.astral.sh/uv/getting-started/installation/) installed, run this command from a project you own. The first run downloads KODA and its dependencies.

```sh
uvx --from koda-mcp-security==0.4.0.post1 koda scan .
```

For regular use, install the CLI and MCP server together in a Python 3.10+ virtual environment.

```sh
python -m pip install koda-mcp-security==0.4.0.post1
koda scan .
koda scan . --format html --output review.html
```

The PyPI release `0.4.0.post1` corrects the project description and links. Run `python -m pip show koda-mcp-security` in the installation environment to check the package version. Both `koda --version` and `koda-mcp-security --version` report the unchanged engine version `0.4.0`.

Use Linux or macOS for local files. On Windows, use WSL or the [Linux container](https://github.com/jhny-kor/KODA-MCP#docker). Run `koda compare --base HEAD` at the root of a Git checkout to review changes. Check the coverage and skipped files alongside any findings.

## Connect an AI client

Use `uvx koda-mcp-security@0.4.0.post1` as the stdio command, or run `koda-mcp-security` if you already installed the package. The server waits for MCP messages on stdin. Choose the settings for [Codex](https://github.com/jhny-kor/KODA-MCP/blob/main/examples/codex/config.toml), [Claude Code](https://github.com/jhny-kor/KODA-MCP/blob/main/examples/claude-code/mcp.json), [Cursor](https://github.com/jhny-kor/KODA-MCP/blob/main/examples/cursor/mcp.json) or [VS Code](https://github.com/jhny-kor/KODA-MCP/blob/main/examples/vscode/mcp.json).

By default the server uses only data sent by your client. Add `--root /absolute/path/to/project` to let a trusted client read files in that project. Directory scans can include files ignored by Git. The client may send filenames or masked snippets to its model provider.

For pull requests, use the [GitHub Actions example](https://github.com/jhny-kor/KODA-MCP/blob/main/examples/github-actions/koda.yml). For an offline Open WebUI server, use the [air-gap installation guide](https://github.com/jhny-kor/KODA-MCP/blob/main/docs/AIRGAP-QUICKSTART.ko.md) and [release bundle](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0).
