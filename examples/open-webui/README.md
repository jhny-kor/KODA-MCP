# Connect Open WebUI to KODA 0.4.0

Use the **Streamable HTTP** server from [GitHub release v0.4.0](https://github.com/jhny-kor/KODA-MCP/releases/tag/v0.4.0). For an offline deployment, transfer `koda-mcp-security-0.4.0-linux-amd64.tar.gz` and its matching `.sha256` file. Follow the [offline installer](../../docs/AIRGAP-QUICKSTART.ko.md) and [operations guide](../../deploy/README-airgap.ko.md). The GHCR image and the `koda-mcp-stdio-*` downloads serve local clients over stdio.

## Choose the authentication mode

| Use case | Auth in Open WebUI | KODA configuration |
| --- | --- | --- |
| Text, guidance, preflight, comparisons and reports | Bearer | Use the dedicated KODA token from `client-token.txt`. Enter only the token, without the `Bearer ` prefix. |
| Those tools plus the signed-in user's uploads | Session | Configure [`openwebui_api_keys`](../../deploy/README-airgap.ko.md#34-open-webui-사용자-인증) on KODA and leave the Key field empty. |

The installer’s `--origin` is the browser-facing HTTPS origin, such as `https://chat.internal.example`. For Session authentication, KODA also needs the Open WebUI **backend** address it can reach, such as `http://open-webui:8080`. Use only a trusted endpoint because KODA forwards the caller's credentials to it. Set this address in `openwebui_api_keys.url` and restart KODA. If also deploying the HTTPS proxy, `patch.sh --openwebui-url` sets this field. `install.sh` does not accept that option.

A personal Open WebUI API key can be used by its owner in an individual client when enabled. **Never put a personal API key in a shared Bearer connection.** Open WebUI sends the same key for everyone using that connection.

## Register and test the server

1. In the admin section of **Settings → Integrations**, choose **Tools → Connectors → + → MCP**. Some versions call this section **External Tool Servers**. See the [Open WebUI MCP guide](https://docs.openwebui.com/features/tools/mcp/).
2. Select **MCP (Streamable HTTP)**, set a connection ID such as `koda`, and enter the URL reachable from the Open WebUI backend. The shared Docker network uses `http://koda-mcp:8766/mcp` by default. For the HTTPS proxy use `https://<KODA_FQDN>/mcp` with the correct CA and port.
3. Set Auth as above. Leave the function filter empty to expose all six tools. Grant access only to intended users or groups. Click **Verify Connection**, then **Save**.
4. In a new chat, enable KODA under **+ → Tools**. Ask a model with tool calling to run `koda_scan_changed_files` using the complete text `app.run(debug=True)` in `app.py`. Check the tool response for `execution_status=completed`, `received_file_count=1` and `config.debug-enabled`.

## Verify a ZIP upload

Use **Session**, Native function calling and Builtin Tools to make attachment IDs available to the model. Check the upload size, permitted extensions and file processing settings. Upload a small ZIP containing the sample `app.py` using the same account, then ask the model to call `koda_scan_uploaded_archive` with the attached file's ID. Check `archive.file_id`, `archive.name` and `files_scanned`. An explicit `file_id` also works for a single supported text file. Without an ID, KODA selects the latest matching upload owned by the caller, possibly from another chat. By default it searches for ZIP, TAR, TAR.GZ and TGZ files. KODA checks upload ownership, including for administrators.

The service-token connection lists six tools, but the upload tool returns `user_credential_required` for a KODA token. The [archive guide](../../deploy/README-airgap.ko.md#44-채팅에-첨부한-압축-파일-검사) covers limits and partial results.

A separate Open WebUI 0.14.3 slim test verified Session connection checks, six-tool discovery, MCP App resource access and ZIP review by ID and by recent upload. Verify model selection, browser rendering and downloads in your own deployment. Keep credentials out of prompts, URLs and repositories.
