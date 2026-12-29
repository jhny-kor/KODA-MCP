# Open WebUI

Start with the [offline installer](../../docs/AIRGAP-QUICKSTART.ko.md) and [connection guide](../../deploy/README-airgap.ko.md#4-open-webui-연결).
Register the existing KODA service as an **MCP (Streamable HTTP)** tool server.

| Field | Value |
| --- | --- |
| URL on the shared private network | `http://koda-mcp:8766/mcp` |
| URL via your trusted HTTPS proxy | `https://<KODA_FQDN>/mcp` |
| Auth for uploaded archives | Session or the uploader's personal Open WebUI key |
| Auth for text tools only | Dedicated KODA Bearer token also supported |

Set the Open WebUI origin through the installer (`--openwebui-url`) for per-user authentication. Grant tool access only to intended users. Use native tool calling on a compatible model. Verify tool discovery, then submit a sample such as `app.run(debug=True)` in `app.py` as text. For archives, allow ZIP uploads and try a small archive owned by the signed-in user. File type and extraction behavior depend on your Open WebUI version.

The local stdio image cannot replace this server. Do not enter credentials in examples, a Git repository, a query string or a model prompt.
