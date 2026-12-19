#!/usr/bin/env bash
# One-shot offline patch: upgrade KODA in place (existing container, config,
# tokens, network and http://koda-mcp:8766/mcp are kept), then add the HTTPS
# proxy for developer PCs and verify both paths. Never pulls images.
set -euo pipefail
umask 077
BUNDLE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
INSTALL_DIR="${HOME}/koda-mcp"
PROJECT=koda-mcp
FQDN=""
CERT=""
KEY=""
CA=""
PORT=443
PC_ID=pc-client
OPENWEBUI_URL=""
OPENWEBUI_ROLES=admin,user
REMOVE_PC=0
INSTALL_ARGS=()
usage() {
    cat <<'EOF'
Usage: ./patch.sh --fqdn NAME --tls-cert FILE --tls-key FILE [options] [install.sh options]
  --fqdn NAME           Name PCs use: https://NAME/mcp (DNS name or IPv4 in the certificate)
  --tls-cert FILE       PEM certificate for NAME (leaf first; full chain recommended)
  --tls-key FILE        PEM private key for the certificate
  --ca-file FILE        CA bundle used to verify the proxy (default: --tls-cert)
  --https-port PORT     Host port for the proxy (default: 443)
  --pc-token-id ID      PC client token ID (default: pc-client); re-run with a new ID for more users
  --remove-pc-token     Remove the shared PC token --pc-token-id (needs --openwebui-url);
                        PCs then use only their own Open WebUI API keys
  --openwebui-url URL   Also accept each user's Open WebUI API key (sk-...) and login
                        session (Open WebUI "Session" auth); KODA asks
                        Open WebUI at URL who owns it, e.g. http://open-webui:8080
  --openwebui-roles R   Open WebUI roles allowed with API keys and sessions (default: admin,user)
  --install-dir PATH    Installation root (default: $HOME/koda-mcp)
  --project NAME        KODA Compose project (default: koda-mcp)
Other options are passed to install.sh, for example --persist-openwebui or
--openwebui-container NAME. Open WebUI keeps http://koda-mcp:8766/mcp.
EOF
}
fail() { printf 'PATCH FAILED: %s\n' "$*" >&2; exit 1; }
need_value() { [ "$#" -ge 2 ] && [ -n "$2" ] || fail "Missing value for $1"; }
while [ "$#" -gt 0 ]; do
    case "$1" in
        --fqdn) need_value "$@"; FQDN="$2"; shift 2 ;;
        --tls-cert) need_value "$@"; CERT="$2"; shift 2 ;;
        --tls-key) need_value "$@"; KEY="$2"; shift 2 ;;
        --ca-file) need_value "$@"; CA="$2"; shift 2 ;;
        --https-port) need_value "$@"; PORT="$2"; shift 2 ;;
        --pc-token-id) need_value "$@"; PC_ID="$2"; shift 2 ;;
        --openwebui-url) need_value "$@"; OPENWEBUI_URL="$2"; shift 2 ;;
        --openwebui-roles) need_value "$@"; OPENWEBUI_ROLES="$2"; shift 2 ;;
        --remove-pc-token) REMOVE_PC=1; shift ;;
        --install-dir) need_value "$@"; INSTALL_DIR="$2"; shift 2 ;;
        --project) need_value "$@"; PROJECT="$2"; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) INSTALL_ARGS+=("$1"); shift ;;
    esac
done
[ -n "$FQDN" ] && [ -n "$CERT" ] && [ -n "$KEY" ] || { usage >&2; fail "--fqdn, --tls-cert and --tls-key are required"; }
# The name is substituted into the Nginx config, so allow only DNS/IPv4 characters.
[[ "$FQDN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || fail "Invalid --fqdn"
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || fail "Invalid --https-port"
[[ "$PC_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || fail "Invalid --pc-token-id"
[ -z "$OPENWEBUI_URL" ] || [[ "$OPENWEBUI_URL" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$ ]] || fail "Invalid --openwebui-url (use http://CONTAINER:PORT)"
[[ "$OPENWEBUI_ROLES" =~ ^(admin|user|admin,user|user,admin)$ ]] || fail "Invalid --openwebui-roles (admin, user or admin,user)"
[ "$REMOVE_PC" = 0 ] || [ -n "$OPENWEBUI_URL" ] || fail "--remove-pc-token needs --openwebui-url, or PCs could not sign in"
[ "$REMOVE_PC" = 0 ] || [ "$PC_ID" != openwebui-service ] || fail "--pc-token-id openwebui-service is the Open WebUI token"
[ -n "$CA" ] || CA="$CERT"
for file in "$CERT" "$KEY" "$CA"; do [ -f "$file" ] && [ ! -L "$file" ] || fail "Not a regular file: $file"; done
absolute() { printf '%s/%s\n' "$(cd -- "$(dirname -- "$1")" && pwd -P)" "$(basename -- "$1")"; }
CERT="$(absolute "$CERT")"; KEY="$(absolute "$KEY")"; CA="$(absolute "$CA")"
grep -q -- '-----BEGIN CERTIFICATE-----' "$CERT" || fail "--tls-cert is not a PEM certificate"
grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$KEY" || fail "--tls-key is not a PEM private key"
printf '%s\n' "[1/4] KODA upgrade (verifies bundle checksums, keeps existing deployment)"
"$BUNDLE_DIR/install.sh" --install-dir "$INSTALL_DIR" --project "$PROJECT" "${INSTALL_ARGS[@]}"
INSTALL_DIR="$(cd -- "$INSTALL_DIR" && pwd -P)"
DOCKER=(docker)
docker info >/dev/null 2>&1 || DOCKER=(sudo docker)
RELEASE="$(readlink "$INSTALL_DIR/current")"
case "$RELEASE" in "$INSTALL_DIR"/releases/*) ;; *) fail "Current release is outside the installation root";; esac
IMAGE="$(sed -n 's/^KODA_MCP_IMAGE="\(sha256:[a-f0-9]\{64\}\)"$/\1/p' "$RELEASE/deploy/runtime.env")"
[ -n "$IMAGE" ] || fail "Cannot read the installed KODA image"
py() { "${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python "$@"; }
INFO="$(py -v "$INSTALL_DIR:/install:ro" -v "$BUNDLE_DIR:/bundle:ro" "$IMAGE" -c 'import json
s=json.load(open("/install/state.json"));r=json.load(open("/bundle/metadata/release.json"))
c=json.load(open("/install/releases/"+s["release"].rsplit("/",1)[1]+"/config/koda_mcp.json"))
print(s["network"]);print(c["public_host"]);print(r["proxy_image_tag"]);print(r["proxy_image_file"]);print(r["proxy_image_id"]);print(r["proxy_image_config_sha256"])')"
LINES=(); while IFS= read -r value; do LINES+=("$value"); done <<< "$INFO"
[ "${#LINES[@]}" -eq 6 ] || fail "Cannot read installation state or release metadata"
NETWORK="${LINES[0]}"; PUBLIC_HOST="${LINES[1]}"; PROXY_IMAGE="${LINES[2]}"; PROXY_FILE="${LINES[3]}"
[[ "$PUBLIC_HOST" =~ ^[A-Za-z0-9.:-]+$ ]] || fail "Unexpected public_host in KODA config"
[[ "$PROXY_FILE" =~ ^image/[A-Za-z0-9._-]+\.tar$ ]] || fail "Invalid proxy image file metadata"

CHANGED=unchanged
if [ "$REMOVE_PC" = 1 ]; then
    printf '%s\n' "[2/4] PC token: remove $PC_ID (PCs use their own Open WebUI API keys)"
else
    printf '%s\n' "[2/4] PC token: $PC_ID"
fi
if [ -n "$OPENWEBUI_URL" ]; then
    # KODA must reach Open WebUI on its own network; its public /api/config proves the URL.
    "${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network "$NETWORK" --user 10001:10001 --entrypoint python "$IMAGE" -c '
import json,sys,urllib.request
o=urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:d=json.load(o.open(sys.argv[1].rstrip("/")+"/api/config",timeout=10))
except Exception as e:sys.exit("Cannot read Open WebUI /api/config from the KODA network: %s"%e)
if not isinstance(d,dict) or "version" not in d:sys.exit("Not an Open WebUI /api/config answer")
print("      Open WebUI version: %s"%d["version"])' "$OPENWEBUI_URL" || fail "Open WebUI URL check failed: $OPENWEBUI_URL"
    KEYS="$(py -v "$INSTALL_DIR:/install" -v "$BUNDLE_DIR/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_config.py set-openwebui-keys \
        --config "/install/releases/${RELEASE##*/}/config/koda_mcp.json" --url "$OPENWEBUI_URL" --roles "$OPENWEBUI_ROLES")"
    [ "$KEYS" = unchanged ] || CHANGED=changed
    printf '%s\n' "      Open WebUI API keys: $OPENWEBUI_URL (roles: $OPENWEBUI_ROLES)"
fi
if [ "$REMOVE_PC" = 1 ]; then
    # Only after Open WebUI identity is enabled above, so PCs keep a way in.
    REMOVED="$(py -v "$INSTALL_DIR:/install" -v "$BUNDLE_DIR/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_config.py remove-token \
        --config "/install/releases/${RELEASE##*/}/config/koda_mcp.json" --id "$PC_ID" --keep /install/client-token.txt)"
    [ "$REMOVED" = unchanged ] || CHANGED=changed
    rm -f -- "$INSTALL_DIR/pc-tokens/$PC_ID.txt"
    # The proxy check still needs a static token; the Open WebUI service token also passes it.
    PROBE_TOKEN="$INSTALL_DIR/client-token.txt"
else
    ADDED="$(py -v "$INSTALL_DIR:/install" -v "$BUNDLE_DIR/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_config.py add-token \
        --config "/install/releases/${RELEASE##*/}/config/koda_mcp.json" --id "$PC_ID" --token "/install/pc-tokens/$PC_ID.txt" \
        --owner-uid "$(id -u)" --owner-gid "$(id -g)")"
    [ "$ADDED" = unchanged ] || CHANGED=changed
    PROBE_TOKEN="$INSTALL_DIR/pc-tokens/$PC_ID.txt"
fi
CID="$("${DOCKER[@]}" ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter 'label=com.docker.compose.service=koda-mcp')"
[ -n "$CID" ] && [[ "$CID" != *$'\n'* ]] || fail "Running KODA container not found"
if [ "$CHANGED" = changed ]; then
    # Tokens are read at startup; restart re-binds the replaced config file.
    "${DOCKER[@]}" restart "$CID" >/dev/null
    for attempt in $(seq 1 45); do
        [ "$("${DOCKER[@]}" inspect --format '{{.State.Health.Status}}' "$CID")" = healthy ] && break
        [ "$attempt" -lt 45 ] || fail "KODA did not become healthy after the token/API key settings changed"
        sleep 2
    done
fi

printf '%s\n' "[3/4] HTTPS proxy on port $PORT for $FQDN"
"${DOCKER[@]}" load --input "$BUNDLE_DIR/$PROXY_FILE" >/dev/null
PROXY_ID="$("${DOCKER[@]}" image inspect --format '{{.Id}}' "$PROXY_IMAGE")"
[ "$PROXY_ID" = "${LINES[4]}" ] || [ "$PROXY_ID" = "${LINES[5]}" ] || fail "Loaded proxy image does not match release metadata"
PROXY_DIR="$INSTALL_DIR/proxy"
STAGE="$(mktemp -d "$INSTALL_DIR/.proxy-stage.XXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
sed -e "s/koda-mcp\.internal\.example/$FQDN/g" -e "s/proxy_set_header Host koda-mcp:8766;/proxy_set_header Host $PUBLIC_HOST;/" \
    "$BUNDLE_DIR/deploy/nginx-mcp.conf.example" > "$STAGE/nginx.conf"
grep -q "proxy_set_header Host $PUBLIC_HOST;" "$STAGE/nginx.conf" || fail "Proxy config rendering failed"
cp -- "$BUNDLE_DIR/deploy/proxy-compose.yaml" "$STAGE/compose.yaml"
# The proxy runs without CAP_DAC_OVERRIDE, so its root user must own the key and read the rest.
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint sh \
    -v "$INSTALL_DIR:/install" -v "$CERT:/in/cert:ro" -v "$KEY:/in/key:ro" "$IMAGE" -c '
set -e; d=/install/proxy; s="/install/${1##*/}"
install -d -m 755 "$d"; install -d -o 0 -g 0 -m 700 "$d/tls"
install -m 644 "$s/nginx.conf" "$d/nginx.conf"; install -m 644 "$s/compose.yaml" "$d/compose.yaml"
install -o 0 -g 0 -m 644 /in/cert "$d/tls/$2.crt"; install -o 0 -g 0 -m 600 /in/key "$d/tls/$2.key"' sh "$STAGE" "$FQDN"
printf 'KODA_PROXY_IMAGE="%s"\nKODA_PROXY_PORT="%s"\nKODA_PROXY_DIR="%s"\nKODA_NETWORK="%s"\n' \
    "$PROXY_ID" "$PORT" "$PROXY_DIR" "$NETWORK" > "$STAGE/proxy.env"
cp -- "$STAGE/proxy.env" "$INSTALL_DIR/proxy.env"
proxy_compose() { "${DOCKER[@]}" compose --env-file "$INSTALL_DIR/proxy.env" -p "$PROJECT-proxy" -f "$PROXY_DIR/compose.yaml" "$@"; }
proxy_compose config --quiet
proxy_compose up -d --pull never --no-build --force-recreate koda-mcp-proxy
PROXY_CID="$(proxy_compose ps -q koda-mcp-proxy)"
[ -n "$PROXY_CID" ] || fail "Proxy container was not created"
"${DOCKER[@]}" exec "$PROXY_CID" nginx -t >/dev/null 2>&1 || fail "Proxy config test failed: ${DOCKER[*]} logs $PROXY_CID"

printf '%s\n' "[4/4] Verify PC path through the proxy (TLS, token, Host pinning, scan)"
PROXY_IP="$("${DOCKER[@]}" inspect --format "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$PROXY_CID")"
[ -n "$PROXY_IP" ] || fail "Proxy is not attached to $NETWORK"
for attempt in $(seq 1 15); do
    if "${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network "$NETWORK" --add-host "$FQDN:$PROXY_IP" --user 0:0 \
        --entrypoint python -v "$BUNDLE_DIR/helpers:/helpers:ro" -v "$CA:/run/ca.pem:ro" \
        -v "$PROBE_TOKEN:/run/pc-token.txt:ro" "$IMAGE" /helpers/proxy_probe.py \
        --fqdn "$FQDN" --cafile /run/ca.pem --token /run/pc-token.txt > "$INSTALL_DIR/proxy-probe-result.json"; then break; fi
    [ "$attempt" -lt 15 ] || fail "Proxy verification failed; see the message above and ${DOCKER[*]} logs $PROXY_CID"
    sleep 2
done
URL="https://$FQDN/mcp"; [ "$PORT" = 443 ] || URL="https://$FQDN:$PORT/mcp"
PC_TOKEN_NOTE="token: $INSTALL_DIR/pc-tokens/$PC_ID.txt (secret; deliver securely)"
[ "$REMOVE_PC" = 0 ] || PC_TOKEN_NOTE="token: each user's own Open WebUI API key (shared PC token $PC_ID removed)
  (PC path was checked with the Open WebUI service token, which also stays valid there.)"
cat <<EOF

Patch complete. Both paths verified.
  Open WebUI (unchanged): http://$PUBLIC_HOST/mcp  token: $INSTALL_DIR/client-token.txt
  PC clients:             $URL  $PC_TOKEN_NOTE
PCs must trust the CA that issued the certificate and resolve $FQDN to this server.
Example PC MCP client config:
  {"mcpServers":{"koda":{"type":"http","url":"$URL","headers":{"Authorization":"Bearer <PC token>"}}}}
EOF
[ -z "$OPENWEBUI_URL" ] || printf '%s\n' "Open WebUI users may use their own API key (Settings > Account > API keys) as <PC token>." \
    "Open WebUI must allow API keys (Admin > Settings > General) and, for non-admins, the API Keys permission." \
    "For per-user audit of Open WebUI tool calls, set Auth of the KODA tool connection in Open WebUI to Session."
