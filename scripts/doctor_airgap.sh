#!/usr/bin/env bash
# Read-only runtime diagnostics; does not load, pull, restart, attach or rotate secrets.
set -euo pipefail
INSTALL_DIR="${HOME}/koda-mcp"
ALLOW_EMULATION=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --install-dir) [ "$#" -ge 2 ] || exit 2; INSTALL_DIR="$2"; shift 2;;
        --allow-emulation) ALLOW_EMULATION=1; shift;;
        --help|-h) printf '%s\n' 'Usage: ./doctor.sh [--install-dir PATH] [--allow-emulation]' 'Runs health, HTTP boundaries, authenticated MCP list + five tools, and Open WebUI network checks. No restarts.'; exit 0;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2;;
    esac
done
fail() { printf 'DOCTOR FAILED: %s\n' "$*" >&2; exit 1; }
[ -d "$INSTALL_DIR" ] || fail "Installation directory missing"
[ ! -L "$INSTALL_DIR" ] && [ ! -L "$INSTALL_DIR/releases" ] || fail "Installation root/releases must not be symlinks"
INSTALL_DIR="$(cd -- "$INSTALL_DIR" && pwd -P)"
[ -L "$INSTALL_DIR/current" ] || fail "No successful current release; run installer and inspect its error"
RELEASE="$(readlink "$INSTALL_DIR/current")"
case "$RELEASE" in "$INSTALL_DIR"/releases/*) ;; *) fail "Current release is outside installation root";; esac
release_name="${RELEASE#"$INSTALL_DIR/releases/"}"
[[ "$release_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] && [ "$release_name" != . ] && [ "$release_name" != .. ] || fail "Current release path is unsafe"
[ -d "$RELEASE" ] && [ ! -L "$RELEASE" ] && [ ! -L "$RELEASE/config" ] || fail "Release/config must not escape through symlinks"
[ -f "$RELEASE/metadata/release.json" ] || fail "Release metadata missing"
IMAGE="$(sed -n 's/^[[:space:]]*"image_tag"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9][A-Za-z0-9._:/@-]*\)"[,]*[[:space:]]*$/\1/p' "$RELEASE/metadata/release.json")"
[[ "$IMAGE" =~ ^[A-Za-z0-9][A-Za-z0-9._:/@-]*$ ]] || fail "Invalid release image metadata"
DOCKER=(docker)
if ! docker info >/dev/null 2>&1; then
    sudo -n docker info >/dev/null 2>&1 || fail "Docker unavailable or current user lacks access (sudo session may have expired)"
    DOCKER=(sudo docker)
fi
"${DOCKER[@]}" compose version >/dev/null || fail "Docker Compose v2 unavailable"
[ "$("${DOCKER[@]}" info --format '{{.OSType}}')" = linux ] || fail "Docker daemon is not Linux"
case "$("${DOCKER[@]}" info --format '{{.Architecture}}')" in amd64|x86_64) ;; *) [ "$ALLOW_EMULATION" -eq 1 ] || fail "This release requires amd64 Docker";; esac
# The runtime env pins the immutable image even when a later docker load retags it.
RUNTIME_IMAGE="$(sed -n 's/^KODA_MCP_IMAGE="\(sha256:[a-f0-9]\{64\}\)"$/\1/p' "$RELEASE/deploy/runtime.env")"
[ -z "$RUNTIME_IMAGE" ] || IMAGE="$RUNTIME_IMAGE"
STATE_LINES="$("${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python \
    -v "$INSTALL_DIR:/install:ro" "$IMAGE" -c 'import json;d=json.load(open("/install/state.json"));print(d["project"]);print(d["network"]);print(d["openwebui_container"]);print(d["openwebui_status"])')"
STATE=()
while IFS= read -r value; do STATE+=("$value"); done <<< "$STATE_LINES"
[ "${#STATE[@]}" -eq 4 ] || fail "Invalid installer state"
PROJECT="${STATE[0]}"
NETWORK="${STATE[1]}"
OPENWEBUI="${STATE[2]}"
OPENWEBUI_STATUS="${STATE[3]}"
compose() { "${DOCKER[@]}" compose --env-file "$RELEASE/deploy/runtime.env" --project-directory "$RELEASE" -p "$PROJECT" -f "$RELEASE/deploy/compose.yaml" "$@"; }
compose config --quiet
CID="$(compose ps --all -q koda-mcp)"
[ -n "$CID" ] && [[ "$CID" != *$'\n'* ]] || fail "KODA container missing or ambiguous"
printf 'Container state: '
"${DOCKER[@]}" inspect --format '{{.State.Status}} exit={{.State.ExitCode}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CID"
[ "$("${DOCKER[@]}" inspect --format '{{.State.Running}}' "$CID")" = true ] || fail "KODA exited; inspect its logs and config permissions, then rerun installer"
CONFIG="$RELEASE/config/koda_mcp.json"
TOKEN="$INSTALL_DIR/client-token.txt"
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 10001:10001 --entrypoint python \
    -v "$CONFIG:/run/secrets/koda_mcp.json:ro" "$IMAGE" -c 'from koda_mcp.server import load_config;load_config();print("Production UID/config permissions: passed")'
[ "$("${DOCKER[@]}" network inspect --format '{{.Internal}}' "$NETWORK")" = true ] || fail "KODA network is not internal"
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network "container:$CID" --user 0:0 --entrypoint python \
    -v "$CONFIG:/run/secrets/koda_mcp.json:ro" -v "$TOKEN:/run/client-token.txt:ro" \
    -v "$RELEASE/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_probe.py --token /run/client-token.txt
if [ "$OPENWEBUI_STATUS" != skipped ]; then
    if [ -f "$INSTALL_DIR/openwebui-compose.json" ]; then
        WEBUI_LABELS="$("${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python -v "$INSTALL_DIR:/install:ro" "$IMAGE" -c 'import json;d=json.load(open("/install/openwebui-compose.json"));print(d["project"]);print(d["service"])')"
        WEBUI_META=(); while IFS= read -r value; do WEBUI_META+=("$value"); done <<< "$WEBUI_LABELS"
        [ "${#WEBUI_META[@]}" -eq 2 ] || fail "Invalid Open WebUI Compose identity"
        OPENWEBUI="$("${DOCKER[@]}" ps --filter "label=com.docker.compose.project=${WEBUI_META[0]}" --filter "label=com.docker.compose.service=${WEBUI_META[1]}" --format '{{.ID}}')"
        [[ "$OPENWEBUI" != *$'\n'* ]] || fail "Open WebUI service identity is ambiguous"
    fi
    [ -n "$OPENWEBUI" ] || fail "Open WebUI state has no running container"
    [ "$("${DOCKER[@]}" inspect --format '{{.State.Running}}' "$OPENWEBUI")" = true ] || fail "Open WebUI is stopped or was recreated; rerun installer with its current container"
    "${DOCKER[@]}" inspect --format '{{json .NetworkSettings.Networks}}' "$OPENWEBUI" | grep -Fq "\"$NETWORK\"" || fail "Open WebUI lost KODA network; rerun installer with --persist-openwebui"
    HOST="$("${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python -v "$CONFIG:/config:ro" "$IMAGE" -c 'import json;print(json.load(open("/config"))["public_host"])')"
    "${DOCKER[@]}" exec "$OPENWEBUI" python -c 'import sys,urllib.request,urllib.error;r=urllib.request.Request("http://koda-mcp:8766/mcp",headers={"Host":sys.argv[1]});o=urllib.request.build_opener(urllib.request.ProxyHandler({}));
try:o.open(r,timeout=10)
except urllib.error.HTTPError as e:print("Open WebUI HTTP",e.code);sys.exit(0 if e.code==401 else 1)
else:sys.exit(1)' "$HOST" || fail "Open WebUI cannot reach KODA with the expected Host"
fi
printf 'Diagnostics passed. Open WebUI persistence: %s\n' "$OPENWEBUI_STATUS"
[ "$OPENWEBUI_STATUS" != live_attachment_persistence_pending ] && [ "$OPENWEBUI_STATUS" != compose_launcher_required ] || printf '%s\n' 'Pending: maintain the saved Compose override in the Open WebUI owner deployment before its next recreation.'
