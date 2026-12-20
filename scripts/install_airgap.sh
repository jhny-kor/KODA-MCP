#!/usr/bin/env bash
# Offline Linux/amd64 installer: Docker + Compose + Bash, no host Python/pip.
set -euo pipefail
umask 077
BUNDLE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
INSTALL_DIR="${HOME}/koda-mcp"
PROJECT=koda-mcp
ORIGIN=""
PUBLIC_HOST=""
TOKEN_INPUT=""
CONFIG_INPUT=""
OPENWEBUI=""
NONINTERACTIVE=0
SKIP_OPENWEBUI=0
PERSIST_OPENWEBUI=0
ALLOW_EMULATION=0
usage() {
    cat <<'EOF'
Usage: ./install.sh [options]
  --install-dir PATH          Installation root (default: $HOME/koda-mcp)
  --project NAME              Isolated Compose project (default: koda-mcp)
  --origin https://HOST       Exact browser origin, no path or trailing slash
  --public-host HOST[:PORT]   Exact MCP Host (default fresh install: koda-mcp:8766)
  --config PATH               Adopt existing server config (matching original token required)
  --token-file PATH           Existing raw token file, mode 0600 (never printed)
  --openwebui-container NAME  Existing same-host Open WebUI container
  --persist-openwebui         Apply additive Compose network override and recreate only Open WebUI
  --skip-openwebui            Standalone installation; do not attach Open WebUI
  --non-interactive           Require --origin and --token-file for a fresh install
  --allow-emulation           Test-only: permit non-amd64 Docker daemon
  --help                     Show this help
Requires Docker Engine, Docker Compose v2, Bash, tar, SHA-256 utility. Never pulls images.
EOF
}
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need_value() { [ "$#" -ge 2 ] && [ -n "$2" ] || fail "Missing value for $1"; }
while [ "$#" -gt 0 ]; do
    case "$1" in
        --install-dir) need_value "$@"; INSTALL_DIR="$2"; shift 2 ;;
        --project) need_value "$@"; PROJECT="$2"; shift 2 ;;
        --origin) need_value "$@"; ORIGIN="$2"; shift 2 ;;
        --public-host) need_value "$@"; PUBLIC_HOST="$2"; shift 2 ;;
        --config) need_value "$@"; CONFIG_INPUT="$2"; shift 2 ;;
        --token-file) need_value "$@"; TOKEN_INPUT="$2"; shift 2 ;;
        --openwebui-container) need_value "$@"; OPENWEBUI="$2"; shift 2 ;;
        --non-interactive) NONINTERACTIVE=1; shift ;;
        --skip-openwebui) SKIP_OPENWEBUI=1; shift ;;
        --persist-openwebui) PERSIST_OPENWEBUI=1; shift ;;
        --allow-emulation) ALLOW_EMULATION=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) fail "Unknown option: $1" ;;
    esac
done
[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || fail "Invalid Compose project name"
[ "$SKIP_OPENWEBUI" -eq 0 ] || [ "$PERSIST_OPENWEBUI" -eq 0 ] || fail "--skip-openwebui conflicts with --persist-openwebui"
for utility in tar cp sed date mkdir chmod readlink id seq awk grep cmp ln mv rm sleep basename; do command -v "$utility" >/dev/null || fail "Missing prerequisite: $utility"; done
# Validate all checksum paths before allowing sha256sum to read them.
[ -f "$BUNDLE_DIR/metadata/SHA256SUMS" ] || fail "Run install.sh from the extracted verified release bundle"
CHECKED=0
while IFS= read -r line || [ -n "$line" ]; do
    [[ "$line" =~ ^[a-f0-9]{64}\ \ [A-Za-z0-9_./+-]+$ ]] || fail "Invalid checksum manifest entry"
    relative="${line:66}"
    case "/$relative/" in *"/../"*|*"/./"*|"//"*) fail "Unsafe checksum path";; esac
    [[ "$relative" != /* ]] || fail "Absolute checksum path"
    [ -f "$BUNDLE_DIR/$relative" ] && [ ! -L "$BUNDLE_DIR/$relative" ] || fail "Missing or symlinked bundle file: $relative"
    CHECKED=$((CHECKED+1))
done < "$BUNDLE_DIR/metadata/SHA256SUMS"
[ "$CHECKED" -gt 0 ] || fail "Empty checksum manifest"
if command -v sha256sum >/dev/null; then
    (cd "$BUNDLE_DIR" && sha256sum --quiet -c metadata/SHA256SUMS) || fail "Bundle checksum mismatch"
elif command -v shasum >/dev/null; then
    (cd "$BUNDLE_DIR" && shasum -a 256 -c metadata/SHA256SUMS >/dev/null) || fail "Bundle checksum mismatch"
else fail "Install sha256sum or shasum before importing the bundle"; fi
for required in install.sh doctor.sh helpers/airgap_config.py helpers/airgap_probe.py metadata/release.json deploy/compose.yaml; do
    found=0
    while IFS= read -r line; do [ "${line:66}" != "$required" ] || found=1; done < "$BUNDLE_DIR/metadata/SHA256SUMS"
    [ "$found" -eq 1 ] || fail "Required file is not checksummed: $required"
done
# Strict bounded extraction bootstraps Python from the verified local image only.
VERSION="$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([0-9][0-9.]*\)"[,]*[[:space:]]*$/\1/p' "$BUNDLE_DIR/metadata/release.json")"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Invalid release metadata version"
IMAGE="$(sed -n 's/^[[:space:]]*"image_tag"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9][A-Za-z0-9._:/@-]*\)"[,]*[[:space:]]*$/\1/p' "$BUNDLE_DIR/metadata/release.json")"
[[ "$IMAGE" =~ ^[A-Za-z0-9][A-Za-z0-9._:/@-]*$ ]] || fail "Invalid release metadata image tag"
IMAGE_FILE="image/koda-mcp-security-$VERSION-amd64.tar"
found=0
while IFS= read -r line; do [ "${line:66}" != "$IMAGE_FILE" ] || found=1; done < "$BUNDLE_DIR/metadata/SHA256SUMS"
[ "$found" -eq 1 ] || fail "Image archive is not checksummed"
command -v docker >/dev/null || fail "Docker is required; import the organization's approved offline Docker installer first"
DOCKER=(docker)
if ! docker info >/dev/null 2>&1; then
    command -v sudo >/dev/null || fail "Docker daemon unavailable or permission denied"
    if [ "$NONINTERACTIVE" -eq 1 ]; then sudo -n docker info >/dev/null 2>&1 || fail "Docker access needs an existing sudo session";
    else sudo docker info >/dev/null 2>&1 || fail "Docker daemon unavailable"; fi
    DOCKER=(sudo docker)
fi
"${DOCKER[@]}" compose version >/dev/null || fail "Docker Compose v2 plugin is required"
DAEMON_OS="$("${DOCKER[@]}" info --format '{{.OSType}}')"
DAEMON_ARCH="$("${DOCKER[@]}" info --format '{{.Architecture}}')"
[ "$DAEMON_OS" = linux ] || fail "Docker daemon must run Linux containers"
case "$DAEMON_ARCH" in amd64|x86_64) ;; *) [ "$ALLOW_EMULATION" -eq 1 ] || fail "Bundle requires a Linux amd64 daemon (observed: $DAEMON_ARCH)";; esac
# Capture the previous image before docker load can retag this same release.
OLD_CID="$("${DOCKER[@]}" ps -a --filter "label=com.docker.compose.project=$PROJECT" --filter 'label=com.docker.compose.service=koda-mcp' --format '{{.ID}}')"
[[ "$OLD_CID" != *$'\n'* ]] || fail "Multiple existing KODA containers for this project; inspect before migration"
OLD_IMAGE_ID=""
if [ -n "$OLD_CID" ]; then OLD_IMAGE_ID="$("${DOCKER[@]}" inspect --format '{{.Image}}' "$OLD_CID")"; fi
printf '%s\n' "Checksums passed. Loading the local Linux amd64 image (no network download)."
"${DOCKER[@]}" load --input "$BUNDLE_DIR/$IMAGE_FILE" >/dev/null
[ "$("${DOCKER[@]}" image inspect --format '{{.Architecture}}' "$IMAGE")" = amd64 ] || fail "Loaded image is not amd64"
[ "$("${DOCKER[@]}" image inspect --format '{{.Os}}' "$IMAGE")" = linux ] || fail "Loaded image is not Linux"
[ "$("${DOCKER[@]}" image inspect --format '{{.Config.User}}' "$IMAGE")" = 10001:10001 ] || fail "Unexpected image runtime UID"
IMAGE_ID="$("${DOCKER[@]}" image inspect --format '{{.Id}}' "$IMAGE")"
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --entrypoint python \
    -v "$BUNDLE_DIR:/bundle:ro" "$IMAGE" /bundle/helpers/airgap_config.py metadata /bundle/metadata/release.json --image-id "$IMAGE_ID" >/dev/null
case "$INSTALL_DIR" in *'$'*|*'`'*|*'"'*|*'\\'*|*$'\n'*|*$'\r'*) fail "Installation path contains unsupported dotenv characters";; esac
[ ! -L "$INSTALL_DIR" ] || fail "Installation root must not be a symlink"
mkdir -p -- "$INSTALL_DIR"
INSTALL_DIR="$(cd -- "$INSTALL_DIR" && pwd -P)"
[ ! -L "$INSTALL_DIR/client-token.txt" ] || fail "Token destination must not be a symlink"
[ ! -L "$INSTALL_DIR/releases" ] || fail "Releases directory must not be a symlink"
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python \
    -v "$INSTALL_DIR:/install:ro" -v "$BUNDLE_DIR/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_config.py \
    check-project --state /install/state.json --project "$PROJECT"
PREVIOUS=""
if [ -L "$INSTALL_DIR/current" ]; then PREVIOUS="$(readlink "$INSTALL_DIR/current")"; fi
[ ! -e "$INSTALL_DIR/current" ] || [ -L "$INSTALL_DIR/current" ] || fail "Current must be a release symlink"
EXISTING=""
if [ -n "$PREVIOUS" ]; then
    case "$PREVIOUS" in "$INSTALL_DIR"/releases/*) ;; *) fail "Current release points outside installation root";; esac
    release_name="${PREVIOUS#"$INSTALL_DIR/releases/"}"
    [[ "$release_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] && [ "$release_name" != . ] && [ "$release_name" != .. ] || fail "Current release path must be one direct child of releases"
    [ -d "$PREVIOUS" ] && [ ! -L "$PREVIOUS" ] && [ ! -L "$PREVIOUS/config" ] || fail "Current release/config must not escape through symlinks"
    [ -f "$PREVIOUS/config/koda_mcp.json" ] || fail "Existing current release config is missing"
    EXISTING="$PREVIOUS/config/koda_mcp.json"
fi
if [ -z "$EXISTING" ] && [ -n "$CONFIG_INPUT" ]; then EXISTING="$CONFIG_INPUT"; fi
if [ -z "$EXISTING" ] && [ -f "$INSTALL_DIR/koda_mcp.json" ]; then EXISTING="$INSTALL_DIR/koda_mcp.json"; fi
if [ -n "$OLD_CID" ] && [ -z "$EXISTING" ]; then
    EXISTING="$("${DOCKER[@]}" inspect --format '{{range .Mounts}}{{if eq .Destination "/run/secrets/koda_mcp.json"}}{{.Source}}{{end}}{{end}}' "$OLD_CID")"
    [ -n "$EXISTING" ] || fail "Existing KODA config mount cannot be adopted; provide --config and its matching --token-file"
fi
if [ -n "$EXISTING" ]; then
    [ -f "$EXISTING" ] && [ ! -L "$EXISTING" ] || fail "Existing config must be a regular non-symlink file"
    EXISTING="$(cd -- "$(dirname -- "$EXISTING")" && pwd -P)/$(basename -- "$EXISTING")"
fi
if [ -z "$ORIGIN" ] && [ -z "$EXISTING" ]; then
    [ "$NONINTERACTIVE" -eq 0 ] && [ -t 0 ] || fail "Fresh non-interactive install requires --origin and --token-file"
    read -r -p 'Open WebUI HTTPS origin (example https://webui.internal.example): ' ORIGIN
fi
if [ "$NONINTERACTIVE" -eq 1 ] && [ -z "$EXISTING" ] && [ -z "$TOKEN_INPUT" ]; then
    fail "Fresh non-interactive install requires --token-file with an existing mode 0600 raw token"
fi
TOKEN_PATH="$INSTALL_DIR/client-token.txt"
if [ -n "$TOKEN_INPUT" ]; then
    [ -f "$TOKEN_INPUT" ] && [ ! -L "$TOKEN_INPUT" ] || fail "Token input must be a regular file"
    TOKEN_INPUT="$(cd -- "$(dirname -- "$TOKEN_INPUT")" && pwd -P)/$(basename -- "$TOKEN_INPUT")"
    # Validate permissions/content with Python before copying; no raw token in arguments/output.
    "${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python \
        -v "$BUNDLE_DIR/helpers:/helpers:ro" -v "$TOKEN_INPUT:/input-token:ro" "$IMAGE" \
        -c 'import sys;sys.path.insert(0,"/helpers");from pathlib import Path;from airgap_config import read_token;read_token(Path("/input-token"))'
    if [ -f "$TOKEN_PATH" ] && ! cmp -s -- "$TOKEN_INPUT" "$TOKEN_PATH"; then
        fail "Existing client-token.txt differs; refusing implicit token rotation. Use its matching token or a separate install directory"
    fi
    if [ "$TOKEN_INPUT" != "$TOKEN_PATH" ]; then cp -- "$TOKEN_INPUT" "$TOKEN_PATH"; chmod 600 "$TOKEN_PATH"; fi
fi
if [ -n "$EXISTING" ] && [ ! -f "$TOKEN_PATH" ]; then
    [ "$NONINTERACTIVE" -eq 0 ] && [ -t 0 ] || fail "Existing config requires its matching original raw token via --token-file"
    read -r -s -p 'Existing Open WebUI raw bearer token (hidden): ' RAW_TOKEN
    printf '\n' >&2
    printf '%s\n' "$RAW_TOKEN" | "${DOCKER[@]}" run --rm --pull never -i --platform linux/amd64 --network none --user 0:0 --entrypoint python \
        -v "$INSTALL_DIR:/install" -v "$BUNDLE_DIR/helpers:/helpers:ro" "$IMAGE" -c 'import os,sys;from pathlib import Path;sys.path.insert(0,"/helpers");from airgap_config import write_private,read_token;p=Path("/install/client-token.txt");write_private(p,sys.stdin.buffer.read(4098));read_token(p);os.chown(p,int(sys.argv[1]),int(sys.argv[2]))' "$(id -u)" "$(id -g)"
    unset RAW_TOKEN
fi
STAMP="$(date -u +%Y%m%dT%H%M%SZ)-$$"
RELEASE="$INSTALL_DIR/releases/$VERSION-$STAMP"
mkdir -p -- "$RELEASE"
# Runtime needs no wheelhouse, image archive, source tree or copied documentation.
mkdir -p -- "$RELEASE/config" "$RELEASE/deploy" "$RELEASE/helpers" "$RELEASE/metadata"
cp -- "$BUNDLE_DIR/doctor.sh" "$RELEASE/doctor.sh"
cp -- "$BUNDLE_DIR/helpers/airgap_config.py" "$BUNDLE_DIR/helpers/airgap_probe.py" "$RELEASE/helpers/"
cp -- "$BUNDLE_DIR/deploy/compose.yaml" "$RELEASE/deploy/compose.yaml"
cp -- "$BUNDLE_DIR/metadata/release.json" "$RELEASE/metadata/release.json"
OWNER_UID="$(id -u)"
OWNER_GID="$(id -g)"
LEGACY_ROLLBACK=""
if [ -n "$OLD_CID" ] && [ -z "$PREVIOUS" ]; then
    LEGACY_ROLLBACK="$RELEASE/legacy-rollback"
    mkdir -p "$LEGACY_ROLLBACK"
    LEGACY_LINES="$("${DOCKER[@]}" inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}{{println}}{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$OLD_CID")"
    LEGACY=(); while IFS= read -r value; do LEGACY+=("$value"); done <<< "$LEGACY_LINES"
    [ "${#LEGACY[@]}" -eq 2 ] && [ -d "${LEGACY[0]}" ] && [ -n "${LEGACY[1]}" ] || fail "Cannot safely snapshot legacy deployment. Existing server untouched; supply its original Compose metadata before upgrade"
    printf 'KODA_MCP_IMAGE="%s"\nKODA_MCP_CONFIG_PATH="%s"\n' "$OLD_IMAGE_ID" "$EXISTING" > "$LEGACY_ROLLBACK/resolve.env"
    LEGACY_COMPOSE=(compose --project-directory "${LEGACY[0]}" -p "$PROJECT")
    LEGACY_ENV_LABEL="$("${DOCKER[@]}" inspect --format '{{index .Config.Labels "com.docker.compose.project.environment_file"}}' "$OLD_CID")"
    if [ -n "$LEGACY_ENV_LABEL" ] && [ "$LEGACY_ENV_LABEL" != '<no value>' ]; then
        IFS=',' read -r -a LEGACY_ENV_FILES <<< "$LEGACY_ENV_LABEL"
        for value in "${LEGACY_ENV_FILES[@]}"; do
            [[ "$value" = /* ]] && [ -f "$value" ] || fail "Legacy explicit environment file unavailable; existing server untouched: $value"
            LEGACY_COMPOSE+=(--env-file "$value")
        done
    else
        [ ! -f "${LEGACY[0]}/.env" ] || LEGACY_COMPOSE+=(--env-file "${LEGACY[0]}/.env")
    fi
    LEGACY_COMPOSE+=(--env-file "$LEGACY_ROLLBACK/resolve.env")
    IFS=',' read -r -a LEGACY_FILES <<< "${LEGACY[1]}"
    for value in "${LEGACY_FILES[@]}"; do [ -f "$value" ] || fail "Legacy Compose source unavailable: $value"; LEGACY_COMPOSE+=(-f "$value"); done
    # Resolve interpolation with the existing immutable image/config. No other service is recreated.
    "${DOCKER[@]}" "${LEGACY_COMPOSE[@]}" config > "$LEGACY_ROLLBACK/compose.yaml" || fail "Legacy Compose cannot be resolved; existing server untouched"
    printf 'services:\n  koda-mcp:\n    image: "%s"\n' "$OLD_IMAGE_ID" > "$LEGACY_ROLLBACK/image.override.yaml"
fi
CONFIG_ARGS=(create --output "/install/releases/$VERSION-$STAMP/config/koda_mcp.json" --token /install/client-token.txt --owner-uid "$OWNER_UID" --owner-gid "$OWNER_GID")
[ -z "$ORIGIN" ] || CONFIG_ARGS+=(--origin "$ORIGIN")
if [ -n "$PUBLIC_HOST" ]; then CONFIG_ARGS+=(--host "$PUBLIC_HOST"); elif [ -n "$EXISTING" ]; then CONFIG_ARGS+=(--host ''); fi
[ -z "$EXISTING" ] || CONFIG_ARGS+=(--existing /existing-config)
CONFIG_RUN=(run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python -v "$INSTALL_DIR:/install" -v "$RELEASE/helpers:/helpers:ro")
[ -z "$EXISTING" ] || CONFIG_RUN+=(-v "$EXISTING:/existing-config:ro")
"${DOCKER[@]}" "${CONFIG_RUN[@]}" "$IMAGE" /helpers/airgap_config.py "${CONFIG_ARGS[@]}"
CONFIG_PATH="$RELEASE/config/koda_mcp.json"
# Validate permissions and parser using exactly the production UID.
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 10001:10001 --entrypoint python \
    -v "$CONFIG_PATH:/run/secrets/koda_mcp.json:ro" "$IMAGE" \
    -c 'from koda_mcp.server import load_config;load_config();print("Production UID config validation passed")'
# Two concurrent scans need two CPUs; a 1-CPU host keeps the former single scan.
SCAN_CPUS=1
[ "$("${DOCKER[@]}" info --format '{{.NCPU}}' 2>/dev/null || echo 1)" -ge 2 ] 2>/dev/null && SCAN_CPUS=2
printf 'KODA_MCP_IMAGE="%s"\nKODA_MCP_CONFIG_PATH="%s"\nKODA_MCP_CPUS="%s"\n' "$IMAGE_ID" "$CONFIG_PATH" "$SCAN_CPUS" > "$RELEASE/deploy/runtime.env"
echo "Concurrent scans: $SCAN_CPUS (CPUs: $SCAN_CPUS)"
compose() { "${DOCKER[@]}" compose --env-file "$RELEASE/deploy/runtime.env" --project-directory "$RELEASE" -p "$PROJECT" -f "$RELEASE/deploy/compose.yaml" "$@"; }
compose config --quiet
STARTED=0
SUCCESS=0
on_exit() {
    result=$?
    if [ "$result" -ne 0 ] && [ "$STARTED" -eq 1 ] && [ "$SUCCESS" -eq 0 ]; then
        printf 'Installation failed. Release and configuration retained: %s\n' "$RELEASE" >&2
        if [ -n "$PREVIOUS" ]; then
            printf 'Restoring previous KODA release: %s\n' "$PREVIOUS" >&2
            "${DOCKER[@]}" compose --env-file "$PREVIOUS/deploy/runtime.env" --project-directory "$PREVIOUS" -p "$PROJECT" -f "$PREVIOUS/deploy/compose.yaml" up -d --pull never --no-build --no-deps --force-recreate koda-mcp >&2 || true
        elif [ -n "$LEGACY_ROLLBACK" ]; then
            printf 'Restoring immutable legacy KODA image %s\n' "$OLD_IMAGE_ID" >&2
            "${DOCKER[@]}" compose --project-directory "${LEGACY[0]}" -p "$PROJECT" -f "$LEGACY_ROLLBACK/compose.yaml" -f "$LEGACY_ROLLBACK/image.override.yaml" up -d --pull never --no-build --no-deps --force-recreate koda-mcp >&2 || true
        else
            compose stop koda-mcp >/dev/null 2>&1 || true
        fi
    fi
    exit "$result"
}
trap on_exit EXIT
STARTED=1
compose up -d --pull never --no-build --no-deps --force-recreate koda-mcp
CID="$(compose ps -q koda-mcp)"
[ -n "$CID" ] || fail "KODA container was not created"
healthy=0
for attempt in $(seq 1 45); do
    state="$("${DOCKER[@]}" inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$CID")"
    case "$state" in 'running healthy') healthy=1; break;; exited*|dead*) break;; esac
    sleep 2
done
[ "$healthy" -eq 1 ] || fail "KODA did not become healthy. Inspect docker logs $CID; config permissions and worker errors are common causes"
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network "container:$CID" --user 0:0 --entrypoint python \
    -v "$CONFIG_PATH:/run/secrets/koda_mcp.json:ro" -v "$TOKEN_PATH:/run/client-token.txt:ro" \
    -v "$RELEASE/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_probe.py --token /run/client-token.txt \
    > "$RELEASE/probe-result.json"
printf '%s\n' 'Health, authentication boundaries and all five MCP tools passed.'
ACTUAL_HOST="$("${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python -v "$CONFIG_PATH:/config:ro" "$IMAGE" -c 'import json;print(json.load(open("/config"))["public_host"])')"
NETWORK="$("${DOCKER[@]}" network ls --filter "label=com.docker.compose.project=$PROJECT" --filter 'label=com.docker.compose.network=koda_internal' --format '{{.Name}}')"
[ -n "$NETWORK" ] && [[ "$NETWORK" != *$'\n'* ]] || fail "Cannot uniquely identify KODA internal network"
OPENWEBUI_STATUS=skipped
if [ "$SKIP_OPENWEBUI" -eq 0 ]; then
    if [ -z "$OPENWEBUI" ]; then
        candidates="$("${DOCKER[@]}" ps --format '{{.ID}} {{.Names}} {{.Image}}' | awk 'tolower($0) ~ /open[-_]?webui/ {print $1}')"
        if [ -n "$candidates" ] && [[ "$candidates" != *$'\n'* ]]; then OPENWEBUI="$candidates";
        else fail "Open WebUI not uniquely identified. Pass --openwebui-container NAME, or --skip-openwebui for standalone use"; fi
    fi
    [ "$("${DOCKER[@]}" inspect --format '{{.State.Running}}' "$OPENWEBUI")" = true ] || fail "Open WebUI is not running"
    # Safe additive attachment: never detach existing networks.
    if ! "${DOCKER[@]}" inspect --format '{{json .NetworkSettings.Networks}}' "$OPENWEBUI" | grep -Fq "\"$NETWORK\""; then
        "${DOCKER[@]}" network connect "$NETWORK" "$OPENWEBUI"
    fi
    "${DOCKER[@]}" exec "$OPENWEBUI" python -c 'import sys,urllib.request,urllib.error; r=urllib.request.Request("http://koda-mcp:8766/mcp",headers={"Host":sys.argv[1]});opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));
try: opener.open(r,timeout=10)
except urllib.error.HTTPError as e:
 print("Open WebUI to KODA HTTP",e.code);sys.exit(0 if e.code==401 else 1)
else: sys.exit(1)' "$ACTUAL_HOST"
    OPENWEBUI_STATUS=live_attachment_persistence_pending
    "${DOCKER[@]}" inspect --format '{"Config":{"Labels":{{json .Config.Labels}}},"NetworkSettings":{"Networks":{{json .NetworkSettings.Networks}}}}' "$OPENWEBUI" > "$RELEASE/openwebui-inspect.json"
    # Extract only non-secret Compose labels/network identity; never persist full inspect env.
    "${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python \
        -v "$RELEASE:/release" "$IMAGE" -c 'import json;from pathlib import Path;p=Path("/release/openwebui-inspect.json");d=json.loads(p.read_text());p.write_text(json.dumps({"Config":{"Labels":d.get("Config",{}).get("Labels",{})},"NetworkSettings":d.get("NetworkSettings",{})}))'
    # Network labels permit retaining implicit default and manually attached external networks.
    "${DOCKER[@]}" network inspect $("${DOCKER[@]}" inspect --format '{{range $name, $v := .NetworkSettings.Networks}}{{$name}} {{end}}' "$OPENWEBUI") > "$RELEASE/openwebui-networks.json"
    "${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python \
        -v "$RELEASE:/release" "$IMAGE" -c 'import json;from pathlib import Path;p=Path("/release/openwebui-inspect.json");d=json.loads(p.read_text());d["_network_labels"]={n["Name"]:n.get("Labels",{}) for n in json.loads(Path("/release/openwebui-networks.json").read_text())};p.write_text(json.dumps(d))'
    if "${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python \
        -v "$INSTALL_DIR:/install" -v "$RELEASE/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_config.py attachment \
        --inspect "/install/releases/$VERSION-$STAMP/openwebui-inspect.json" --network "$NETWORK" --output /install/openwebui-network.override.json --host-output "$INSTALL_DIR/openwebui-network.override.json" --owner-uid "$OWNER_UID" --owner-gid "$OWNER_GID" \
        > "$INSTALL_DIR/openwebui-compose.json"; then
        if [ "$PERSIST_OPENWEBUI" -eq 1 ]; then
            # Obtain one safe argument per line, not source/eval. Compose files stay on host.
            ATTACH_LINES="$("${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python -v "$INSTALL_DIR:/install:ro" "$IMAGE" -c 'import json;d=json.load(open("/install/openwebui-compose.json"));print(d["project"]);print(d["working_dir"]);print(d["service"]);print(len(d["env_files"]));[print(p) for p in d["env_files"]];print("\n".join(d["config_files"]))')"
            ATTACH=()
            while IFS= read -r value; do ATTACH+=("$value"); done <<< "$ATTACH_LINES"
            [ "${#ATTACH[@]}" -ge 5 ] || fail "Incomplete Open WebUI Compose metadata"
            [[ "${ATTACH[3]}" =~ ^[0-9]+$ ]] || fail "Invalid Open WebUI environment file count"
            ENV_END=$((4+ATTACH[3]))
            [ "${#ATTACH[@]}" -gt "$ENV_END" ] || fail "Open WebUI owner Compose source absent"
            OPEN_ARGS=(compose --project-directory "${ATTACH[1]}" -p "${ATTACH[0]}")
            for ((i=4; i<ENV_END; i++)); do
                [[ "${ATTACH[$i]}" = /* ]] && [ -f "${ATTACH[$i]}" ] || fail "Open WebUI explicit environment file absent: ${ATTACH[$i]}"
                OPEN_ARGS+=(--env-file "${ATTACH[$i]}")
            done
            for ((i=ENV_END; i<${#ATTACH[@]}; i++)); do [ -f "${ATTACH[$i]}" ] || fail "Open WebUI Compose source absent: ${ATTACH[$i]}"; OPEN_ARGS+=(-f "${ATTACH[$i]}"); done
            OPEN_ARGS+=(-f "$INSTALL_DIR/openwebui-network.override.json")
            { printf '#!/usr/bin/env bash\nset -euo pipefail\n'; printf '%q ' "${DOCKER[@]}" "${OPEN_ARGS[@]}"; printf '"$@"\n'; } > "$INSTALL_DIR/openwebui-compose.sh"
            chmod 700 "$INSTALL_DIR/openwebui-compose.sh"
            "${DOCKER[@]}" "${OPEN_ARGS[@]}" config --quiet
            "${DOCKER[@]}" "${OPEN_ARGS[@]}" up -d --pull never --no-build --no-deps "${ATTACH[2]}"
            OPENWEBUI="$("${DOCKER[@]}" "${OPEN_ARGS[@]}" ps -q "${ATTACH[2]}")"
            OPENWEBUI_STATUS=compose_launcher_required
            # Future owner redeployments must use this exact saved override; plain compose may drop it.
            for attempt in $(seq 1 30); do
                if "${DOCKER[@]}" exec "$OPENWEBUI" python -c 'import sys,urllib.request,urllib.error;r=urllib.request.Request("http://koda-mcp:8766/mcp",headers={"Host":sys.argv[1]});o=urllib.request.build_opener(urllib.request.ProxyHandler({}));
try:o.open(r,timeout=5)
except urllib.error.HTTPError as e:sys.exit(0 if e.code==401 else 1)
else:sys.exit(1)' "$ACTUAL_HOST"; then break; fi
                [ "$attempt" -lt 30 ] || fail "Open WebUI reachability failed after recreation"
                sleep 2
            done
        fi
    else
        rm -f "$INSTALL_DIR/openwebui-compose.json"
        printf '%s\n' 'Open WebUI live connection passed. Persistent Compose metadata unavailable; maintain the generated connection in its owner deployment.' >&2
    fi
fi
if [ -n "$OPENWEBUI" ]; then OPENWEBUI="$("${DOCKER[@]}" inspect --format '{{.Name}}' "$OPENWEBUI")"; OPENWEBUI="${OPENWEBUI#/}"; fi
# One helper publishes state/current, restoring the old link if state commit fails.
"${DOCKER[@]}" run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python \
    -v "$INSTALL_DIR:/install" -v "$RELEASE/helpers:/helpers:ro" "$IMAGE" /helpers/airgap_config.py activate \
    --root /install --release "$RELEASE" --owner-uid "$OWNER_UID" --owner-gid "$OWNER_GID" \
    --version "$VERSION" --project "$PROJECT" --image "$IMAGE_ID" --network "$NETWORK" \
    --openwebui-container "$OPENWEBUI" --openwebui-status "$OPENWEBUI_STATUS" --previous-release "$PREVIOUS"
SUCCESS=1
# Cleanup is intentionally outside the deployment/rollback transaction. A
# cleanup failure must never replace a successfully verified running service.
cleanup_after_success() {
    printf '{"schema_version":"koda-cleanup-1","status":"in_progress"}\n' > "$INSTALL_DIR/cleanup-result.json" || return 1
    CONTAINER_IDS="$("${DOCKER[@]}" ps -aq)" || return 1
    : > "$RELEASE/cleanup-containers.jsonl"
    if [ -n "$CONTAINER_IDS" ]; then
        while IFS= read -r container_id; do
            "${DOCKER[@]}" inspect --format '{"Id":{{json .Id}},"Image":{{json .Image}},"Mounts":{{json .Mounts}},"Labels":{"com.docker.compose.project.working_dir":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},"com.docker.compose.project.config_files":{{json (index .Config.Labels "com.docker.compose.project.config_files")}},"com.docker.compose.project.environment_file":{{json (index .Config.Labels "com.docker.compose.project.environment_file")}}}}' "$container_id" >> "$RELEASE/cleanup-containers.jsonl" || return 1
        done <<< "$CONTAINER_IDS"
    fi
    IMAGE_IDS="$("${DOCKER[@]}" image ls -aq --no-trunc | awk '!seen[$0]++')" || return 1
    : > "$RELEASE/cleanup-images.jsonl"
    if [ -n "$IMAGE_IDS" ]; then
        while IFS= read -r image_id; do
            "${DOCKER[@]}" image inspect --format '{"Id":{{json .Id}},"RepoTags":{{json .RepoTags}},"Size":{{json .Size}}}' "$image_id" >> "$RELEASE/cleanup-images.jsonl" || return 1
        done <<< "$IMAGE_IDS"
    fi
    CLEANUP_RUN=(run --rm --pull never --platform linux/amd64 --network none --user 0:0 --entrypoint python -v "$INSTALL_DIR:/install" -v "$RELEASE/helpers:/helpers:ro")
    IMAGE_REPOSITORY="${IMAGE%:*}"
    "${DOCKER[@]}" "${CLEANUP_RUN[@]}" "$IMAGE_ID" /helpers/airgap_config.py cleanup-prepare \
        --root /install --host-root "$INSTALL_DIR" --current-release "$RELEASE" --current-image "$IMAGE_ID" \
        --old-image "$OLD_IMAGE_ID" --repository "$IMAGE_REPOSITORY" \
        --containers "/install/releases/$VERSION-$STAMP/cleanup-containers.jsonl" \
        --images "/install/releases/$VERSION-$STAMP/cleanup-images.jsonl" \
        --plan "/install/releases/$VERSION-$STAMP/cleanup-plan.json" --output /install/cleanup-result.json \
        --owner-uid "$OWNER_UID" --owner-gid "$OWNER_GID" || return 1
    "${DOCKER[@]}" "${CLEANUP_RUN[@]}" "$IMAGE_ID" /helpers/airgap_config.py cleanup-references \
        "/install/releases/$VERSION-$STAMP/cleanup-plan.json" > "$RELEASE/cleanup-references.txt" || return 1
    : > "$RELEASE/cleanup-image-events.tsv"
    while IFS=$'\t' read -r image_id reference; do
        [ -n "$reference" ] || continue
        # Recheck all running/stopped containers immediately before each remove.
        # Docker's non-forced removal remains the final race-safety boundary.
        if ! fresh_references="$("${DOCKER[@]}" ps -a --filter "ancestor=$image_id" --format '{{.ID}}')"; then
            printf 'failed\t%s\n' "$reference" >> "$RELEASE/cleanup-image-events.tsv"
            continue
        fi
        if [ -n "$fresh_references" ]; then
            printf 'protected\t%s\n' "$reference" >> "$RELEASE/cleanup-image-events.tsv"
            continue
        fi
        if "${DOCKER[@]}" image rm --no-prune "$reference" >/dev/null 2>&1; then
            printf 'removed\t%s\n' "$reference" >> "$RELEASE/cleanup-image-events.tsv"
        else
            printf 'failed\t%s\n' "$reference" >> "$RELEASE/cleanup-image-events.tsv"
        fi
    done < "$RELEASE/cleanup-references.txt"
    "${DOCKER[@]}" "${CLEANUP_RUN[@]}" "$IMAGE_ID" /helpers/airgap_config.py cleanup-finish \
        --output /install/cleanup-result.json --events "/install/releases/$VERSION-$STAMP/cleanup-image-events.tsv" \
        --owner-uid "$OWNER_UID" --owner-gid "$OWNER_GID" || return 1
    rm -f -- "$RELEASE/cleanup-containers.jsonl" "$RELEASE/cleanup-images.jsonl" "$RELEASE/cleanup-plan.json" \
        "$RELEASE/cleanup-references.txt" "$RELEASE/cleanup-image-events.tsv" \
        "$RELEASE/openwebui-inspect.json" "$RELEASE/openwebui-networks.json"
}
if ! cleanup_after_success; then
    # Preserve completed partial results even if Docker became unavailable.
    { printf '{"schema_version":"koda-cleanup-1","status":"partial","execution_error":"cleanup_command_failed","partial_result":'; cat "$INSTALL_DIR/cleanup-result.json"; printf '}\n'; } > "$INSTALL_DIR/cleanup-result.failed.tmp"
    chmod 600 "$INSTALL_DIR/cleanup-result.failed.tmp"
    mv -f "$INSTALL_DIR/cleanup-result.failed.tmp" "$INSTALL_DIR/cleanup-result.json"
    printf 'Cleanup incomplete; verified service retained. Details: %s/cleanup-result.json\n' "$INSTALL_DIR" >&2
fi
printf 'Installed and verified: %s\nToken file (secret; do not share): %s\nOpen WebUI network state: %s\n' "$RELEASE" "$TOKEN_PATH" "$OPENWEBUI_STATUS"
if [ "$OPENWEBUI_STATUS" = compose_launcher_required ]; then
    printf 'Future Open WebUI redeployments must use: %s/openwebui-compose.sh up -d --pull never --no-build\n' "$INSTALL_DIR"
fi
printf 'Configured MCP Host: %s\nOpen WebUI MCP URL with matching Host: http://%s/mcp\n' "$ACTUAL_HOST" "$ACTUAL_HOST"
if [ "$ACTUAL_HOST" != koda-mcp:8766 ]; then
    printf '%s\n' 'Preserved custom Host. Route this hostname to KODA port 8766, or use the existing HTTPS reverse-proxy URL with the same authority. A plain http://koda-mcp:8766/mcp request without a Host override is rejected (421).'
fi
printf 'Run diagnostics: %s/doctor.sh --install-dir %s\n' "$RELEASE" "$INSTALL_DIR"
