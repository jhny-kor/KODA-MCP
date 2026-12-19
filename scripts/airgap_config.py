#!/usr/bin/env python3
"""Offline installer helpers. Run with the bundled image, never with host Python."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import secrets
import shutil
import stat
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


def exact_origin(value: str) -> str:
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Origin must be an exact HTTPS origin") from exc
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path or parsed.query or parsed.fragment or "*" in value
            or any(c.isspace() or ord(c) < 32 for c in value)):
        raise ValueError("Origin must be an exact HTTPS origin, without path or trailing slash")
    return value


def public_host(value: str) -> str:
    if (not value or not value.isascii() or any(c.isspace() or c in "/?*\\#@" or ord(c) < 32 for c in value)):
        raise ValueError("Public host must be a hostname with optional port, without URL scheme/path")
    return value


def read_token(path: Path) -> str:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096:
            raise ValueError("Token file must be a regular mode 0600 file, at most 4096 bytes")
        raw = handle.read(4097)
    try:
        token = raw.decode("ascii").rstrip("\r\n")
    except UnicodeError as exc:
        raise ValueError("Token must contain printable ASCII") from exc
    if len(token) < 32 or len(token) > 4096 or any(ord(c) < 33 or ord(c) > 126 for c in token):
        raise ValueError("Token must be 32-4096 printable ASCII characters without spaces")
    return token


def write_private(path: Path, value: bytes, uid: int | None = None, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + secrets.token_hex(6))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(value)
            os.fchmod(handle.fileno(), mode)
            if uid is not None:
                os.fchown(handle.fileno(), uid, uid)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def create_config(output: Path, token_path: Path, origin: str | None, host: str,
                  existing: Path | None = None, owner_uid: int = 0, owner_gid: int = 0) -> None:
    if existing:
        document = json.loads(existing.read_text())
        origin = origin or document["allowed_origins"][0]
        host = host or document["public_host"]
    else:
        document = None
    exact_origin(origin or "")
    public_host(host)
    if not token_path.exists():
        if existing:
            raise ValueError("Existing config requires its original raw token file; hashes cannot recover tokens")
        write_private(token_path, (secrets.token_urlsafe(48) + "\n").encode())
        os.chown(token_path, owner_uid, owner_gid)
    token = read_token(token_path)
    digest = hashlib.sha256(token.encode()).hexdigest()
    if document is not None:
        if host != document["public_host"] or origin not in document["allowed_origins"]:
            raise ValueError("Existing config host/origin differs; preserve it or install with a separate project/directory")
        if not any(t.get("enabled") and secrets.compare_digest(t.get("token_sha256", ""), digest) for t in document["tokens"]):
            raise ValueError("Token does not authenticate against existing config")
    else:
        document = {"public_host": host, "allowed_origins": [origin], "tokens": [
            {"id": "openwebui-service", "token_sha256": digest, "enabled": True}]}
    write_private(output, (json.dumps(document, indent=2) + "\n").encode(), uid=10001, mode=0o400)


def add_token(config: Path, token_id: str, token_path: Path, owner_uid: int, owner_gid: int) -> bool:
    """Register one extra client token; reuse its raw file so re-runs are idempotent."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", token_id):
        raise ValueError("Token ID must be 1-64 letters, digits, dot, underscore or hyphen")
    if not token_path.exists():
        write_private(token_path, (secrets.token_urlsafe(48) + "\n").encode())
        os.chown(token_path, owner_uid, owner_gid)
    digest = hashlib.sha256(read_token(token_path).encode()).hexdigest()
    document = json.loads(config.read_text())
    for record in document["tokens"]:
        same_digest = secrets.compare_digest(record["token_sha256"], digest)
        if record["id"] == token_id:
            if same_digest and record["enabled"]:
                return False
            raise ValueError("Token ID already exists with a different or disabled token; choose another ID")
        if same_digest:
            raise ValueError("Token is already registered under another ID")
    document["tokens"].append({"id": token_id, "token_sha256": digest, "enabled": True})
    write_private(config, (json.dumps(document, indent=2) + "\n").encode(), uid=10001, mode=0o400)
    return True


def remove_token(config: Path, token_id: str, keep: Path | None = None) -> bool:
    """Drop one extra client token (e.g. the shared PC token once PCs use Open WebUI keys)."""
    if token_id == "openwebui-service":
        raise ValueError("The Open WebUI service token cannot be removed here")
    document = json.loads(config.read_text())
    if "openwebui_api_keys" not in document:
        raise ValueError("Enable Open WebUI API keys before removing a PC token")
    kept = [record for record in document["tokens"] if record["id"] != token_id]
    if len(kept) == len(document["tokens"]):
        return False
    if keep is not None:
        digest = hashlib.sha256(read_token(keep).encode()).hexdigest()
        if any(secrets.compare_digest(record["token_sha256"], digest) for record in document["tokens"] if record["id"] == token_id):
            raise ValueError("This token is the Open WebUI service token; refusing to remove it")
    if not any(record.get("enabled") for record in kept):
        raise ValueError("Removing this token would leave no enabled token")
    document["tokens"] = kept
    write_private(config, (json.dumps(document, indent=2) + "\n").encode(), uid=10001, mode=0o400)
    return True


def set_openwebui_keys(config: Path, url: str, roles: list[str]) -> bool:
    """Let personal Open WebUI API keys (sk-...) authenticate; KODA asks Open WebUI who owns each key."""
    from koda_mcp.server import _openwebui_key_config  # validated exactly as the server will load it
    try:
        settings = _openwebui_key_config({"url": url, "allowed_roles": roles})
    except RuntimeError as exc:
        raise ValueError(str(exc)) from None
    wanted = {"url": settings.url, "allowed_roles": list(settings.allowed_roles)}
    document = json.loads(config.read_text())
    if document.get("openwebui_api_keys") == wanted:
        return False
    document["openwebui_api_keys"] = wanted
    write_private(config, (json.dumps(document, indent=2) + "\n").encode(), uid=10001, mode=0o400)
    return True


def release_metadata(path: Path) -> dict:
    document = json.loads(path.read_text())
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", document.get("version", "")):
        raise ValueError("Invalid release version")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]*", document.get("image_tag", "")):
        raise ValueError("Invalid release image tag")
    expected = "image/koda-mcp-security-" + document["version"] + "-amd64.tar"
    if document.get("image_file") != expected:
        raise ValueError("Invalid release image file")
    for key in ("image_id", "image_config_sha256"):
        if key in document and not re.fullmatch(r"sha256:[a-f0-9]{64}", document[key]):
            raise ValueError("Invalid release image ID")
    return document


def validate_image_id(document: dict, observed: str) -> None:
    # Docker's classic store reports the config digest; containerd may report an
    # OCI index digest. Both identities are fixed by the verified image archive.
    expected = {document.get("image_id"), document.get("image_config_sha256")}
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", observed) or observed not in expected:
        raise ValueError("Loaded image ID does not match release metadata")


def check_project(state_path: Path, project: str) -> None:
    if state_path.is_symlink():
        raise ValueError("Installation state must not be a symlink")
    if state_path.exists():
        document = json.loads(state_path.read_text())
        if document.get("project") != project:
            raise ValueError("Saved installation project differs from --project; use the original project or a separate installation directory")


def activate_release(root: Path, release: str, state: dict, owner_uid: int, owner_gid: int) -> None:
    """Publish current/state together; restore the previous link if state commit fails."""
    current = root / "current"
    state_path = root / "state.json"
    previous_link = os.readlink(current) if current.is_symlink() else None
    if current.exists() and previous_link is None:
        raise ValueError("Current must be a release symlink")
    temporary_state = root / (".state-" + secrets.token_hex(8))
    temporary_link = root / (".current-" + secrets.token_hex(8))
    replaced_link = False
    try:
        write_private(temporary_state, (json.dumps(state, indent=2) + "\n").encode())
        os.chown(temporary_state, owner_uid, owner_gid)
        os.symlink(release, temporary_link)
        os.lchown(temporary_link, owner_uid, owner_gid)
        os.replace(temporary_link, current)
        replaced_link = True
        os.replace(temporary_state, state_path)
    except BaseException:
        if replaced_link:
            if previous_link is None:
                current.unlink(missing_ok=True)
            else:
                os.symlink(previous_link, temporary_link)
                os.replace(temporary_link, current)
        raise
    finally:
        temporary_state.unlink(missing_ok=True)
        temporary_link.unlink(missing_ok=True)


def compose_attachment(inspect: dict, network: str, destination: Path, host_output: str | None = None,
                       owner_uid: int | None = None, owner_gid: int | None = None) -> dict:
    """Write an additive Compose override; retain all existing service networks."""
    labels = inspect.get("Config", {}).get("Labels", {}) or {}
    service = labels.get("com.docker.compose.service", "")
    project = labels.get("com.docker.compose.project", "")
    working_dir = labels.get("com.docker.compose.project.working_dir", "")
    config_files = labels.get("com.docker.compose.project.config_files", "").split(",")
    env_label = labels.get("com.docker.compose.project.environment_file", "") or ""
    env_files = list(dict.fromkeys(os.path.normpath(p) for p in env_label.split(","))) if env_label else []
    if any(not Path(p).is_absolute() or "\n" in p or "\r" in p for p in env_files):
        raise ValueError("Open WebUI explicit environment files must have absolute paths")
    if not all((service, project, working_dir, config_files[0])):
        raise ValueError("Open WebUI has no complete Compose labels; live attachment requires manual persistence")
    if not Path(working_dir).is_absolute() or any(not Path(p).is_absolute() for p in config_files):
        raise ValueError("Open WebUI Compose metadata paths must be absolute")
    managed_override = os.path.normpath(host_output or str(destination))
    # Compose labels include a previously applied generated override. Reusing it
    # as an owner source duplicates -f entries on every installation.
    config_files = list(dict.fromkeys(os.path.normpath(p) for p in config_files
                                    if os.path.normpath(p) != managed_override))
    if not config_files:
        raise ValueError("Open WebUI owner Compose source is missing")
    override: dict[str, Any] = {"services": {service: {"networks": {"koda_airgap": {}}}},
                "networks": {"koda_airgap": {"external": True, "name": network}}}
    # Existing Compose network maps merge additively. A service which omitted networks
    # implicitly used default; introducing networks would otherwise remove default.
    # Include all actual Compose networks under their original logical keys.
    networks = inspect.get("NetworkSettings", {}).get("Networks", {})
    network_labels = inspect.get("_network_labels", {})
    for actual in networks:
        logical = network_labels.get(actual, {}).get("com.docker.compose.network")
        network_project = network_labels.get(actual, {}).get("com.docker.compose.project")
        if network_project == project and logical:
            override["services"][service]["networks"][logical] = {}
        elif actual != network:
            # Standalone external attachments must be preserved as well.
            key = "retained_" + hashlib.sha256(actual.encode()).hexdigest()[:12]
            override["services"][service]["networks"][key] = {}
            override["networks"][key] = {"external": True, "name": actual}
    write_private(destination, (json.dumps(override, indent=2) + "\n").encode())
    if owner_uid is not None and owner_gid is not None:
        os.chown(destination, owner_uid, owner_gid)
    return {"project": project, "service": service, "working_dir": working_dir,
            "config_files": config_files, "env_files": env_files, "override": str(destination)}


def _repository(reference: str) -> str:
    reference = reference.split("@", 1)[0]
    tail = reference.rsplit("/", 1)[-1]
    return reference.rsplit(":", 1)[0] if ":" in tail else reference


def _tree_bytes(path: Path) -> int:
    total = 0
    for folder, _, files in os.walk(path, followlinks=False):
        for name in files:
            item = Path(folder) / name
            if not item.is_symlink():
                try:
                    total += item.stat().st_size
                except FileNotFoundError:
                    pass
    return total


def _container_paths(containers: list[dict]) -> list[str]:
    paths: list[str] = []
    for container in containers:
        paths.extend(mount.get("Source", "") for mount in container.get("Mounts", []))
        labels = container.get("Labels", {}) or {}
        paths.append(labels.get("com.docker.compose.project.working_dir", ""))
        for key in ("com.docker.compose.project.config_files", "com.docker.compose.project.environment_file"):
            paths.extend((labels.get(key, "") or "").split(","))
    return [posixpath.normpath(path) for path in paths if isinstance(path, str) and path.startswith("/")]


def _mounted_subtree_exposes(candidate: str, containers: list[dict]) -> bool:
    # A bind/volume mount of a parent exposes every descendant. Compose's
    # working_dir/config paths, by contrast, only reference their own paths.
    for container in containers:
        for mount in container.get("Mounts", []):
            source = mount.get("Source", "")
            if not isinstance(source, str) or not source.startswith("/"):
                continue
            source = posixpath.normpath(source)
            if (candidate == source or candidate.startswith(source.rstrip("/") + "/")
                    or source.startswith(candidate.rstrip("/") + "/")):
                return True
    return False


def cleanup_plan(root: Path, host_root: str, current_release: str, current_image: str,
                 old_image: str, repository: str, containers: list[dict], images: list[dict]) -> dict:
    """Plan only owned releases/images; container references always take precedence."""
    if (root / "releases").is_symlink():
        raise ValueError("Cleanup refuses a symlinked releases directory")
    host_root = posixpath.normpath(host_root)
    current_relative = posixpath.relpath(current_release, host_root)
    if not re.fullmatch(r"releases/[A-Za-z0-9][A-Za-z0-9._-]*", current_relative):
        raise ValueError("Cleanup current release is outside managed releases")
    paths = _container_paths(containers)
    used_images = {container.get("Image") for container in containers}
    files: dict[str, list[dict[str, Any]]] = {"candidates": [], "protected": []}
    recorded_ids = {old_image} if old_image else set()
    releases = root / "releases"
    for release in sorted(releases.iterdir()):
        relative = "releases/" + release.name
        host_path = host_root + "/" + relative
        if relative == current_relative:
            continue
        reason = None
        if release.is_symlink():
            reason = "symlink"
        elif not release.is_dir() or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9._-]+", release.name):
            reason = "unmanaged_path"
        else:
            metadata = release / "metadata" / "release.json"
            if metadata.is_symlink() or (release / "metadata").is_symlink() or not metadata.is_file():
                reason = "unmanaged_path"
            else:
                try:
                    document = json.loads(metadata.read_text())
                    if not release.name.startswith(document["version"] + "-"):
                        reason = "unmanaged_path"
                    for key in ("image_id", "image_config_sha256"):
                        digest = document.get(key, "")
                        if re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
                            recorded_ids.add(digest)
                    env_path = release / "deploy" / "runtime.env"
                    if env_path.is_file() and not env_path.is_symlink() and not (release / "deploy").is_symlink():
                        for digest in re.findall(r'KODA_MCP_IMAGE="(sha256:[a-f0-9]{64})"', env_path.read_text()):
                            recorded_ids.add(digest)
                except (OSError, ValueError, KeyError, TypeError):
                    reason = "unmanaged_path"
        if reason is None and (_mounted_subtree_exposes(host_path, containers) or any(path == host_path or path.startswith(host_path + "/") for path in paths)):
            reason = "container_reference"
        if reason:
            files["protected"].append({"path": host_path, "reason": reason})
        else:
            files["candidates"].append({"path": host_path, "relative": relative, "bytes": _tree_bytes(release)})
    snapshot_relative = current_relative + "/legacy-rollback"
    snapshot = root / snapshot_relative
    snapshot_host = host_root + "/" + snapshot_relative
    if snapshot.exists() or snapshot.is_symlink():
        reason = "symlink" if snapshot.is_symlink() else None
        if reason is None and (_mounted_subtree_exposes(snapshot_host, containers) or any(path == snapshot_host or path.startswith(snapshot_host + "/") for path in paths)):
            reason = "container_reference"
        if reason:
            files["protected"].append({"path": snapshot_host, "reason": reason})
        else:
            files["candidates"].append({"path": snapshot_host, "relative": snapshot_relative, "bytes": _tree_bytes(snapshot)})
    image_plan: dict[str, list[dict[str, Any]]] = {"candidates": [], "protected": []}
    for image in images:
        image_id = image.get("Id", "")
        tags = image.get("RepoTags") or []
        own_tags = [tag for tag in tags if _repository(tag) == repository]
        if image_id not in recorded_ids and not own_tags and image_id != current_image:
            continue
        reason = None
        if image_id == current_image:
            reason = "current_image"
        elif image_id in used_images:
            reason = "container_reference"
        elif any(_repository(tag) != repository for tag in tags):
            reason = "shared_repository_tag"
        if reason:
            image_plan["protected"].append({"id": image_id, "references": tags, "reason": reason})
        else:
            image_plan["candidates"].append({"id": image_id, "references": own_tags or [image_id],
                                             "virtual_size_bytes": image.get("Size", 0)})
    return {"schema_version": "koda-cleanup-1", "current_release": current_release,
            "current_relative": current_relative, "current_image": current_image,
            "files": files, "images": image_plan,
            "image_size_notice": "Docker virtual image sizes include shared layers and are not measured reclaimed disk space"}


def cleanup_files(root: Path, plan: dict) -> dict:
    result: dict[str, Any] = {"removed": [], "failed": [], "removed_file_bytes": 0}
    for item in plan["files"]["candidates"]:
        relative = item["relative"]
        if (not re.fullmatch(r"releases/[A-Za-z0-9][A-Za-z0-9._-]*(?:/legacy-rollback)?", relative)
                or relative == plan.get("current_relative")):
            raise ValueError("Cleanup refuses a path outside old managed releases")
        target = root / relative
        if any(part.is_symlink() for part in (root / "releases", root / Path(relative).parts[0] / Path(relative).parts[1], target)):
            result["failed"].append({"path": item["path"], "reason": "symlink"})
            continue
        try:
            removed_bytes = _tree_bytes(target) if target.exists() else 0
            shutil.rmtree(target)
            result["removed"].append({"path": item["path"], "file_bytes": removed_bytes})
            result["removed_file_bytes"] += removed_bytes
        except OSError:
            result["failed"].append({"path": item["path"], "reason": "filesystem_error"})
    return result


def _read_json_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def cleanup_prepare(args) -> None:
    plan = cleanup_plan(args.root, args.host_root, args.current_release, args.current_image,
                        args.old_image, args.repository, _read_json_lines(args.containers), _read_json_lines(args.images))
    # Clear the temporary rollback pointer before removing its files. A failed
    # state update aborts cleanup while the previous release is still intact.
    state_path = args.root / "state.json"
    state = json.loads(state_path.read_text())
    state["previous_release"] = ""
    write_private(state_path, (json.dumps(state, indent=2) + "\n").encode())
    os.chown(state_path, args.owner_uid, args.owner_gid)
    result = {**plan, "status": "in_progress", "files": {**plan["files"], **cleanup_files(args.root, plan)}}
    for path, document in ((args.plan, plan), (args.output, result)):
        write_private(path, (json.dumps(document, indent=2) + "\n").encode())
        os.chown(path, args.owner_uid, args.owner_gid)


def cleanup_finish(args) -> None:
    result = json.loads(args.output.read_text())
    result["images"]["removed_references"] = []
    result["images"]["failed_references"] = []
    result["images"]["protected_references"] = []
    for line in args.events.read_text().splitlines():
        status, reference = line.split("\t", 1)
        key = {"removed": "removed_references", "protected": "protected_references"}.get(status, "failed_references")
        result["images"][key].append(reference)
    blocked = result["files"]["protected"] or [item for item in result["images"]["protected"] if item["reason"] != "current_image"]
    result["status"] = "partial" if blocked or result["files"]["failed"] or result["images"]["failed_references"] or result["images"]["protected_references"] else "completed"
    write_private(args.output, (json.dumps(result, indent=2) + "\n").encode())
    os.chown(args.output, args.owner_uid, args.owner_gid)
    print(json.dumps({"cleanup_status": result["status"], "removed_file_bytes": result["files"]["removed_file_bytes"],
                      "removed_image_references": len(result["images"]["removed_references"]),
                      "notice": result["image_size_notice"]}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("cleanup-prepare")
    prepare.add_argument("--root", type=Path, required=True)
    for field in ("host-root", "current-release", "current-image", "old-image", "repository"):
        prepare.add_argument("--" + field, required=True)
    for field in ("containers", "images", "plan", "output"):
        prepare.add_argument("--" + field, type=Path, required=True)
    prepare.add_argument("--owner-uid", type=int, required=True)
    prepare.add_argument("--owner-gid", type=int, required=True)
    references = commands.add_parser("cleanup-references")
    references.add_argument("plan", type=Path)
    finish = commands.add_parser("cleanup-finish")
    finish.add_argument("--output", type=Path, required=True)
    finish.add_argument("--events", type=Path, required=True)
    finish.add_argument("--owner-uid", type=int, required=True)
    finish.add_argument("--owner-gid", type=int, required=True)
    activate = commands.add_parser("activate")
    activate.add_argument("--root", type=Path, required=True)
    activate.add_argument("--release", required=True)
    activate.add_argument("--owner-uid", type=int, required=True)
    activate.add_argument("--owner-gid", type=int, required=True)
    for field in ("version", "project", "image", "network", "openwebui-container", "openwebui-status", "previous-release"):
        activate.add_argument("--" + field, required=True)
    state = commands.add_parser("check-project")
    state.add_argument("--state", type=Path, required=True)
    state.add_argument("--project", required=True)
    metadata = commands.add_parser("metadata")
    metadata.add_argument("path", type=Path)
    metadata.add_argument("--image-id")
    create = commands.add_parser("create")
    create.add_argument("--output", type=Path, required=True)
    create.add_argument("--token", type=Path, required=True)
    create.add_argument("--origin")
    create.add_argument("--host", default="koda-mcp:8766")
    create.add_argument("--existing", type=Path)
    create.add_argument("--owner-uid", type=int, default=0)
    create.add_argument("--owner-gid", type=int, default=0)
    token = commands.add_parser("add-token")
    token.add_argument("--config", type=Path, required=True)
    token.add_argument("--id", required=True)
    token.add_argument("--token", type=Path, required=True)
    token.add_argument("--owner-uid", type=int, required=True)
    token.add_argument("--owner-gid", type=int, required=True)
    remove = commands.add_parser("remove-token")
    remove.add_argument("--config", type=Path, required=True)
    remove.add_argument("--id", required=True)
    remove.add_argument("--keep", type=Path)
    keys = commands.add_parser("set-openwebui-keys")
    keys.add_argument("--config", type=Path, required=True)
    keys.add_argument("--url", required=True)
    keys.add_argument("--roles", default="admin,user")
    validate = commands.add_parser("validate")
    validate.add_argument("path", type=Path)
    validate.add_argument("--token", type=Path)
    attachment = commands.add_parser("attachment")
    attachment.add_argument("--inspect", type=Path, required=True)
    attachment.add_argument("--network", required=True)
    attachment.add_argument("--output", type=Path, required=True)
    attachment.add_argument("--host-output")
    attachment.add_argument("--owner-uid", type=int)
    attachment.add_argument("--owner-gid", type=int)
    args = parser.parse_args()
    if args.command == "cleanup-prepare":
        cleanup_prepare(args)
    elif args.command == "cleanup-references":
        plan = json.loads(args.plan.read_text())
        for image in plan["images"]["candidates"]:
            for reference in image["references"]:
                print(image["id"] + "\t" + reference)
    elif args.command == "cleanup-finish":
        cleanup_finish(args)
    elif args.command == "activate":
        state_document = {key: getattr(args, key) for key in ("version", "release", "project", "image", "network", "openwebui_container", "openwebui_status", "previous_release")}
        activate_release(args.root, args.release, state_document, args.owner_uid, args.owner_gid)
    elif args.command == "check-project":
        check_project(args.state, args.project)
    elif args.command == "metadata":
        doc = release_metadata(args.path)
        if args.image_id:
            validate_image_id(doc, args.image_id)
        print(doc["version"])
        print(doc["image_tag"])
        print(doc["image_file"])
    elif args.command == "create":
        create_config(args.output, args.token, args.origin, args.host, args.existing, args.owner_uid, args.owner_gid)
    elif args.command == "add-token":
        print("changed" if add_token(args.config, args.id, args.token, args.owner_uid, args.owner_gid) else "unchanged")
    elif args.command == "remove-token":
        print("changed" if remove_token(args.config, args.id, args.keep) else "unchanged")
    elif args.command == "set-openwebui-keys":
        print("changed" if set_openwebui_keys(args.config, args.url, args.roles.split(",")) else "unchanged")
    elif args.command == "validate":
        from koda_mcp.server import load_config
        config = load_config(args.path)
        if args.token:
            digest = hashlib.sha256(read_token(args.token).encode()).hexdigest()
            if not any(t.enabled and secrets.compare_digest(t.token_sha256, digest) for t in config.tokens):
                raise ValueError("Token does not authenticate")
        print(json.dumps({"public_host": config.public_host, "origin": config.allowed_origins[0]}))
    else:
        print(json.dumps(compose_attachment(json.loads(args.inspect.read_text()), args.network, args.output, args.host_output, args.owner_uid, args.owner_gid)))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, KeyError, json.JSONDecodeError) as exc:
        # Never print supplied token material or full input documents.
        print("airgap configuration failed: " + str(exc), file=sys.stderr)
        raise SystemExit(1)
