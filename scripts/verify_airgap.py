#!/usr/bin/env python3
"""Validate an air-gap archive, then verify its container and five MCP tools offline."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from airgap_package import LOCK, digest, regular_files, validate_wheels


def safe_path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if not name or path.is_absolute() or any(part in {"", ".", ".."} for part in name.split("/")) or "\\" in name or "\n" in name or "\r" in name:
        raise ValueError(f"unsafe archive/manifest path: {name!r}")
    return path


def extract_archive(archive: Path, destination: Path) -> Path:
    roots = set()
    seen = set()
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        if len(members) > 50000:
            raise ValueError("archive contains too many entries")
        for member in members:
            path = safe_path(member.name.rstrip("/") if member.isdir() else member.name)
            roots.add(path.parts[0])
            if member.name in seen or not (member.isdir() or member.isfile()) or member.issparse():
                raise ValueError(f"duplicate, link, or special archive entry: {member.name}")
            seen.add(member.name)
            if member.size > 4 * 1024**3:
                raise ValueError("archive entry is too large")
        if len(roots) != 1 or not next(iter(roots)).startswith("koda-mcp-security-"):
            raise ValueError("archive must have one KODA bundle root")
        for member in members:
            path = destination / member.name
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                stream = tar.extractfile(member)
                if stream is None:
                    raise ValueError("unreadable archive entry")
                with stream, path.open("xb") as output:
                    shutil.copyfileobj(stream, output)
                path.chmod(member.mode & 0o777 & ~0o022)
    return destination / next(iter(roots))


def verify_manifest(root: Path, manifest: Path, excluded: set[str] | None = None) -> None:
    entries = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            raise ValueError(f"invalid checksum line in {manifest.name}")
        name = safe_path(match[2]).as_posix()
        if name in entries:
            raise ValueError(f"duplicate checksum: {name}")
        entries[name] = match[1]
    actual = {p.relative_to(root).as_posix() for p in regular_files(root)} - (excluded or set())
    if set(entries) != actual:
        raise ValueError(f"checksum coverage mismatch in {manifest.name}")
    for name, expected in entries.items():
        if digest(root / name) != expected:
            raise ValueError(f"checksum mismatch: {name}")


def validate_bundle(bundle: Path) -> dict:
    verify_manifest(bundle, bundle / "metadata/SHA256SUMS", {"metadata/SHA256SUMS"})
    release = json.loads((bundle / "metadata/release.json").read_text())
    version = release.get("version", "")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[a-zA-Z0-9.-]*)?", version):
        raise ValueError("invalid release version")
    expected_name = f"koda-mcp-security-{version}-linux-amd64"
    expected_image = f"image/koda-mcp-security-{version}-amd64.tar"
    if bundle.name != expected_name or release.get("bundle_name") != expected_name or release.get("image_file") != expected_image:
        raise ValueError("release metadata and archive filenames disagree")
    if not isinstance(release.get("image_tag"), str) or not release["image_tag"] or not re.fullmatch(r"sha256:[0-9a-f]{64}", release.get("image_id", "")):
        raise ValueError("invalid image identity metadata")
    datetime.fromisoformat(release["built_at"])
    if not re.fullmatch(r"[0-9a-f]{40,64}", release.get("git_head", "")):
        raise ValueError("invalid Git provenance")
    expected_proxy = f"image/koda-mcp-proxy-{version}-amd64.tar"
    if release.get("proxy_image_file") != expected_proxy or release.get("proxy_image_tag") != f"koda-mcp-proxy:{version}":
        raise ValueError("proxy image metadata disagrees with release")
    required = ["install.sh", "patch.sh", "doctor.sh", "helpers/airgap_config.py", "helpers/airgap_probe.py", "helpers/proxy_probe.py", "deploy/compose.yaml", "deploy/proxy-compose.yaml", "deploy/nginx-mcp.conf.example", "deploy/Dockerfile", "deploy/README-airgap.ko.md", "config/koda_mcp.example.json", "README.md", "README-airgap.ko.md", "QUICKSTART.ko.md", f"RELEASE-{version}.ko.md", "SPEC.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", "metadata/SOURCE.sha256", "metadata/WHEELS.sha256", "metadata/SBOM.cdx.json", "metadata/SBOM-proxy.cdx.json", f"metadata/{LOCK}", "source/pyproject.toml", expected_image, expected_proxy]
    for name in required:
        if not (bundle / name).is_file():
            raise ValueError(f"missing required file: {name}")
    verify_manifest(bundle / "source", bundle / "metadata/SOURCE.sha256")
    if digest(bundle / "metadata/SOURCE.sha256") != release.get("source_tree_sha256"):
        raise ValueError("source tree provenance mismatch")
    if not re.search(r'^version\s*=\s*"' + re.escape(version) + r'"', (bundle / "source/pyproject.toml").read_text(), re.MULTILINE):
        raise ValueError("source project version disagrees with release")
    if digest(bundle / "source" / LOCK) != digest(bundle / "metadata" / LOCK):
        raise ValueError("bundled lock copies disagree")
    verify_manifest(bundle / "wheelhouse", bundle / "metadata/WHEELS.sha256")
    validate_wheels(bundle / "wheelhouse", bundle / "metadata" / LOCK)
    for name in ("SBOM.cdx.json", "SBOM-proxy.cdx.json"):
        sbom = json.loads((bundle / "metadata" / name).read_text())
        if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
            raise ValueError("SBOM must be populated CycloneDX JSON")
    with tarfile.open(bundle / expected_proxy, "r:") as image:
        manifest = json.load(image.extractfile("manifest.json"))
        if len(manifest) != 1 or release["proxy_image_tag"] not in manifest[0]["RepoTags"]:
            raise ValueError("proxy image tag disagrees with release")
        config_bytes = image.extractfile(safe_path(manifest[0]["Config"]).as_posix()).read()
        config = json.loads(config_bytes)
        if "sha256:" + hashlib.sha256(config_bytes).hexdigest() != release.get("proxy_image_config_sha256") or config.get("architecture") != "amd64" or config.get("os") != "linux":
            raise ValueError("proxy image identity or architecture disagrees")
    with tarfile.open(bundle / expected_image, "r:") as image:
        manifest = json.load(image.extractfile("manifest.json"))
        if len(manifest) != 1 or release["image_tag"] not in manifest[0]["RepoTags"]:
            raise ValueError("image tag disagrees with release")
        config_name = safe_path(manifest[0]["Config"]).as_posix()
        config_bytes = image.extractfile(config_name).read()
        if "sha256:" + hashlib.sha256(config_bytes).hexdigest() != release.get("image_config_sha256"):
            raise ValueError("image config hash disagrees with archive config")
        config = json.loads(config_bytes)
        if config.get("architecture") != "amd64" or config.get("os") != "linux" or config.get("config", {}).get("User") != "10001:10001":
            raise ValueError("image architecture or runtime UID disagrees")
    return release


def docker(*args: str, **kwargs: object) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=True, **kwargs)


def verify_runtime(bundle: Path, release: dict, work: Path) -> dict:
    if not shutil.which("docker"):
        raise ValueError("Docker is required for full verification; use --archive-only for file checks only")
    tag = release["image_tag"]
    docker("load", "--input", str(bundle / release["image_file"]), stdout=subprocess.DEVNULL)
    info = json.loads(docker("image", "inspect", tag, capture_output=True, text=True).stdout)[0]
    if info["Id"] not in {release["image_id"], release["image_config_sha256"]} or info["Architecture"] != "amd64" or info["Config"]["User"] != "10001:10001":
        raise ValueError("loaded Docker image identity mismatch")
    network = "koda-airgap-verify-" + uuid.uuid4().hex[:12]
    container = network + "-server"
    helper_mount = f"{bundle / 'helpers'}:/helpers:ro"
    volume = network + "-config"
    config_mount = f"{volume}:/verify"
    docker("volume", "create", volume, stdout=subprocess.DEVNULL)
    try:
        docker("network", "create", "--internal", network, stdout=subprocess.DEVNULL)
        docker("run", "--rm", "--platform", "linux/amd64", "--network", "none", "--user", "0:0", "-v", helper_mount, "-v", config_mount, "--entrypoint", "python", tag, "/helpers/airgap_config.py", "create", "--output", "/verify/koda_mcp.json", "--token", "/verify/client-token.txt", "--origin", "https://openwebui.verify.internal", "--host", "koda-mcp:8766", "--owner-uid", "10001", "--owner-gid", "10001", stdout=subprocess.DEVNULL)
        env = dict(os.environ, KODA_MCP_CONFIG_PATH=str(bundle / "config/koda_mcp.example.json"), KODA_MCP_IMAGE=tag)
        docker("compose", "-f", str(bundle / "deploy/compose.yaml"), "config", "--quiet", env=env)
        docker("run", "--rm", "--platform", "linux/amd64", "--network", network, "--entrypoint", "python", tag, "-c", "import socket\nfor fn in (lambda: socket.create_connection(('1.1.1.1',443),timeout=2), lambda: socket.getaddrinfo('example.com',443)):\n try: fn()\n except OSError: pass\n else: raise SystemExit('external TCP or DNS unexpectedly available')")
        docker("run", "--detach", "--name", container, "--platform", "linux/amd64", "--network", network, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "512m", "--cpus", "1", "--pids-limit", "64", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777,size=64m", "-v", f"{volume}:/run/secrets:ro", tag, stdout=subprocess.DEVNULL)
        for _ in range(45):
            state = json.loads(docker("inspect", container, capture_output=True, text=True).stdout)[0]["State"]
            if state.get("Health", {}).get("Status") == "healthy":
                break
            if not state["Running"]:
                raise ValueError("verification server exited before healthy")
            time.sleep(1)
        else:
            raise ValueError("verification server health timeout")
        result = docker("run", "--rm", "--platform", "linux/amd64", "--network", f"container:{container}", "--user", "0:0", "-v", helper_mount, "-v", f"{volume}:/verify:ro", "--entrypoint", "python", tag, "/helpers/airgap_probe.py", "--config", "/verify/koda_mcp.json", "--token", "/verify/client-token.txt", "--url", "http://127.0.0.1:8766/mcp", capture_output=True, text=True)
        return {"network_isolation": "TCP and DNS blocked", "probe": json.loads(result.stdout)}
    finally:
        subprocess.run(["docker", "rm", "--force", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["docker", "network", "rm", network], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["docker", "volume", "rm", volume], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def verify(archive: Path, archive_only: bool = False) -> dict:
    sidecar = Path(str(archive) + ".sha256")
    expected = sidecar.read_text(encoding="ascii").strip()
    if expected != f"{digest(archive)}  {archive.name}":
        raise ValueError("external archive checksum mismatch")
    with tempfile.TemporaryDirectory(prefix="koda-airgap-verify-") as temporary:
        work = Path(temporary)
        bundle = extract_archive(archive, work)
        release = validate_bundle(bundle)
        runtime = None if archive_only else verify_runtime(bundle, release, work)
        receipt = {"archive": str(archive.resolve()), "archive_sha256": digest(archive), "version": release["version"], "source_tree_sha256": release["source_tree_sha256"], "verified_at": datetime.now(timezone.utc).isoformat(), "mode": "archive-only" if archive_only else "full", "archive_verified": True, "runtime_verified": runtime is not None, "runtime": runtime}
    receipt_path = Path(str(archive) + ".verification.json")
    temp_receipt = receipt_path.with_name("." + receipt_path.name + ".tmp")
    temp_receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    os.replace(temp_receipt, receipt_path)
    print(json.dumps({"receipt": str(receipt_path), **receipt}, indent=2))
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--archive-only", action="store_true", help="Check archive files only; does not claim runtime verification")
    args = parser.parse_args()
    try:
        verify(args.archive.resolve(), args.archive_only)
    except (ValueError, OSError, KeyError, tarfile.TarError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"air-gap verification failed: {error}\n")


if __name__ == "__main__":
    main()
