#!/usr/bin/env python3
"""Portable, offline-build bundle assembler (Python standard library only)."""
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
from datetime import datetime, timezone
from pathlib import Path

LOCK = "requirements-linux-amd64-py312.lock"
IGNORED = {".DS_Store", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git", ".venv"}


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def regular_files(root: Path) -> list[Path]:
    files = []
    for path in sorted(root.rglob("*")):
        if any(part in IGNORED for part in path.relative_to(root).parts):
            continue
        if path.is_symlink():
            raise ValueError(f"symlinks are not allowed: {path}")
        if path.is_file():
            files.append(path)
    return files


def write_manifest(root: Path, destination: Path) -> None:
    destination.write_text("".join(f"{digest(p)}  {p.relative_to(root).as_posix()}\n" for p in regular_files(root) if p != destination), encoding="utf-8")


def validate_wheels(wheelhouse: Path, lock: Path) -> None:
    text = lock.read_text(encoding="utf-8")
    requirements = {re.sub(r"[-_.]+", "-", name).lower(): version for name, version in re.findall(r"^([\w.-]+)(?:\[[^]\n]+\])?==([^\s\\]+)", text, re.MULTILINE)}
    allowed = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", text))
    wheels = sorted(wheelhouse.glob("*.whl"))
    if not wheels or not requirements or not allowed:
        raise ValueError("wheelhouse or hash-locked requirements are empty")
    covered = set()
    for wheel in wheels:
        if wheel.is_symlink():
            raise ValueError(f"wheel symlink is not allowed: {wheel.name}")
        pieces = wheel.name.split("-")
        name = re.sub(r"[-_.]+", "-", pieces[0]).lower()
        if len(pieces) < 5 or requirements.get(name) != pieces[1] or digest(wheel) not in allowed:
            raise ValueError(f"wheel is not authorized by lock: {wheel.name}")
        covered.add(name)
    if covered != set(requirements):
        raise ValueError(f"missing locked wheels: {sorted(set(requirements) - covered)}")


def copy_tree(source: Path, destination: Path) -> None:
    for path in regular_files(source):
        relative = path.relative_to(source)
        if (any(part.endswith(".egg-info") for part in relative.parts)
                or path.name.endswith(".delivery.json")
                or path.suffix.lower() in {".pyc", ".pyo", ".env", ".key", ".pem", ".p12", ".pfx"}
                or path.name.startswith(".env.")
                or path.name in {"koda_mcp.json", ".env", "client-token.txt"}):
            continue
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def run(*args: str, **kwargs: object) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, **kwargs)


def save_image(tag: str, destination: Path, platform: str | None = None) -> str:
    """docker save one tag and return its config digest from the archive itself."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    run("docker", "save", *(["--platform", platform] if platform else []), "--output", str(destination), tag)
    with tarfile.open(destination, "r:") as saved:
        manifest = json.load(saved.extractfile("manifest.json"))
        if len(manifest) != 1 or tag not in manifest[0]["RepoTags"]:
            raise ValueError(f"saved image manifest does not match {tag}")
        return "sha256:" + hashlib.sha256(saved.extractfile(manifest[0]["Config"]).read()).hexdigest()


def write_sbom(tag: str, destination: Path) -> None:
    with destination.open("w") as stream, destination.with_suffix(".log").open("w") as log:
        if shutil.which("syft"):
            run("syft", tag, "--platform", "linux/amd64", "-o", "cyclonedx-json", stdout=stream, stderr=log)
        else:
            env = dict(os.environ, DOCKER_API_VERSION=os.environ.get("DOCKER_SBOM_API_VERSION", "1.44"))
            run("docker", "sbom", tag, "--platform", "linux/amd64", "--format", "cyclonedx-json", stdout=stream, stderr=log, env=env)
    sbom = json.loads(destination.read_text())
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        raise ValueError(f"SBOM for {tag} is not a populated CycloneDX document")


def build(repo: Path, output: Path, wheelhouse: Path, image_override: str | None = None,
          proxy_source: str = "nginx:stable-alpine") -> Path:
    match = re.search(r'^version\s*=\s*"([^"\n]+)"', (repo / "pyproject.toml").read_text(), re.MULTILINE)
    if not match or not re.fullmatch(r"\d+\.\d+\.\d+(?:[a-zA-Z0-9.-]*)?", match[1]):
        raise ValueError("missing or invalid project version")
    version = match[1]
    image_tag = image_override or f"koda-mcp-security:{version}"
    bundle_name = f"koda-mcp-security-{version}-linux-amd64"
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{bundle_name}.tar.gz"
    sidecar = Path(str(archive) + ".sha256")
    if archive.exists() or sidecar.exists():
        raise ValueError(f"refusing to overwrite {archive} or its checksum")
    if not shutil.which("docker"):
        raise ValueError("Docker is required to build an air-gap bundle")
    validate_wheels(wheelhouse, repo / LOCK)
    with tempfile.TemporaryDirectory(prefix="koda-airgap-build-") as work:
        root = Path(work)
        bundle = root / bundle_name
        source = bundle / "source"
        metadata = bundle / "metadata"
        metadata.mkdir(parents=True)
        for name in ["src", "scripts", "tests", "docs", "deploy"]:
            copy_tree(repo / name, source / name)
        for name in ["pyproject.toml", "README.md", "README.ko.md", "SPEC.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", LOCK]:
            shutil.copy2(repo / name, source / name)
        write_manifest(source, metadata / "SOURCE.sha256")
        source_hash = digest(metadata / "SOURCE.sha256")
        for name in ["README.md", "README.ko.md", "SPEC.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"]:
            shutil.copy2(repo / name, bundle / name)
        (bundle / "README-airgap.ko.md").write_text("# 폐쇄망 설치·운영 안내\n\n[최신 운영 문서](deploy/README-airgap.ko.md)를 따릅니다. 처음 반입하면 [빠른 설치](docs/AIRGAP-QUICKSTART.ko.md)를 엽니다.\n", encoding="utf-8")
        (bundle / "QUICKSTART.ko.md").write_text("# 빠른 설치\n\n[반입 후 한 번에 설치하기](docs/AIRGAP-QUICKSTART.ko.md)를 따릅니다. 명령은 압축을 푼 번들 루트에서 실행합니다.\n", encoding="utf-8")
        (bundle / f"RELEASE-{version}.ko.md").write_text(f"# 릴리스 {version}\n\n[변경 내용과 검증 범위](docs/RELEASE-{version}.ko.md)를 확인합니다.\n", encoding="utf-8")
        copy_tree(repo / "docs", bundle / "docs")
        for source_name, target_name in [("install_airgap.sh", "install.sh"), ("patch_airgap.sh", "patch.sh"), ("doctor_airgap.sh", "doctor.sh"), ("airgap_config.py", "helpers/airgap_config.py"), ("airgap_probe.py", "helpers/airgap_probe.py"), ("proxy_probe.py", "helpers/proxy_probe.py")]:
            target = bundle / target_name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(repo / "scripts" / source_name, target)
        (bundle / "deploy").mkdir()
        for name in ["compose.yaml", "proxy-compose.yaml", "nginx-mcp.conf.example", "Dockerfile", "README-airgap.ko.md"]:
            shutil.copy2(repo / "deploy" / name, bundle / "deploy" / name)
        (bundle / "config").mkdir()
        shutil.copy2(repo / "deploy/koda_mcp.example.json", bundle / "config/koda_mcp.example.json")
        shutil.copy2(repo / LOCK, metadata / LOCK)
        copy_tree(wheelhouse, bundle / "wheelhouse")
        write_manifest(bundle / "wheelhouse", metadata / "WHEELS.sha256")
        context = root / "context"
        context.mkdir()
        for name in ["pyproject.toml", "LICENSE", "NOTICE", LOCK]:
            shutil.copy2(source / name, context / name)
        copy_tree(source / "src", context / "src")
        copy_tree(wheelhouse, context / "wheelhouse")
        (context / "deploy").mkdir()
        shutil.copy2(source / "deploy/Dockerfile", context / "deploy/Dockerfile")
        run("docker", "build", "--network=none", "--platform", "linux/amd64", "--file", str(context / "deploy/Dockerfile"), "--tag", image_tag, str(context))
        info = json.loads(run("docker", "image", "inspect", image_tag, capture_output=True, text=True).stdout)[0]
        if info["Architecture"] != "amd64" or info["Config"]["User"] != "10001:10001":
            raise ValueError("image must be linux/amd64 and run as UID/GID 10001")
        image_file = f"image/koda-mcp-security-{version}-amd64.tar"
        image_config_sha256 = save_image(image_tag, bundle / image_file)
        write_sbom(image_tag, metadata / "SBOM.cdx.json")
        # The HTTPS proxy for PCs ships as a pinned, retagged image so loading it
        # never moves an organization-wide nginx tag.
        proxy_tag = f"koda-mcp-proxy:{version}"
        run("docker", "tag", proxy_source, proxy_tag)
        proxy_info = json.loads(run("docker", "image", "inspect", proxy_source, capture_output=True, text=True).stdout)[0]
        if proxy_info["Architecture"] != "amd64" or proxy_info["Os"] != "linux":
            raise ValueError("proxy image must be linux/amd64; pull it with --platform linux/amd64")
        proxy_file = f"image/koda-mcp-proxy-{version}-amd64.tar"
        source_repo = proxy_source.split("@")[0].rsplit(":", 1)[0]
        # The retag adds its own RepoDigest; record the upstream one for provenance.
        proxy_source_digest = next((d for d in proxy_info.get("RepoDigests", []) if d.split("@")[0].split("/")[-1] == source_repo.split("/")[-1]), proxy_source)
        proxy_config_sha256 = save_image(proxy_tag, bundle / proxy_file, "linux/amd64")
        # A single-platform save gets a new manifest digest on containerd stores;
        # record the ID this exact archive produces when loaded.
        run("docker", "load", "--input", str(bundle / proxy_file), stdout=subprocess.DEVNULL)
        proxy_loaded_id = json.loads(run("docker", "image", "inspect", proxy_tag, capture_output=True, text=True).stdout)[0]["Id"]
        write_sbom(proxy_tag, metadata / "SBOM-proxy.cdx.json")
        git_head = run("git", "-C", str(repo), "rev-parse", "HEAD", capture_output=True, text=True).stdout.strip()
        release = {"version": version, "image_tag": image_tag, "image_file": image_file, "bundle_name": bundle_name, "built_at": datetime.now(timezone.utc).isoformat(), "git_head": git_head, "source_tree_sha256": source_hash, "image_id": info["Id"], "image_config_sha256": image_config_sha256,
                   "proxy_image_tag": proxy_tag, "proxy_image_file": proxy_file, "proxy_image_id": proxy_loaded_id,
                   "proxy_image_config_sha256": proxy_config_sha256, "proxy_source_image": proxy_source_digest}
        (metadata / "release.json").write_text(json.dumps(release, indent=2) + "\n")
        write_manifest(bundle, metadata / "SHA256SUMS")
        temporary = output / f".{archive.name}.{os.getpid()}.tmp"
        try:
            with tarfile.open(temporary, "w:gz", dereference=True) as tar:
                tar.add(bundle, arcname=bundle_name)
            # A hardlink publishes atomically without ever replacing an existing archive.
            os.link(temporary, archive)
        finally:
            temporary.unlink(missing_ok=True)
        checksum = f"{digest(archive)}  {archive.name}\n"
        with sidecar.open("x", encoding="ascii") as stream:
            stream.write(checksum)
    print(json.dumps({"archive": str(archive), "sha256": str(sidecar), "image": image_tag, "source_tree_sha256": source_hash}, indent=2))
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parent.parent
    try:
        build(repo, (args.output or repo / "dist").resolve(), Path(os.environ.get("WHEELHOUSE_DIR", str(repo / "wheelhouse"))).resolve(), os.environ.get("KODA_MCP_IMAGE"),
              os.environ.get("KODA_PROXY_SOURCE_IMAGE", "nginx:stable-alpine"))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"air-gap build failed: {error}\n")


if __name__ == "__main__":
    main()
