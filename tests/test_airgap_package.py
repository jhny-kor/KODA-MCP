"""Archive validation must work on a Mac host without Docker or GNU utilities."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


package = load("airgap_package")
verifier = load("verify_airgap")


class AirgapArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.bundle = self.work / "koda-mcp-security-0.2.0-linux-amd64"
        self.bundle.mkdir()
        for name in ["install.sh", "patch.sh", "doctor.sh", "helpers/airgap_config.py", "helpers/airgap_probe.py", "helpers/proxy_probe.py", "deploy/compose.yaml", "deploy/proxy-compose.yaml", "deploy/nginx-mcp.conf.example", "deploy/Dockerfile", "deploy/README-airgap.ko.md", "config/koda_mcp.example.json", "README.md", "README-airgap.ko.md", "QUICKSTART.ko.md", "RELEASE-0.2.0.ko.md", "SPEC.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"]:
            path = self.bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture\n")
        metadata = self.bundle / "metadata"
        metadata.mkdir()
        (self.bundle / "source").mkdir()
        (self.bundle / "source/pyproject.toml").write_text('[project]\nversion = "0.2.0"\n')
        (self.bundle / "wheelhouse").mkdir()
        wheel = self.bundle / "wheelhouse/example-1.0-py3-none-any.whl"
        wheel.write_bytes(b"locked fixture")
        lock = "example==1.0 \\\n --hash=sha256:" + package.digest(wheel) + "\n"
        (metadata / package.LOCK).write_text(lock)
        (self.bundle / "source" / package.LOCK).write_text(lock)
        package.write_manifest(self.bundle / "wheelhouse", metadata / "WHEELS.sha256")
        package.write_manifest(self.bundle / "source", metadata / "SOURCE.sha256")
        for sbom in ("SBOM.cdx.json", "SBOM-proxy.cdx.json"):
            (metadata / sbom).write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "example"}]}))
        config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": "10001:10001"}}).encode()
        image_id = "sha256:" + hashlib.sha256(config).hexdigest()
        (self.bundle / "image").mkdir()
        with tarfile.open(self.bundle / "image/koda-mcp-security-0.2.0-amd64.tar", "w") as image:
            for name, data in [("config.json", config), ("manifest.json", json.dumps([{"Config": "config.json", "RepoTags": ["koda-mcp-security:0.2.0"], "Layers": []}]).encode())]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                image.addfile(info, io.BytesIO(data))
        proxy_config = json.dumps({"architecture": "amd64", "os": "linux", "config": {}}).encode()
        with tarfile.open(self.bundle / "image/koda-mcp-proxy-0.2.0-amd64.tar", "w") as image:
            for name, data in [("config.json", proxy_config), ("manifest.json", json.dumps([{"Config": "config.json", "RepoTags": ["koda-mcp-proxy:0.2.0"], "Layers": []}]).encode())]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                image.addfile(info, io.BytesIO(data))
        proxy = {"proxy_image_tag": "koda-mcp-proxy:0.2.0", "proxy_image_file": "image/koda-mcp-proxy-0.2.0-amd64.tar",
                 "proxy_image_id": "sha256:" + "c" * 64, "proxy_image_config_sha256": "sha256:" + hashlib.sha256(proxy_config).hexdigest()}
        self.release = {**proxy, "version": "0.2.0", "image_tag": "koda-mcp-security:0.2.0", "image_file": "image/koda-mcp-security-0.2.0-amd64.tar", "bundle_name": self.bundle.name, "built_at": "2026-10-21T00:00:00+00:00", "git_head": "a" * 40, "source_tree_sha256": package.digest(metadata / "SOURCE.sha256"), "image_id": "sha256:" + "b" * 64, "image_config_sha256": image_id}
        (metadata / "release.json").write_text(json.dumps(self.release))
        self.seal()

    def seal(self):
        package.write_manifest(self.bundle, self.bundle / "metadata/SHA256SUMS")

    def test_copy_omits_local_delivery_records_and_build_metadata(self):
        source = self.work / "local"
        output = self.work / "copy"
        for name in ("docs/flow.delivery.json", "docs/flow.workflow.json", "src/package.egg-info/PKG-INFO",
                     "src/package/__init__.py", "src/token.env", "src/.env", "src/secret.key"):
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("test")
        package.copy_tree(source, output)
        self.assertEqual(
            {p.relative_to(output).as_posix() for p in package.regular_files(output)},
            {"docs/flow.workflow.json", "src/package/__init__.py"},
        )

    def test_valid_bundle_and_archive_only_receipt(self):
        archive = self.work / (self.bundle.name + ".tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(self.bundle, arcname=self.bundle.name)
        Path(str(archive) + ".sha256").write_text(package.digest(archive) + "  " + archive.name + "\n")
        receipt = verifier.verify(archive, archive_only=True)
        self.assertTrue(receipt["archive_verified"])
        self.assertFalse(receipt["runtime_verified"])
        self.assertTrue(Path(str(archive) + ".verification.json").is_file())

    def test_oci_index_identity_can_differ_from_config_hash(self):
        release = verifier.validate_bundle(self.bundle)
        self.assertNotEqual(release["image_id"], release["image_config_sha256"])

    def test_runtime_uses_linux_volume_and_accepts_index_or_config_identity(self):
        for loaded_id in [self.release["image_id"], self.release["image_config_sha256"]]:
            commands = []

            def fake_docker(*args, commands=commands, loaded_id=loaded_id, **kwargs):
                commands.append(args)
                if args[:2] == ("image", "inspect"):
                    result = [{"Id": loaded_id, "Architecture": "amd64", "Config": {"User": "10001:10001"}}]
                elif args[0] == "inspect":
                    result = [{"State": {"Running": True, "Health": {"Status": "healthy"}}}]
                elif "/helpers/airgap_probe.py" in args:
                    result = {"status": "passed", "tools_called": 4}
                else:
                    result = {}
                return SimpleNamespace(stdout=json.dumps(result))

            with patch.object(verifier.shutil, "which", return_value="/docker"), patch.object(verifier, "docker", side_effect=fake_docker), patch.object(verifier.subprocess, "run") as cleanup:
                result = verifier.verify_runtime(self.bundle, self.release, self.work)
            self.assertEqual(result["probe"]["tools_called"], 4)
            volume_name = next(args[2] for args in commands if args[:2] == ("volume", "create"))
            server = next(args for args in commands if "--detach" in args)
            self.assertIn(volume_name + ":/run/secrets:ro", server)
            self.assertFalse(any("koda_mcp.json:/run/secrets" in arg for arg in server))
            self.assertTrue(any(call.args[0] == ["docker", "volume", "rm", volume_name] for call in cleanup.call_args_list))

    def test_proxy_image_identity_must_match_release(self):
        self.release["proxy_image_config_sha256"] = "sha256:" + "d" * 64
        (self.bundle / "metadata/release.json").write_text(json.dumps(self.release))
        self.seal()
        with self.assertRaisesRegex(ValueError, "proxy image identity"):
            verifier.validate_bundle(self.bundle)

    def test_tampered_file_is_rejected(self):
        (self.bundle / "README.md").write_text("tampered")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            verifier.validate_bundle(self.bundle)

    def test_unlisted_file_is_rejected(self):
        (self.bundle / "unlisted.txt").write_text("unlisted")
        with self.assertRaisesRegex(ValueError, "coverage mismatch"):
            verifier.validate_bundle(self.bundle)

    def test_missing_installer_is_rejected_even_after_reseal(self):
        (self.bundle / "install.sh").unlink()
        self.seal()
        with self.assertRaisesRegex(ValueError, "missing required file: install.sh"):
            verifier.validate_bundle(self.bundle)

    def test_metadata_image_filename_must_match_version(self):
        self.release["image_file"] = "image/koda-mcp-security-0.1.0-amd64.tar"
        (self.bundle / "metadata/release.json").write_text(json.dumps(self.release))
        self.seal()
        with self.assertRaisesRegex(ValueError, "filenames disagree"):
            verifier.validate_bundle(self.bundle)

    def test_source_hash_must_match_current_snapshot(self):
        (self.bundle / "source/pyproject.toml").write_text('[project]\nversion = "0.2.0"\n# newer working tree\n')
        package.write_manifest(self.bundle / "source", self.bundle / "metadata/SOURCE.sha256")
        self.seal()
        with self.assertRaisesRegex(ValueError, "source tree provenance mismatch"):
            verifier.validate_bundle(self.bundle)

    def test_wheel_must_match_locked_hash(self):
        wheel = next((self.bundle / "wheelhouse").glob("*.whl"))
        wheel.write_bytes(b"tamperedwheel")
        with self.assertRaisesRegex(ValueError, "not authorized"):
            package.validate_wheels(wheel.parent, self.bundle / "metadata" / package.LOCK)

    def test_traversal_and_links_rejected_before_extraction(self):
        for kind in ["../escape", "/absolute", "symbolic", "hard"]:
            with self.subTest(kind=kind):
                archive = self.work / "invalid.tar.gz"
                with tarfile.open(archive, "w:gz") as tar:
                    member = tarfile.TarInfo(kind if kind.startswith(("/", ".")) else "koda-mcp-security-test/" + kind)
                    if kind in {"symbolic", "hard"}:
                        member.type = tarfile.SYMTYPE if kind == "symbolic" else tarfile.LNKTYPE
                        member.linkname = "/etc/passwd"
                    tar.addfile(member)
                destination = self.work / "extract"
                destination.mkdir(exist_ok=True)
                with self.assertRaises(ValueError):
                    verifier.extract_archive(archive, destination)
                self.assertFalse(list(destination.iterdir()))


if __name__ == "__main__":
    unittest.main()
