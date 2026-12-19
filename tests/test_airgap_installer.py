from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
spec = importlib.util.spec_from_file_location("airgap_config", SCRIPT_DIR / "airgap_config.py")
assert spec and spec.loader
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class AirgapConfigTests(unittest.TestCase):
    def test_exact_origin_rejects_paths_credentials_and_wildcards(self):
        self.assertEqual(helper.exact_origin("https://webui.internal:8443"), "https://webui.internal:8443")
        for value in ("http://webui", "https://webui/", "https://user:pass@webui", "https://*.internal", "https://webui?a=1", "https://webui#x"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                helper.exact_origin(value)

    def test_token_file_rejects_permissions_symlinks_and_whitespace(self):
        with tempfile.TemporaryDirectory() as directory:
            token = Path(directory) / "token"
            token.write_text("a" * 48)
            token.chmod(0o644)
            with self.assertRaises(ValueError):
                helper.read_token(token)
            token.chmod(0o600)
            self.assertEqual(helper.read_token(token), "a" * 48)
            link = Path(directory) / "link"
            link.symlink_to(token)
            with self.assertRaises(OSError):
                helper.read_token(link)
            token.write_text("a" * 40 + " b")
            with self.assertRaises(ValueError):
                helper.read_token(token)

    def test_existing_config_requires_original_token_and_does_not_rotate(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            original = folder / "original.json"
            output = folder / "new.json"
            token = folder / "token"
            document = {"public_host": "koda-mcp:8766", "allowed_origins": ["https://webui"], "tokens": [
                {"id": "existing", "token_sha256": hashlib.sha256(b"x" * 48).hexdigest(), "enabled": True}]}
            original.write_text(json.dumps(document))
            with self.assertRaisesRegex(ValueError, "original raw token"):
                helper.create_config(output, token, None, "", original)
            self.assertFalse(token.exists())
            token.write_text("y" * 48)
            token.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "does not authenticate"):
                helper.create_config(output, token, None, "", original)
            self.assertFalse(output.exists())
            token.write_text("x" * 48)
            with mock.patch.object(os, "fchown"):
                helper.create_config(output, token, None, "", original)
            self.assertEqual(json.loads(output.read_text()), document)
            self.assertEqual(original.read_text(), json.dumps(document))
            self.assertEqual(output.stat().st_mode & 0o777, 0o400)

    def test_existing_config_origin_and_host_changes_are_not_implicit(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            token = folder / "token"
            token.write_text("x" * 48)
            token.chmod(0o600)
            config = folder / "original.json"
            config.write_text(json.dumps({"public_host": "existing:8766", "allowed_origins": ["https://webui"], "tokens": []}))
            for origin, host in (("https://changed", "existing:8766"), ("https://webui", "changed:8766")):
                with self.assertRaisesRegex(ValueError, "host/origin differs"):
                    helper.create_config(folder / "out", token, origin, host, config)

    def test_generated_config_contains_digest_and_private_file_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            with mock.patch.object(os, "fchown"), mock.patch.object(os, "chown"):
                helper.create_config(folder / "config", folder / "token", "https://webui", "koda-mcp:8766")
            token = helper.read_token(folder / "token")
            config = (folder / "config").read_text()
            self.assertNotIn(token, config)
            self.assertIn(hashlib.sha256(token.encode()).hexdigest(), config)
            self.assertEqual((folder / "token").stat().st_mode & 0o777, 0o600)
            self.assertEqual((folder / "config").stat().st_mode & 0o777, 0o400)

    def test_pc_token_is_added_once_and_keeps_existing_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            with mock.patch.object(os, "fchown"), mock.patch.object(os, "chown"):
                helper.create_config(folder / "config", folder / "token", "https://webui", "koda-mcp:8766")
                self.assertTrue(helper.add_token(folder / "config", "pc-user01", folder / "pc.txt", 0, 0))
                self.assertFalse(helper.add_token(folder / "config", "pc-user01", folder / "pc.txt", 0, 0))
                with self.assertRaisesRegex(ValueError, "another ID"):
                    helper.add_token(folder / "config", "pc-user02", folder / "pc.txt", 0, 0)
                with self.assertRaisesRegex(ValueError, "Token ID"):
                    helper.add_token(folder / "config", "bad id", folder / "other.txt", 0, 0)
            records = json.loads((folder / "config").read_text())["tokens"]
            self.assertEqual([r["id"] for r in records], ["openwebui-service", "pc-user01"])
            pc_digest = hashlib.sha256(helper.read_token(folder / "pc.txt").encode()).hexdigest()
            self.assertEqual(records[1]["token_sha256"], pc_digest)
            self.assertEqual((folder / "config").stat().st_mode & 0o777, 0o400)

    def test_openwebui_keys_setting_is_validated_idempotent_and_kept_on_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            with mock.patch.object(os, "fchown"), mock.patch.object(os, "chown"):
                helper.create_config(folder / "config", folder / "token", "https://webui", "koda-mcp:8766")
                self.assertTrue(helper.set_openwebui_keys(folder / "config", "http://open-webui:8080/", ["admin", "user"]))
                self.assertFalse(helper.set_openwebui_keys(folder / "config", "http://open-webui:8080", ["admin", "user"]))
                self.assertTrue(helper.set_openwebui_keys(folder / "config", "http://open-webui:8080", ["admin"]))
                for url, roles in (("http://open-webui:8080/api", ["user"]), ("http://open-webui:8080", ["pending"])):
                    with self.assertRaises(ValueError):
                        helper.set_openwebui_keys(folder / "config", url, roles)
                helper.create_config(folder / "upgraded", folder / "token", None, "", existing=folder / "config")
            for name in ("config", "upgraded"):
                document = json.loads((folder / name).read_text())
                self.assertEqual(document["openwebui_api_keys"], {"url": "http://open-webui:8080", "allowed_roles": ["admin"]})
            self.assertEqual((folder / "config").stat().st_mode & 0o777, 0o400)

    def test_pc_token_can_be_removed_but_not_the_open_webui_token(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            with mock.patch.object(os, "fchown"), mock.patch.object(os, "chown"):
                helper.create_config(folder / "config", folder / "token", "https://webui", "koda-mcp:8766")
                self.assertTrue(helper.add_token(folder / "config", "pc-client", folder / "pc.txt", 0, 0))
                with self.assertRaises(ValueError):  # PCs would have no way in
                    helper.remove_token(folder / "config", "pc-client")
                helper.set_openwebui_keys(folder / "config", "http://open-webui:8080", ["admin", "user"])
                self.assertTrue(helper.remove_token(folder / "config", "pc-client", keep=folder / "token"))
                self.assertFalse(helper.remove_token(folder / "config", "pc-client", keep=folder / "token"))
                with self.assertRaises(ValueError):
                    helper.remove_token(folder / "config", "openwebui-service")
                # A migrated config may name the service token differently; its digest still guards it.
                document = json.loads((folder / "config").read_text())
                document["tokens"][0]["id"] = "legacy-service"
                document["tokens"].append({"id": "other", "token_sha256": "0" * 64, "enabled": True})
                os.chmod(folder / "config", 0o600)
                (folder / "config").write_text(json.dumps(document))
                with self.assertRaises(ValueError):
                    helper.remove_token(folder / "config", "legacy-service", keep=folder / "token")
                self.assertTrue(helper.remove_token(folder / "config", "other", keep=folder / "token"))
            document = json.loads((folder / "config").read_text())
            self.assertEqual([record["id"] for record in document["tokens"]], ["legacy-service"])
            self.assertEqual((folder / "config").stat().st_mode & 0o777, 0o400)

    def test_metadata_rejects_traversal_and_executable_image_syntax(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "release.json"
            doc = {"version": "0.2.0", "image_tag": "registry.internal/koda:0.2.0", "image_file": "image/koda-mcp-security-0.2.0-amd64.tar"}
            path.write_text(json.dumps(doc))
            self.assertEqual(helper.release_metadata(path), doc)
            for key, value in (("image_file", "../../outside.tar"), ("image_tag", "x;touch /tmp/oops"), ("version", "0.2.0\n0.1.0")):
                path.write_text(json.dumps({**doc, key: value}))
                with self.assertRaises(ValueError):
                    helper.release_metadata(path)

    def test_compose_override_preserves_implicit_default_and_external_network(self):
        document = {"Config": {"Labels": {
            "com.docker.compose.service": "open-webui", "com.docker.compose.project": "webui",
            "com.docker.compose.project.working_dir": "/srv/webui",
            "com.docker.compose.project.config_files": "/srv/webui/compose.yaml"}},
            "NetworkSettings": {"Networks": {"webui_default": {}, "shared": {}, "koda_internal": {}}},
            "_network_labels": {"webui_default": {"com.docker.compose.project": "webui", "com.docker.compose.network": "default"}}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "override.json"
            with mock.patch.object(os, "chown") as chown:
                result = helper.compose_attachment(document, "koda_internal", path, owner_uid=1000, owner_gid=1000)
            chown.assert_called_once_with(path, 1000, 1000)
            generated = json.loads(path.read_text())
            networks = generated["services"]["open-webui"]["networks"]
            self.assertIn("default", networks)
            self.assertIn("koda_airgap", networks)
            self.assertEqual(len(networks), 3)
            self.assertTrue(any(n.get("name") == "shared" for n in generated["networks"].values()))
            self.assertEqual(result["config_files"], ["/srv/webui/compose.yaml"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_saved_project_mismatch_is_blocked_without_overwriting_state(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.json"
            state.write_text(json.dumps({"project": "existing-project"}))
            helper.check_project(state, "existing-project")
            with self.assertRaisesRegex(ValueError, "differs from --project"):
                helper.check_project(state, "different-project")
            self.assertEqual(json.loads(state.read_text()), {"project": "existing-project"})
            linked = Path(directory) / "state-link.json"
            linked.symlink_to(state)
            with self.assertRaisesRegex(ValueError, "symlink"):
                helper.check_project(linked, "existing-project")

    def test_image_identity_accepts_classic_config_and_containerd_index_only(self):
        document = {"image_id": "sha256:" + "a" * 64, "image_config_sha256": "sha256:" + "b" * 64}
        helper.validate_image_id(document, document["image_id"])
        helper.validate_image_id(document, document["image_config_sha256"])
        for observed in ("sha256:" + "c" * 64, "not-a-digest", ""):
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "does not match"):
                helper.validate_image_id(document, observed)

    def test_repeated_compose_attachment_deduplicates_owner_sources_and_override(self):
        document = {"Config": {"Labels": {
            "com.docker.compose.service": "open-webui", "com.docker.compose.project": "webui",
            "com.docker.compose.project.working_dir": "/srv/webui",
            "com.docker.compose.project.config_files": "/srv/webui/compose.yaml,/srv/koda/openwebui-network.override.json,/srv/webui/compose.yaml,/srv/koda/openwebui-network.override.json"}},
            "NetworkSettings": {"Networks": {"webui_default": {}, "koda_internal": {}}},
            "_network_labels": {"webui_default": {"com.docker.compose.project": "webui", "com.docker.compose.network": "default"}}}
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "override.json"
            for _ in range(2):
                result = helper.compose_attachment(document, "koda_internal", destination, "/srv/koda/openwebui-network.override.json")
                self.assertEqual(result["config_files"], ["/srv/webui/compose.yaml"])
                self.assertEqual(len(json.loads(destination.read_text())["services"]["open-webui"]["networks"]), 2)

    def test_activation_restores_previous_current_if_state_commit_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper.activate_release(root, "/srv/previous", {"release": "/srv/previous"}, os.getuid(), os.getgid())
            original_state = (root / "state.json").read_bytes()
            real_replace = os.replace

            def fail_state_commit(source, destination):
                if Path(destination) == root / "state.json":
                    raise OSError("simulated disk failure")
                return real_replace(source, destination)

            with mock.patch.object(os, "replace", side_effect=fail_state_commit), self.assertRaises(OSError):
                helper.activate_release(root, "/srv/next", {"release": "/srv/next"}, os.getuid(), os.getgid())
            self.assertEqual(os.readlink(root / "current"), "/srv/previous")
            self.assertEqual((root / "state.json").read_bytes(), original_state)
            self.assertEqual((root / "state.json").stat().st_uid, os.getuid())
            self.assertEqual((root / "state.json").stat().st_mode & 0o777, 0o600)
            self.assertFalse(list(root.glob(".current-*")))
            self.assertFalse(list(root.glob(".state-*")))

    def test_explicit_compose_environment_paths_are_preserved_without_contents(self):
        labels = {"com.docker.compose.service": "webui", "com.docker.compose.project": "webui",
                  "com.docker.compose.project.working_dir": "/srv/webui",
                  "com.docker.compose.project.config_files": "/srv/webui/compose.yaml",
                  "com.docker.compose.project.environment_file": "/srv/webui/prod.env,/srv/webui/secrets.env,/srv/webui/prod.env"}
        document = {"Config": {"Labels": labels}, "NetworkSettings": {"Networks": {}}}
        with tempfile.TemporaryDirectory() as directory:
            result = helper.compose_attachment(document, "koda_internal", Path(directory) / "override.json")
            self.assertEqual(result["env_files"], ["/srv/webui/prod.env", "/srv/webui/secrets.env"])
            labels["com.docker.compose.project.environment_file"] = "relative.env"
            with self.assertRaisesRegex(ValueError, "absolute paths"):
                helper.compose_attachment(document, "koda_internal", Path(directory) / "override.json")

    def test_unknown_compose_metadata_refuses_automatic_recreation(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            helper.compose_attachment({"Config": {"Labels": {}}}, "internal", Path(directory) / "override")


class AirgapShellTests(unittest.TestCase):
    def test_installer_and_doctor_help_work_without_docker(self):
        for script in ("install_airgap.sh", "doctor_airgap.sh"):
            completed = subprocess.run(["bash", str(SCRIPT_DIR / script), "--help"], capture_output=True, text=True, check=True)
            self.assertIn("Usage:", completed.stdout)

    def test_corrupt_bundle_stops_before_docker_or_config_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "metadata").mkdir()
            script = root / "install.sh"
            script.write_bytes((SCRIPT_DIR / "install_airgap.sh").read_bytes())
            (root / "payload").write_text("changed after checksum")
            (root / "metadata" / "SHA256SUMS").write_text("0" * 64 + "  payload\n")
            destination = root / "install-root"
            result = subprocess.run(["bash", str(script), "--install-dir", str(destination), "--non-interactive"], capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checksum mismatch", result.stderr)
            self.assertFalse(destination.exists())

    def test_doctor_rejects_release_path_escape_before_docker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            install = root / "install"
            (install / "releases").mkdir(parents=True)
            (install / "current").symlink_to(str(install / "releases" / ".." / ".." / "outside"))
            result = subprocess.run(["bash", str(SCRIPT_DIR / "doctor_airgap.sh"), "--install-dir", str(install)], capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertRegex(result.stderr, "outside installation root|path is unsafe")
            (install / "current").unlink()
            outside = root / "outside"
            outside.mkdir()
            (install / "releases" / "linked").symlink_to(outside)
            (install / "current").symlink_to(install / "releases" / "linked")
            result = subprocess.run(["bash", str(SCRIPT_DIR / "doctor_airgap.sh"), "--install-dir", str(install)], capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("symlinks", result.stderr)

    def test_manifest_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "metadata").mkdir()
            script = root / "install.sh"
            script.write_bytes((SCRIPT_DIR / "install_airgap.sh").read_bytes())
            (root / "metadata" / "SHA256SUMS").write_text("0" * 64 + "  ../outside\n")
            result = subprocess.run(["bash", str(script)], capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unsafe checksum path", result.stderr)


class AirgapCleanupTests(unittest.TestCase):
    def make_release(self, root, name, image_id):
        release = root / "releases" / name
        (release / "metadata").mkdir(parents=True)
        (release / "metadata" / "release.json").write_text(json.dumps({"version": name.split("-")[0], "image_id": image_id}))
        (release / "payload").write_bytes(b"unused archive data")
        return release

    def test_cleanup_protects_current_shared_and_stopped_container_images(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_id, old_id, shared_id, stopped_id = ("sha256:" + character * 64 for character in "abcd")
            current = self.make_release(root, "0.2.0-current", current_id)
            old = self.make_release(root, "0.1.0-old", old_id)
            images = [
                {"Id": current_id, "RepoTags": ["koda-mcp-security:0.2.0"], "Size": 100},
                {"Id": old_id, "RepoTags": ["koda-mcp-security:0.1.0", "koda-mcp-security:old"], "Size": 100},
                {"Id": shared_id, "RepoTags": ["koda-mcp-security:shared", "other-app:latest"], "Size": 100},
                {"Id": stopped_id, "RepoTags": ["koda-mcp-security:stopped"], "Size": 100}]
            containers = [{"Id": "stopped", "Image": stopped_id, "Mounts": [], "Labels": {}}]
            plan = helper.cleanup_plan(root, str(root), str(current), current_id, old_id, "koda-mcp-security", containers, images)
            self.assertEqual([image["id"] for image in plan["images"]["candidates"]], [old_id])
            self.assertEqual(plan["images"]["candidates"][0]["references"], ["koda-mcp-security:0.1.0", "koda-mcp-security:old"])
            reasons = {item["reason"] for item in plan["images"]["protected"]}
            self.assertEqual(reasons, {"current_image", "shared_repository_tag", "container_reference"})
            self.assertEqual([item["path"] for item in plan["files"]["candidates"]], [str(old)])

    def test_cleanup_removes_old_runtime_and_temporary_snapshot_but_preserves_references(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = "sha256:" + "a" * 64
            current = self.make_release(root, "0.2.0-current", image)
            obsolete = self.make_release(root, "0.1.0-obsolete", "sha256:" + "b" * 64)
            protected = self.make_release(root, "0.1.0-referenced", "sha256:" + "c" * 64)
            snapshot = current / "legacy-rollback"
            snapshot.mkdir()
            (snapshot / "compose.yaml").write_text("legacy temporary snapshot")
            containers = [{"Id": "other-app", "Image": image, "Mounts": [], "Labels": {
                "com.docker.compose.project.config_files": str(protected / "deploy" / "compose.yaml")}}]
            plan = helper.cleanup_plan(root, str(root), str(current), image, "", "koda-mcp-security", containers, [])
            result = helper.cleanup_files(root, plan)
            self.assertFalse(obsolete.exists())
            self.assertFalse(snapshot.exists())
            self.assertTrue(current.exists())
            self.assertTrue(protected.exists())
            self.assertGreater(result["removed_file_bytes"], 0)
            self.assertEqual(len(result["removed"]), 2)
            self.assertEqual(plan["files"]["protected"][0]["reason"], "container_reference")

    def test_cleanup_refuses_symlink_escape_and_protects_mount_env_working_directory(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            image = "sha256:" + "a" * 64
            current = self.make_release(root, "0.2.0-current", image)
            linked = root / "releases" / "0.1.0-linked"
            linked.symlink_to(outside)
            marker = Path(outside) / "marker"
            marker.write_text("must survive")
            protected = [self.make_release(root, "0.1.0-ref" + str(i), image) for i in range(3)]
            containers = [{"Id": "other-app", "Image": image,
                           "Mounts": [{"Source": str(protected[0] / "config")}], "Labels": {
                               "com.docker.compose.project.environment_file": str(protected[1] / "production.env"),
                               "com.docker.compose.project.working_dir": str(protected[2])}}]
            plan = helper.cleanup_plan(root, str(root), str(current), image, "", "koda-mcp-security", containers, [])
            helper.cleanup_files(root, plan)
            self.assertTrue(marker.exists())
            self.assertTrue(linked.is_symlink())
            self.assertTrue(all(path.exists() for path in protected))
            self.assertEqual({item["reason"] for item in plan["files"]["protected"]}, {"symlink", "container_reference"})
            forged = {"files": {"candidates": [{"path": outside, "relative": "../escape", "bytes": 1}]}}
            with self.assertRaises(ValueError):
                helper.cleanup_files(root, forged)

    def test_failed_probe_skips_cleanup_and_cleanup_failure_keeps_verified_service(self):
        for fail_probe in (True, False):
            with self.subTest(fail_probe=fail_probe), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                bundle = root / "bundle"
                for folder in ("metadata", "helpers", "deploy", "image", "bin"):
                    (bundle / folder).mkdir(parents=True)
                (bundle / "install.sh").write_bytes((SCRIPT_DIR / "install_airgap.sh").read_bytes())
                for name in ("doctor.sh", "helpers/airgap_config.py", "helpers/airgap_probe.py", "deploy/compose.yaml", "image/koda-mcp-security-0.2.0-amd64.tar"):
                    (bundle / name).write_text("test fixture")
                digest = "sha256:" + "a" * 64
                (bundle / "metadata" / "release.json").write_text(json.dumps({"version": "0.2.0", "image_tag": "koda-mcp-security:0.2.0", "image_file": "image/koda-mcp-security-0.2.0-amd64.tar", "image_id": digest}, indent=2))
                manifest = []
                for path in bundle.rglob("*"):
                    if path.is_file():
                        manifest.append(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + str(path.relative_to(bundle)))
                (bundle / "metadata" / "SHA256SUMS").write_text("\n".join(manifest) + "\n")
                docker = bundle / "bin" / "docker"
                docker.write_text(r"""#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$MOCK_LOG"
case "$1" in
info) case "$*" in *OSType*) echo linux;; *Architecture*) echo amd64;; esac;;
load) exit 0;;
ps) exit 0;;
network) echo koda_internal;;
inspect) case "$*" in *State.Status*) echo 'running healthy';; esac;;
image) case "$*" in *Architecture*) echo amd64;; *Config.User*) echo 10001:10001;; *'.Os'*) echo linux;; *'.Id'*) echo "sha256:$(printf 'a%.0s' {1..64})";; esac;;
compose) case " $* " in *' ps '*) echo mock-koda-container;; esac;;
run)
  case "$*" in
    *airgap_probe.py*) if [ "$FAIL_PROBE" = 1 ]; then exit 1; fi;;
    *' create '*) config=''; previous=''; for argument in "$@"; do if [ "$previous" = --output ]; then config="$argument"; fi; previous="$argument"; done; config="$MOCK_INSTALL/${config#/install/}"; mkdir -p "$(dirname "$config")"; printf '{}\n' > "$config";;
    *' activate '*) release=''; previous=''; for argument in "$@"; do if [ "$previous" = --release ]; then release="$argument"; fi; previous="$argument"; done; ln -s "$release" "$MOCK_INSTALL/current"; printf '{}\n' > "$MOCK_INSTALL/state.json";;
    *cleanup-prepare*) exit 1;;
    *'json.load(open("/config"))'*) echo koda-mcp:8766;;
  esac;;
esac
""")
                docker.chmod(0o755)
                install = root / "installed"
                token = root / "token"
                token.write_text("x" * 48)
                token.chmod(0o600)
                log = root / "docker.log"
                environment = {**os.environ, "PATH": str(bundle / "bin") + os.pathsep + os.environ["PATH"],
                               "MOCK_LOG": str(log), "MOCK_INSTALL": str(install), "FAIL_PROBE": str(int(fail_probe))}
                result = subprocess.run(["bash", str(bundle / "install.sh"), "--install-dir", str(install), "--origin", "https://webui", "--token-file", str(token), "--non-interactive", "--skip-openwebui"], env=environment, capture_output=True, text=True, check=False)
                self.assertTrue(log.exists(), f"Mock Docker was never invoked: code={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}")
                commands = log.read_text()
                if fail_probe:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("cleanup-prepare", commands)
                    self.assertIn("stop koda-mcp", commands)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("cleanup-prepare", commands)
                    self.assertNotIn("stop koda-mcp", commands)
                    self.assertEqual(json.loads((install / "cleanup-result.json").read_text())["status"], "partial")
                for release in (install / "releases").iterdir():
                    self.assertFalse((release / "image").exists())
                    self.assertFalse((release / "wheelhouse").exists())
                    self.assertFalse((release / "install.sh").exists())

    def test_parent_bind_mount_protects_exposed_old_release_and_snapshot(self):
        for source_kind in ("root", "releases", "filesystem"):
            with self.subTest(source_kind=source_kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                image = "sha256:" + "a" * 64
                current = self.make_release(root, "0.2.0-current", image)
                old = self.make_release(root, "0.1.0-old", image)
                snapshot = current / "legacy-rollback"
                snapshot.mkdir()
                (snapshot / "compose.yaml").write_text("temporary")
                source = {"root": str(root), "releases": str(root / "releases"), "filesystem": "/"}[source_kind]
                containers = [{"Id": "consumer", "Image": image, "Mounts": [{"Source": source}], "Labels": {}}]
                plan = helper.cleanup_plan(root, str(root), str(current), image, "", "koda-mcp-security", containers, [])
                helper.cleanup_files(root, plan)
                self.assertEqual(plan["files"]["candidates"], [])
                self.assertTrue(old.exists())
                self.assertTrue(snapshot.exists())
                self.assertEqual({item["reason"] for item in plan["files"]["protected"]}, {"container_reference"})

    def test_sanitized_docker_inspect_template_is_complete_json(self):
        script = (SCRIPT_DIR / "install_airgap.sh").read_text()
        template = next(line.split("--format '", 1)[1].split("' \"$container_id\"", 1)[0]
                        for line in script.splitlines() if '"$container_id" >>' in line)
        fixture = re.sub(r"\{\{.*?\}\}", "null", template)
        document = json.loads(fixture)
        self.assertEqual(set(document), {"Id", "Image", "Mounts", "Labels"})
        self.assertEqual(len(document["Labels"]), 3)

    def test_cleanup_only_runs_after_successful_probe_and_activation(self):
        script = (SCRIPT_DIR / "install_airgap.sh").read_text()
        call = script.rindex("cleanup_after_success")
        success = script.rindex("SUCCESS=1")
        self.assertLess(script.index("/helpers/airgap_probe.py --token"), success)
        self.assertLess(script.index("/helpers/airgap_config.py activate"), success)
        self.assertLess(success, call)
        self.assertIn("if ! cleanup_after_success; then", script)
        self.assertNotIn('cp -R -- "$BUNDLE_DIR/."', script)


if __name__ == "__main__":
    unittest.main()
