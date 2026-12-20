from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from koda_mcp.server import create_app, load_config
import test_server as _server_tests

USER_KEY = "sk-" + "a1" * 16
ADMIN_KEY = "sk-" + "b2" * 16
PENDING_KEY = "sk-" + "c3" * 16
REDIRECT_KEY = "sk-" + "d4" * 16
# Shaped like an Open WebUI login session (HS256 JWT) forwarded by "Session" auth.
SESSION = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6InVzZXItMSJ9." + "s1" * 22
EXPIRED_SESSION = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6InVzZXItOSJ9." + "x9" * 22
LISTING = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()


class _FakeOpenWebUI(BaseHTTPRequestHandler):
    """Answers like Open WebUI's GET /api/v1/auths/ for a few known keys."""

    users = {
        USER_KEY: {"id": "user-1", "email": "user1@example.invalid", "role": "user"},
        ADMIN_KEY: {"id": "admin-1", "email": "admin@example.invalid", "role": "admin"},
        PENDING_KEY: {"id": "pending-1", "email": "pending@example.invalid", "role": "pending"},
        SESSION: {"id": "user-1", "email": "user1@example.invalid", "role": "user"},
    }
    seen: list[tuple[str, str]] = []
    # Open WebUI 0.12+: /auths/ refuses API keys, /users/user/status answers them.
    modern = False

    def do_GET(self) -> None:  # noqa: N802
        key = self.headers.get("Authorization", "").removeprefix("Bearer ")
        type(self).seen.append((self.path, key))
        user = self.users.get(key)
        if key == REDIRECT_KEY:
            self.send_response(307)
            self.send_header("Location", "/elsewhere")
            self.end_headers()
            return
        if self.path == "/api/v1/auths/" and self.modern and key.startswith("sk-"):
            status, document = 403, {"detail": "A human session is required."}
        elif self.path == "/api/v1/auths/":
            status, document = (200, {**user, "token": key, "token_type": "Bearer"}) if user else (401, {"detail": "invalid"})
        elif self.path == "/api/v1/users/user/status" and self.modern:
            ok = user is not None and user["role"] != "pending"
            status, document = (200, {**user, "settings": {}}) if ok else (401, {"detail": "invalid"})
        else:
            status, document = 404, {"detail": "Not Found"}
        body = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


class OpenWebUIKeyTests(unittest.TestCase):
    _scope = _server_tests.ServerTests._scope
    _call = _server_tests.ServerTests._call

    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        _FakeOpenWebUI.seen = []
        _FakeOpenWebUI.modern = False
        self.webui = ThreadingHTTPServer(("127.0.0.1", 0), _FakeOpenWebUI)
        threading.Thread(target=self.webui.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.webui.server_address[1]}"
        self.service_token = "koda-test-token-256-bit-placeholder-value-123456"
        self.config_path = self._config({"url": self.url, "allowed_roles": ["admin", "user"]})
        # One loop and one lifespan per app: the MCP session manager starts only once.
        self.loop = asyncio.new_event_loop()
        self.lifespans: list[tuple[asyncio.Queue[dict[str, Any]], asyncio.Task[Any]]] = []

    def tearDown(self) -> None:
        for events, task in self.lifespans:
            events.put_nowait({"type": "lifespan.shutdown"})
            self.loop.run_until_complete(task)
        self.loop.close()
        self._stop_webui()
        self.tempdir.cleanup()

    def _stop_webui(self) -> None:
        if self.webui is not None:
            self.webui.shutdown()
            self.webui.server_close()
            self.webui = None

    def _config(self, openwebui: Any, name: str = "koda_mcp.json") -> Path:
        path = self.root / name
        document = {
            "public_host": "koda-mcp.internal.example",
            "allowed_origins": ["https://openwebui.internal.example"],
            "tokens": [{"id": "openwebui-service", "token_sha256": hashlib.sha256(self.service_token.encode()).hexdigest(), "enabled": True}],
            "openwebui_api_keys": openwebui,
        }
        path.write_text(json.dumps(document), encoding="utf-8")
        os.chmod(path, 0o400)
        return path

    def _app(self, path: Path) -> Any:
        app = create_app(path)
        events: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        started = asyncio.Event()

        async def send(message: dict[str, Any]) -> None:
            if message.get("type") == "lifespan.startup.complete":
                started.set()

        events.put_nowait({"type": "lifespan.startup"})
        scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.3"}}
        task = self.loop.create_task(app(scope, events.get, send))
        with contextlib.redirect_stdout(io.StringIO()):
            self.loop.run_until_complete(started.wait())
        self.lifespans.append((events, task))
        return app

    def _list(self, app: Any, key: str) -> tuple[int, str, str]:
        headers = [
            (b"host", b"koda-mcp.internal.example"),
            (b"authorization", f"Bearer {key}".encode()),
            (b"content-type", b"application/json"),
            (b"accept", b"application/json, text/event-stream"),
        ]
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            messages, _ = self.loop.run_until_complete(self._call(app, self._scope("POST", "/mcp", headers), LISTING))
        status = next(m["status"] for m in messages if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body").decode()
        return status, body, stream.getvalue()

    def test_user_and_admin_keys_are_accepted_and_audited_by_user_id(self) -> None:
        app = self._app(self.config_path)
        for key, user_id in ((USER_KEY, "user-1"), (ADMIN_KEY, "admin-1")):
            status, body, log = self._list(app, key)
            self.assertEqual(status, 200, body)
            self.assertEqual(len(json.loads(body)["result"]["tools"]), 6)
            self.assertEqual(json.loads(log.strip().splitlines()[-1])["token_id"], f"openwebui:{user_id}")
            self.assertNotIn(key, log)

    def test_unknown_and_pending_keys_are_rejected(self) -> None:
        app = self._app(self.config_path)
        for key in ("sk-" + "e5" * 16, PENDING_KEY):
            status, _, log = self._list(app, key)
            self.assertEqual(status, 401)
            self.assertNotIn(key, log)

    def test_newer_open_webui_is_asked_through_user_status(self) -> None:
        _FakeOpenWebUI.modern = True
        app = self._app(self.config_path)
        status, _, log = self._list(app, USER_KEY)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(log.strip().splitlines()[-1])["token_id"], "openwebui:user-1")
        for key in ("sk-" + "e5" * 16, PENDING_KEY):
            self.assertEqual(self._list(app, key)[0], 401)
        self.assertEqual([path for path, _ in _FakeOpenWebUI.seen[:2]], ["/api/v1/auths/", "/api/v1/users/user/status"])

    def test_open_webui_session_tokens_are_accepted_and_audited_by_user_id(self) -> None:
        _FakeOpenWebUI.modern = True
        app = self._app(self.config_path)
        status, body, log = self._list(app, SESSION)
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(log.strip().splitlines()[-1])["token_id"], "openwebui:user-1")
        self.assertNotIn(SESSION, log)
        self.assertEqual(self._list(app, EXPIRED_SESSION)[0], 401)
        # Sessions are answered by /auths/ itself, also on Open WebUI 0.12+.
        self.assertEqual({path for path, _ in _FakeOpenWebUI.seen}, {"/api/v1/auths/"})

    def test_roles_can_be_limited_to_admins(self) -> None:
        app = self._app(self._config({"url": self.url, "allowed_roles": ["admin"]}, "admins.json"))
        self.assertEqual(self._list(app, USER_KEY)[0], 401)
        self.assertEqual(self._list(app, ADMIN_KEY)[0], 200)

    def test_answers_are_cached_so_open_webui_is_asked_once(self) -> None:
        app = self._app(self.config_path)
        for _ in range(3):
            self.assertEqual(self._list(app, USER_KEY)[0], 200)
            self.assertEqual(self._list(app, "sk-" + "e5" * 16)[0], 401)
        self.assertEqual(len(_FakeOpenWebUI.seen), 2)

    def test_service_tokens_and_non_key_bearers_never_reach_open_webui(self) -> None:
        app = self._app(self.config_path)
        self.assertEqual(self._list(app, self.service_token)[0], 200)
        self.assertEqual(self._list(app, "not-an-openwebui-key-but-long-enough-123")[0], 401)
        self.assertEqual(self._list(app, "eyJ.not-a-jwt." + "z" * 40)[0], 401)
        self.assertEqual(_FakeOpenWebUI.seen, [])

    def test_keys_are_not_forwarded_when_feature_is_off(self) -> None:
        path = self.root / "plain.json"
        document = json.loads(self.config_path.read_text())
        del document["openwebui_api_keys"]
        path.write_text(json.dumps(document), encoding="utf-8")
        os.chmod(path, 0o400)
        self.assertEqual(self._list(self._app(path), USER_KEY)[0], 401)
        self.assertEqual(_FakeOpenWebUI.seen, [])

    def test_unreachable_or_redirecting_open_webui_fails_closed(self) -> None:
        self.assertEqual(self._list(self._app(self.config_path), REDIRECT_KEY)[0], 503)
        self.assertEqual([path for path, _ in _FakeOpenWebUI.seen], ["/api/v1/auths/"])
        self._stop_webui()
        status, body, _ = self._list(self._app(self.config_path), USER_KEY)
        self.assertEqual((status, json.loads(body)), (503, {"error": "identity_provider_unavailable"}))

    def test_garbled_http_answer_fails_closed_with_503(self) -> None:
        import socket

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)

        def garble() -> None:
            for _ in range(2):
                connection, _ = listener.accept()
                connection.recv(4096)
                connection.sendall(b"NOT-HTTP garbage\r\n\r\n")
                connection.close()

        threading.Thread(target=garble, daemon=True).start()
        path = self._config({"url": f"http://127.0.0.1:{listener.getsockname()[1]}", "allowed_roles": ["user"]}, "garbled.json")
        try:
            self.assertEqual(self._list(self._app(path), USER_KEY)[0], 503)
        finally:
            listener.close()

    def test_lookups_beyond_the_waiting_limit_are_refused(self) -> None:
        from koda_mcp.server import IdentityProviderUnavailable, OpenWebUIKeyVerifier, OpenWebUIKeyConfig

        verifier = OpenWebUIKeyVerifier(OpenWebUIKeyConfig(self.url, ("user",)))
        verifier._waiting = verifier.MAX_WAITING
        with self.assertRaises(IdentityProviderUnavailable):
            self.loop.run_until_complete(verifier.identify(USER_KEY))
        self.assertEqual(_FakeOpenWebUI.seen, [])
        verifier._waiting = 0
        self.assertEqual(self.loop.run_until_complete(verifier.identify(USER_KEY)), "openwebui:user-1")

    def test_invalid_openwebui_settings_fail_closed(self) -> None:
        for index, value in enumerate(
            [
                {"url": self.url},
                {"url": self.url + "/api", "allowed_roles": ["user"]},
                {"url": "ftp://open-webui:8080", "allowed_roles": ["user"]},
                {"url": "http://u:p@open-webui:8080", "allowed_roles": ["user"]},
                {"url": self.url, "allowed_roles": ["pending"]},
                {"url": self.url, "allowed_roles": []},
                {"url": self.url, "allowed_roles": ["user", "user"]},
                "http://open-webui:8080",
            ]
        ):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                load_config(self._config(value, f"invalid-{index}.json"))


if __name__ == "__main__":
    unittest.main()
