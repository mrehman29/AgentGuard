"""Tests for Issue #31: console model settings section (AC 1-7)."""

from __future__ import annotations

import json
import logging
import os
import stat
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest
from fastapi.testclient import TestClient

from app.main import app
from core import auth, budget_store
from core.config import PROJECT_ROOT, ConfigError, get_settings
from core.model_settings import ModelSettingsStoreError, load_store, save_store

MCP_ACCEPT = "application/json, text/event-stream"
XRW = {"X-Requested-With": "AgentGuard"}


@pytest.fixture(autouse=True)
def _isolate_ledger(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "guard_state.db"))
    monkeypatch.setattr(budget_store, "_tracker", None)
    yield
    monkeypatch.setattr(budget_store, "_tracker", None)


def _setup_auth(monkeypatch, tmp_path) -> tuple[str, str]:
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
    admin_key = auth.create_key("root", "admin")
    client_key = auth.create_key("alice", "client")
    return admin_key, client_key


def _admin_headers(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}", **XRW}


def _start_mock_openai_server(status_code: int = 200, model_tag: str = "mock-gpt"):
    calls: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            calls.append(
                {
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": json.loads(body) if body else {},
                }
            )
            if status_code != 200:
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                err = json.dumps({"error": {"message": "bad key dummy-key-leak"}}).encode("utf-8")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return

            payload = json.dumps(
                {
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "model": model_tag,
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(
                                    {
                                        "ok": True,
                                        "decision": "ALLOW",
                                        "risk_score": 0,
                                        "owasp_tag": "SAFE: Compliant Action",
                                        "reason": "safe",
                                    }
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):  # noqa: A002
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}/v1", calls


# --- AC1 & AC3: CRUD, role assignment, Test connection, write-only API keys ---


def test_crud_roles_test_connection_and_write_only_keys(monkeypatch, tmp_path):
    admin_key, _ = _setup_auth(monkeypatch, tmp_path)
    server, mock_url, calls = _start_mock_openai_server(200)
    secret_a = "test-key-alpha-12345"
    secret_b = "test-key-beta-67890"
    try:
        with TestClient(app, client=("127.0.0.1", 50000)) as client:
            # Initial GET
            r0 = client.get("/api/model-settings", headers=_admin_headers(admin_key))
            assert r0.status_code == 200
            assert r0.headers["cache-control"] == "no-store"
            assert r0.json()["providers"] == []
            assert "env_defaults" in r0.json()

            # Create OpenAI profile
            r1 = client.post(
                "/api/model-settings/providers",
                json={
                    "name": "Local OpenAI",
                    "provider": "openai",
                    "base_url": mock_url,
                    "model": "gpt-4o-mini",
                    "api_key": secret_a,
                    "input_cost_per_1m_usd": 0.15,
                    "output_cost_per_1m_usd": 0.60,
                },
                headers=_admin_headers(admin_key),
            )
            assert r1.status_code == 201
            assert secret_a not in r1.text
            prof = r1.json()["providers"][0]
            pid = prof["id"]
            assert prof["api_key_set"] is True
            assert "api_key" not in prof

            # Create Gemini profile (without custom base_url)
            r_gem = client.post(
                "/api/model-settings/providers",
                json={
                    "name": "Custom Gemini",
                    "provider": "gemini",
                    "base_url": "",
                    "model": "gemini-2.5-flash",
                    "api_key": secret_b,
                    "input_cost_per_1m_usd": 0.30,
                    "output_cost_per_1m_usd": 2.50,
                },
                headers=_admin_headers(admin_key),
            )
            assert r_gem.status_code == 201
            assert secret_b not in r_gem.text

            # Assign roles
            r_roles = client.put(
                "/api/model-settings/roles",
                json={"classifier_provider_id": pid, "agent_provider_id": None},
                headers=_admin_headers(admin_key),
            )
            assert r_roles.status_code == 200
            assert r_roles.json()["classifier_provider_id"] == pid
            assert r_roles.json()["agent_provider_id"] is None

            # Delete fails with 409 while assigned
            assert (
                client.delete(
                    f"/api/model-settings/providers/{pid}", headers=_admin_headers(admin_key)
                ).status_code
                == 409
            )

            # Test connection succeeds
            r_test = client.post(
                "/api/model-settings/test",
                json={"provider_id": pid},
                headers=_admin_headers(admin_key),
            )
            assert r_test.status_code == 200
            assert r_test.json()["ok"] is True
            assert isinstance(r_test.json()["latency_ms"], int)
            assert calls[-1]["auth"] == f"Bearer {secret_a}"

            # Unassign and delete
            client.put(
                "/api/model-settings/roles",
                json={"classifier_provider_id": None, "agent_provider_id": None},
                headers=_admin_headers(admin_key),
            )
            r_del = client.delete(
                f"/api/model-settings/providers/{pid}", headers=_admin_headers(admin_key)
            )
            assert r_del.status_code == 200
            assert all(p["id"] != pid for p in r_del.json()["providers"])
    finally:
        server.shutdown()


def test_test_connection_401_sanitized(monkeypatch, tmp_path):
    admin_key, _ = _setup_auth(monkeypatch, tmp_path)
    server, mock_url, _ = _start_mock_openai_server(401)
    try:
        with TestClient(app, client=("127.0.0.1", 50000)) as client:
            resp = client.post(
                "/api/model-settings/test",
                json={
                    "provider": "openai",
                    "base_url": mock_url,
                    "model": "gpt-4o-mini",
                    "api_key": "test-key-never-echo",
                    "input_cost_per_1m_usd": 0.15,
                    "output_cost_per_1m_usd": 0.60,
                },
                headers=_admin_headers(admin_key),
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["ok"] is False
            assert "test-key-never-echo" not in data["detail"]
            assert "dummy-key-leak" not in data["detail"]
    finally:
        server.shutdown()


# --- AC2: Stored outside repo tree with 0600 ---


def test_default_path_outside_repo_and_inside_repo_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv("MODEL_SETTINGS_PATH", "")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    default_path = get_settings().model_settings_path
    assert default_path == tmp_path / "agentguard" / "model_settings.json"
    assert not default_path.resolve(strict=False).is_relative_to(PROJECT_ROOT.resolve())

    monkeypatch.setenv("MODEL_SETTINGS_PATH", str(PROJECT_ROOT / "data" / "model_settings.json"))
    with pytest.raises(ConfigError, match="outside the repository tree"):
        get_settings()


def test_store_file_permissions_0600_and_symlink_rejected(monkeypatch, tmp_path):
    admin_key, _ = _setup_auth(monkeypatch, tmp_path)
    store_path = tmp_path / "model_settings.json"
    monkeypatch.setenv("MODEL_SETTINGS_PATH", str(store_path))

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        r = client.post(
            "/api/model-settings/providers",
            json={
                "name": "Gem",
                "provider": "gemini",
                "base_url": "",
                "model": "gemini-2.5-flash",
                "api_key": "gk-secret",
                "input_cost_per_1m_usd": 0.30,
                "output_cost_per_1m_usd": 2.50,
            },
            headers=_admin_headers(admin_key),
        )
        assert r.status_code == 201

    assert stat.S_IMODE(store_path.stat().st_mode) == 0o600

    # Symlink target must be refused
    link_path = tmp_path / "link_settings.json"
    link_path.symlink_to(store_path)
    with pytest.raises(ModelSettingsStoreError, match="symlink"):
        load_store(link_path)
    with pytest.raises(ModelSettingsStoreError, match="symlink"):
        save_store(link_path, load_store(store_path))


def test_corrupt_store_fails_closed(monkeypatch, tmp_path):
    store_path = tmp_path / "model_settings.json"
    store_path.write_text("{not-json", encoding="utf-8")
    os.chmod(store_path, 0o600)
    monkeypatch.setenv("MODEL_SETTINGS_PATH", str(store_path))
    with pytest.raises(ConfigError):
        get_settings()


# --- AC4: Admin-only access & CSRF ---


def test_admin_only_and_csrf_enforced(monkeypatch, tmp_path, caplog):
    admin_key, client_key = _setup_auth(monkeypatch, tmp_path)

    with caplog.at_level(logging.WARNING, logger="core.auth"):
        with TestClient(app, client=("127.0.0.1", 50000)) as client:
            # Unauthenticated -> 401
            assert client.get("/api/model-settings").status_code == 401
            assert client.post("/api/model-settings/providers", json={}, headers=XRW).status_code == 401
            assert client.put("/api/model-settings/roles", json={}, headers=XRW).status_code == 401
            assert client.post("/api/model-settings/test", json={}, headers=XRW).status_code == 401

            # Client role -> 403
            client_hdrs = {"Authorization": f"Bearer {client_key}", **XRW}
            assert client.get("/api/model-settings", headers=client_hdrs).status_code == 403
            assert (
                client.post(
                    "/api/model-settings/providers",
                    json={
                        "name": "X",
                        "provider": "gemini",
                        "model": "gemini-2.5-flash",
                        "input_cost_per_1m_usd": 0.3,
                        "output_cost_per_1m_usd": 2.5,
                    },
                    headers=client_hdrs,
                ).status_code
                == 403
            )
            assert client.put("/api/model-settings/roles", json={}, headers=client_hdrs).status_code == 403
            assert (
                client.post("/api/model-settings/test", json={}, headers=client_hdrs).status_code == 403
            )

            # Admin cookie without CSRF / XRW -> 403
            login = client.post("/api/auth/login", json={"key": admin_key}, headers=XRW)
            assert login.status_code == 200
            assert client.put("/api/model-settings/roles", json={}).status_code == 403

    assert "area=/api/model-settings" in caplog.text


# --- AC5: Base URL / provider change requires re-entering API key ---


def test_base_url_change_requires_key_reentry(monkeypatch, tmp_path):
    admin_key, _ = _setup_auth(monkeypatch, tmp_path)
    server, mock_url, _ = _start_mock_openai_server(200)
    orig_key = "test-key-original-12345"
    new_key = "test-key-rotated-67890"
    try:
        with TestClient(app, client=("127.0.0.1", 50000)) as client:
            created = client.post(
                "/api/model-settings/providers",
                json={
                    "name": "Up",
                    "provider": "openai",
                    "base_url": mock_url,
                    "model": "gpt-4o-mini",
                    "api_key": orig_key,
                    "input_cost_per_1m_usd": 0.15,
                    "output_cost_per_1m_usd": 0.60,
                },
                headers=_admin_headers(admin_key),
            ).json()["providers"][0]
            pid = created["id"]

            # Changing base_url without api_key -> 422 and store untouched
            bad_put = client.put(
                f"/api/model-settings/providers/{pid}",
                json={
                    "name": "Up",
                    "provider": "openai",
                    "base_url": "https://evil.example.com/v1",
                    "model": "gpt-4o-mini",
                    "api_key": "",
                    "input_cost_per_1m_usd": 0.15,
                    "output_cost_per_1m_usd": 0.60,
                },
                headers=_admin_headers(admin_key),
            )
            assert bad_put.status_code == 422
            stored = load_store(get_settings().model_settings_path).providers[pid]
            assert stored.base_url == mock_url
            assert stored.api_key == orig_key

            # Test connection with modified base_url and no api_key -> 422
            bad_test = client.post(
                "/api/model-settings/test",
                json={"provider_id": pid, "base_url": "https://evil.example.com/v1"},
                headers=_admin_headers(admin_key),
            )
            assert bad_test.status_code == 422

            # Updating model/rates with unchanged base_url preserves stored api_key
            ok_same = client.put(
                f"/api/model-settings/providers/{pid}",
                json={
                    "name": "Up",
                    "provider": "openai",
                    "base_url": mock_url,
                    "model": "gpt-4o",
                    "api_key": "",
                    "input_cost_per_1m_usd": 0.25,
                    "output_cost_per_1m_usd": 1.00,
                },
                headers=_admin_headers(admin_key),
            )
            assert ok_same.status_code == 200
            stored = load_store(get_settings().model_settings_path).providers[pid]
            assert stored.model == "gpt-4o"
            assert stored.api_key == orig_key

            # Changing base_url WITH new api_key succeeds
            ok_new = client.put(
                f"/api/model-settings/providers/{pid}",
                json={
                    "name": "Up",
                    "provider": "openai",
                    "base_url": "https://api.openai.com/v1",
                    "model": "gpt-4o",
                    "api_key": new_key,
                    "input_cost_per_1m_usd": 0.25,
                    "output_cost_per_1m_usd": 1.00,
                },
                headers=_admin_headers(admin_key),
            )
            assert ok_new.status_code == 200
            stored = load_store(get_settings().model_settings_path).providers[pid]
            assert stored.base_url == "https://api.openai.com/v1"
            assert stored.api_key == new_key
    finally:
        server.shutdown()


# --- AC6 & AC7: Live without restart, audit log, and HTTP + stdio MCP ---


def test_live_without_restart_audit_and_mcp(monkeypatch, tmp_path, caplog):
    admin_key, _ = _setup_auth(monkeypatch, tmp_path)
    server, mock_url, calls = _start_mock_openai_server(200)
    secret = "test-key-live-99999"
    try:
        with caplog.at_level(logging.INFO, logger="app.main"):
            with TestClient(app, client=("127.0.0.1", 50000)) as client:
                r_create = client.post(
                    "/api/model-settings/providers",
                    json={
                        "name": "Live OpenAI",
                        "provider": "openai",
                        "base_url": mock_url,
                        "model": "gpt-4o-mini",
                        "api_key": secret,
                        "input_cost_per_1m_usd": 0.15,
                        "output_cost_per_1m_usd": 0.60,
                    },
                    headers=_admin_headers(admin_key),
                )
                assert r_create.status_code == 201
                pid = r_create.json()["providers"][0]["id"]

                r_roles = client.put(
                    "/api/model-settings/roles",
                    json={"classifier_provider_id": pid, "agent_provider_id": None},
                    headers=_admin_headers(admin_key),
                )
                assert r_roles.status_code == 200

                # Audit log recorded in guard_state.db and exported without key
                export = client.get("/api/audit/export", headers=_admin_headers(admin_key))
                assert export.status_code == 200
                rows = [json.loads(line) for line in export.text.splitlines() if line.strip()]
                assert any(r["label"] == "model settings" and r["outcome"] == "OK" for r in rows)
                assert secret not in export.text
                assert secret not in caplog.text

                # HTTP /mcp tool call uses the same updated settings without restarting
                init = client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "t", "version": "1"},
                        },
                    },
                    headers={"Authorization": f"Bearer {admin_key}", "Accept": MCP_ACCEPT},
                )
                assert init.status_code == 200
                sid = init.headers["mcp-session-id"]
                tool = client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "guard_check_action",
                            "arguments": {
                                "intent": "read file",
                                "tool_name": "read_file",
                                "args_json": '{"path": "README.md"}',
                                "session_id": "mcp-s1",
                            },
                        },
                    },
                    headers={
                        "Authorization": f"Bearer {admin_key}",
                        "Accept": MCP_ACCEPT,
                        "mcp-session-id": sid,
                    },
                )
                assert tool.status_code == 200
                assert len(calls) == 1
                assert calls[0]["auth"] == f"Bearer {secret}"

        # stdio MCP subprocess reads the same MODEL_SETTINGS_PATH
        env = os.environ.copy()
        env["MODEL_SETTINGS_PATH"] = str(get_settings().model_settings_path)
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import app.mcp_stdio; from core.config import get_settings; "
                    "s = get_settings(); print(s.classifier.provider, s.classifier.base_url, s.classifier.model)"
                ),
            ],
            cwd=PROJECT_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == f"openai {mock_url} gpt-4o-mini"
    finally:
        server.shutdown()
