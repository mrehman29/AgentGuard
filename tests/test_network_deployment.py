"""Tests for Issue #34: configurable network deployment (hosts, origins, TLS, security headers)."""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from app.main import CONTENT_SECURITY_POLICY, app
from app.mcp_server import mcp, sync_transport_security
from core import auth
from core.config import (
    DEFAULT_ALLOWED_HOSTS,
    DEFAULT_ALLOWED_ORIGINS,
    DEFAULT_MCP_ALLOWED_HOSTS,
    PROJECT_ROOT,
    ConfigError,
    get_settings,
)

MCP_ACCEPT = "application/json, text/event-stream"
MCP_INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "test-client", "version": "1.0"},
    },
}


@pytest.fixture(autouse=True)
def _isolate_network_env(monkeypatch, tmp_path):
    monkeypatch.delenv("ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "guard_state.db"))
    sync_transport_security(get_settings())
    yield
    monkeypatch.delenv("ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    sync_transport_security(get_settings())


def _create_admin_key() -> str:
    return auth.create_key("admin", "admin")


def _assert_security_headers(headers, *, expect_hsts: bool) -> None:
    csp = headers["content-security-policy"]
    assert csp == CONTENT_SECURITY_POLICY
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "font-src 'self' data:" in csp
    assert "frame-ancestors 'none'" in csp
    assert headers["x-frame-options"] == "DENY"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["permissions-policy"] == (
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    )
    assert headers["cross-origin-opener-policy"] == "same-origin"
    if expect_hsts:
        assert headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
    else:
        assert "strict-transport-security" not in headers


# --- AC1: Configurable hosts & origins for web and MCP; default stays loopback ---


def test_default_loopback_hosts_and_origins():
    settings = get_settings()
    assert settings.allowed_hosts == DEFAULT_ALLOWED_HOSTS
    assert settings.mcp_allowed_hosts == DEFAULT_MCP_ALLOWED_HOSTS
    assert settings.allowed_origins == DEFAULT_ALLOWED_ORIGINS
    assert settings.mcp_allowed_origins == DEFAULT_ALLOWED_ORIGINS
    assert settings.hosts_explicit is False
    assert settings.origins_explicit is False

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        for host in ("127.0.0.1", "localhost"):
            r = client.get("/", headers={"Host": host})
            assert r.status_code == 200
            r_mcp = client.post(
                "/mcp",
                json=MCP_INIT_BODY,
                headers={"Host": host, "Accept": MCP_ACCEPT},
            )
            assert r_mcp.status_code == 200

        assert client.get("/", headers={"Host": "guard.example.com"}).status_code == 400
        # *.localhost is allowed for web but refused by McpHostMiddleware (421)
        assert (
            client.post(
                "/mcp",
                json=MCP_INIT_BODY,
                headers={"Host": "sub.localhost", "Accept": MCP_ACCEPT},
            ).status_code
            == 421
        )
        assert (
            client.post(
                "/api/auth/login",
                json={"key": "x"},
                headers={"Host": "127.0.0.1", "Origin": "https://evil.example.com"},
            ).status_code
            == 403
        )
        # Cross-port loopback origin stays refused when ALLOWED_ORIGINS is unset
        assert (
            client.post(
                "/api/auth/login",
                json={"key": "x"},
                headers={"Host": "127.0.0.1:8000", "Origin": "http://localhost:3000"},
            ).status_code
            == 403
        )


def test_configured_non_loopback_hosts_and_origins_for_web_and_mcp(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "required")
    secret = _create_admin_key()
    monkeypatch.setenv("ALLOWED_HOSTS", "GUARD.EXAMPLE.COM")
    monkeypatch.setenv("ALLOWED_ORIGINS", "HTTPS://GUARD.EXAMPLE.COM")

    settings = get_settings()
    assert settings.allowed_hosts == ("guard.example.com",)
    assert settings.mcp_allowed_hosts == ("guard.example.com", "guard.example.com:*")
    assert settings.allowed_origins == ("https://guard.example.com",)
    assert settings.origins_explicit is True

    with TestClient(app, base_url="https://guard.example.com") as client:
        # TransportSecuritySettings on FastMCP was synced at lifespan startup
        assert mcp.settings.transport_security is not None
        assert "guard.example.com" in mcp.settings.transport_security.allowed_hosts
        assert "https://guard.example.com" in mcp.settings.transport_security.allowed_origins

        assert client.get("/health").status_code == 200
        login = client.post(
            "/api/auth/login",
            json={"key": secret},
            headers={
                "Origin": "https://guard.example.com",
                "X-Requested-With": "AgentGuard",
            },
        )
        assert login.status_code == 200

        mcp_resp = client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={
                "Authorization": f"Bearer {secret}",
                "Origin": "https://guard.example.com",
                "Accept": MCP_ACCEPT,
            },
        )
        assert mcp_resp.status_code == 200

        # Unconfigured hosts and origins remain refused
        assert client.get("/health", headers={"Host": "other.example.com"}).status_code == 400
        assert (
            client.post(
                "/mcp",
                json=MCP_INIT_BODY,
                headers={
                    "Authorization": f"Bearer {secret}",
                    "Host": "other.example.com",
                    "Accept": MCP_ACCEPT,
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/mcp",
                json=MCP_INIT_BODY,
                headers={
                    "Authorization": f"Bearer {secret}",
                    "Origin": "https://evil.example.com",
                    "Accept": MCP_ACCEPT,
                },
            ).status_code
            == 403
        )


def test_explicit_port_in_allowed_hosts_enforced_and_derived(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "required")
    secret = _create_admin_key()
    monkeypatch.setenv("ALLOWED_HOSTS", "guard.example.com:8443")

    settings = get_settings()
    assert settings.allowed_hosts == ("guard.example.com",)
    assert settings.mcp_allowed_hosts == ("guard.example.com:8443",)
    assert settings.allowed_origins == ("https://guard.example.com:8443",)
    assert settings.origins_explicit is False

    with TestClient(app, base_url="https://guard.example.com:8443") as client:
        assert client.get("/health").status_code == 200
        assert (
            client.post(
                "/mcp",
                json=MCP_INIT_BODY,
                headers={
                    "Authorization": f"Bearer {secret}",
                    "Origin": "https://guard.example.com:8443",
                    "Accept": MCP_ACCEPT,
                },
            ).status_code
            == 200
        )

        # Wrong port is refused on both web and MCP
        assert (
            client.get("/health", headers={"Host": "guard.example.com:9000"}).status_code == 400
        )
        assert (
            client.post(
                "/mcp",
                json=MCP_INIT_BODY,
                headers={
                    "Authorization": f"Bearer {secret}",
                    "Host": "guard.example.com:9000",
                    "Accept": MCP_ACCEPT,
                },
            ).status_code
            == 400
        )


def test_auto_derived_origin_accepts_https_and_refuses_http(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "required")
    secret = _create_admin_key()
    monkeypatch.setenv("ALLOWED_HOSTS", "guard.example.com")

    settings = get_settings()
    assert settings.allowed_origins == ("https://guard.example.com", "https://guard.example.com:*")

    with TestClient(app, base_url="https://guard.example.com") as client:
        ok = client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={
                "Authorization": f"Bearer {secret}",
                "Origin": "https://guard.example.com",
                "Accept": MCP_ACCEPT,
            },
        )
        assert ok.status_code == 200

        bad = client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={
                "Authorization": f"Bearer {secret}",
                "Origin": "http://guard.example.com",
                "Accept": MCP_ACCEPT,
            },
        )
        assert bad.status_code == 403


def test_www_redirect_disabled(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "required")
    _create_admin_key()
    monkeypatch.setenv("ALLOWED_HOSTS", "www.guard.example.com")

    with TestClient(app, base_url="https://www.guard.example.com", follow_redirects=False) as c:
        resp = c.get("/health", headers={"Host": "guard.example.com"})
        assert resp.status_code == 400


@pytest.mark.parametrize(
    "bad_hosts",
    [
        "guard.example.com,",
        ",guard.example.com",
        "a.com, ,b.com",
        "*",
        "*.example.com",
        "https://guard.example.com",
        "guard.example.com/path",
        "user@guard.example.com",
        "guard.example.com:",
        "guard.example.com:99999",
    ],
)
def test_invalid_allowed_hosts_raises_config_error(monkeypatch, bad_hosts):
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("ALLOWED_HOSTS", bad_hosts)
    with pytest.raises(ConfigError):
        get_settings()


@pytest.mark.parametrize(
    "bad_origins",
    [
        "https://guard.example.com,",
        "https://*",
        "https://*.example.com",
        "https://guard.example.com:*",
        "ftp://guard.example.com",
        "https://guard.example.com/path",
        "https://user@guard.example.com",
        "https://guard.example.com?x=1",
        "guard.example.com",
    ],
)
def test_invalid_allowed_origins_raises_config_error(monkeypatch, bad_origins):
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("ALLOWED_ORIGINS", bad_origins)
    with pytest.raises(ConfigError):
        get_settings()


# --- AC2: Startup refuses non-loopback configuration without authentication ---


@pytest.mark.parametrize(
    ("var", "val"),
    [
        ("ALLOWED_HOSTS", "guard.example.com"),
        ("ALLOWED_HOSTS", "0.0.0.0"),
        ("ALLOWED_HOSTS", "192.168.1.5"),
        ("ALLOWED_HOSTS", "testserver"),
        ("ALLOWED_ORIGINS", "https://guard.example.com"),
    ],
)
def test_non_loopback_with_auth_disabled_refused(monkeypatch, var, val):
    monkeypatch.setenv("AUTH_MODE", "disabled")
    monkeypatch.setenv(var, val)
    with pytest.raises(ConfigError, match="AUTH_MODE=required"):
        get_settings()
    with pytest.raises(ConfigError, match="AUTH_MODE=required"):
        with TestClient(app):
            pass


def test_uvicorn_exits_nonzero_on_non_loopback_without_auth(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = os.environ.copy()
    env.update(
        {
            "AUTH_MODE": "disabled",
            "ALLOWED_HOSTS": "guard.example.com",
            "SQLITE_DB_PATH": str(tmp_path / "guard.db"),
            "AUTH_DB_PATH": str(tmp_path / "auth.db"),
            "LIMITS_DB_PATH": str(tmp_path / "limits.db"),
        }
    )
    proc = subprocess.run(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0


def test_explicit_loopback_with_auth_disabled_starts(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "disabled")
    monkeypatch.setenv("ALLOWED_HOSTS", "127.0.0.1,localhost")
    monkeypatch.setenv("ALLOWED_ORIGINS", "http://127.0.0.1:8000")

    settings = get_settings()
    assert settings.allowed_hosts == ("127.0.0.1", "localhost")
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 50000)) as client:
        assert client.get("/health").status_code == 200


# --- AC3: Documented TLS reverse-proxy setup & Secure session cookie ---


def test_tls_reverse_proxy_docs_and_secure_cookie(monkeypatch):
    doc = (PROJECT_ROOT / "docs" / "tls_reverse_proxy.md").read_text(encoding="utf-8")
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/tls_reverse_proxy.md" in readme
    for token in (
        "--proxy-headers",
        "ALLOWED_HOSTS",
        "ALLOWED_ORIGINS",
        "AUTH_MODE=required",
        "Caddy",
        "nginx",
    ):
        assert token in doc

    monkeypatch.setenv("AUTH_MODE", "required")
    secret = _create_admin_key()
    monkeypatch.setenv("ALLOWED_HOSTS", "guard.example.com")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://guard.example.com")

    with TestClient(app, base_url="https://guard.example.com") as client:
        resp = client.post(
            "/api/auth/login",
            json={"key": secret},
            headers={
                "Origin": "https://guard.example.com",
                "X-Requested-With": "AgentGuard",
            },
        )
        assert resp.status_code == 200
        set_cookie = resp.headers.get("set-cookie", "")
        assert "__Host-agentguard_session=" in set_cookie
        assert "Secure" in set_cookie
        assert "HttpOnly" in set_cookie


# --- AC4: Content Security Policy and standard security headers ---


def test_security_headers_across_routes_and_errors(monkeypatch):
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        # 200 HTML
        r_index = client.get("/")
        assert r_index.status_code == 200
        _assert_security_headers(r_index.headers, expect_hsts=False)

        # 200 and 304 static
        r_static = client.get("/static/index.html")
        assert r_static.status_code == 200
        _assert_security_headers(r_static.headers, expect_hsts=False)
        r_304 = client.get(
            "/static/index.html", headers={"If-None-Match": r_static.headers["etag"]}
        )
        assert r_304.status_code == 304
        _assert_security_headers(r_304.headers, expect_hsts=False)

        # JSON API
        r_health = client.get("/health")
        assert r_health.status_code == 200
        _assert_security_headers(r_health.headers, expect_hsts=False)

        # NDJSON stream (/api/run)
        r_run = client.post(
            "/api/run",
            json={"prompt": "hello", "session_id": "hdr"},
            headers={"X-Requested-With": "AgentGuard"},
        )
        assert r_run.status_code == 200
        _assert_security_headers(r_run.headers, expect_hsts=False)

        # /mcp
        r_mcp = client.post("/mcp", json=MCP_INIT_BODY, headers={"Accept": MCP_ACCEPT})
        assert r_mcp.status_code == 200
        _assert_security_headers(r_mcp.headers, expect_hsts=False)

        # Error responses: 400 (HostMiddleware), 403 (OriginMiddleware), 421 (McpHostMiddleware)
        r_400 = client.get("/health", headers={"Host": "evil.example.com"})
        assert r_400.status_code == 400
        _assert_security_headers(r_400.headers, expect_hsts=False)

        r_403 = client.post(
            "/api/auth/login",
            json={"key": "x"},
            headers={"Origin": "https://evil.example.com"},
        )
        assert r_403.status_code == 403
        _assert_security_headers(r_403.headers, expect_hsts=False)

        r_421 = client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={"Host": "sub.localhost", "Accept": MCP_ACCEPT},
        )
        assert r_421.status_code == 421
        _assert_security_headers(r_421.headers, expect_hsts=False)

    # 401 and HSTS on HTTPS
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("ALLOWED_HOSTS", "guard.example.com")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://guard.example.com")
    secret = _create_admin_key()
    with TestClient(app, base_url="https://guard.example.com") as https_client:
        r_401 = https_client.get("/api/config")
        assert r_401.status_code == 401
        _assert_security_headers(r_401.headers, expect_hsts=True)

        r_ok = https_client.get("/health", headers={"Authorization": f"Bearer {secret}"})
        assert r_ok.status_code == 200
        _assert_security_headers(r_ok.headers, expect_hsts=True)


def test_configured_ipv6_host_is_accepted_on_web_and_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("ALLOWED_HOSTS", "[2001:db8::1]")
    secret = _create_admin_key()
    with TestClient(app, base_url="https://[2001:db8::1]") as client:
        r_health = client.get("/health", headers={"Authorization": f"Bearer {secret}"})
        assert r_health.status_code == 200
        r_mcp = client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={
                "Authorization": f"Bearer {secret}",
                "Origin": "https://[2001:db8::1]",
                "Accept": MCP_ACCEPT,
            },
        )
        assert r_mcp.status_code == 200
        assert client.get("/health", headers={"Host": "[2001:db8::2]"}).status_code == 400


def test_explicit_default_port_accepts_omitted_port_for_scheme(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("ALLOWED_HOSTS", "guard.example.com:443")
    secret = _create_admin_key()
    with TestClient(app, base_url="https://guard.example.com") as https_client:
        r_ok = https_client.get("/health", headers={"Authorization": f"Bearer {secret}"})
        assert r_ok.status_code == 200
        r_mcp = https_client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={
                "Authorization": f"Bearer {secret}",
                "Origin": "https://guard.example.com",
                "Accept": MCP_ACCEPT,
            },
        )
        assert r_mcp.status_code == 200
        r_bad_port = https_client.get(
            "/health",
            headers={"Host": "guard.example.com:8443", "Authorization": f"Bearer {secret}"},
        )
        assert r_bad_port.status_code == 400
    with TestClient(app, base_url="http://guard.example.com") as http_client:
        assert http_client.get("/health").status_code == 400


def test_allowed_origins_normalizes_default_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("ALLOWED_HOSTS", "guard.example.com")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://guard.example.com:443")
    settings = get_settings()
    assert settings.allowed_origins == ("https://guard.example.com",)
    secret = _create_admin_key()
    with TestClient(app, base_url="https://guard.example.com") as client:
        r_mcp = client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={
                "Authorization": f"Bearer {secret}",
                "Origin": "https://guard.example.com",
                "Accept": MCP_ACCEPT,
            },
        )
        assert r_mcp.status_code == 200
        r_mcp_port = client.post(
            "/mcp",
            json=MCP_INIT_BODY,
            headers={
                "Authorization": f"Bearer {secret}",
                "Origin": "https://GUARD.EXAMPLE.COM:443",
                "Accept": MCP_ACCEPT,
            },
        )
        assert r_mcp_port.status_code == 200

