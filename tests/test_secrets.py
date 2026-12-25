"""Provider keys from the environment, files and a secret manager (#49).

No real service is called: Secret Manager and Google credentials are faked.
"""

import asyncio
import base64
import io
import json
import logging
import os
import re
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import google.auth
import google.auth.transport.requests
import httpx2
import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from dotenv import dotenv_values
from fastapi.testclient import TestClient
from google.auth import aws, compute_engine, identity_pool
from google.genai import errors
from google.oauth2 import service_account

from app import main as app_main
from app import mcp_server, mcp_stdio
from core import audit, auth, budget_store, config, limits, secrets
from core.config import ConfigError, aget_settings, get_settings, get_settings_without_secrets
from core.providers import ModelError, get_provider
from core.providers import gemini as gemini_provider
from core.schemas import OwaspVerdict, SandboxRequest
from sandbox import cloudrun_provider, docker_provider, get_sandbox_provider
from sandbox.cloudrun_provider import CloudRunSandboxProvider
from sandbox.docker_provider import DockerSandboxProvider

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
REFERENCE = "gcp:projects/p1/secrets/s1/versions/latest"
CANARY = "canary-secret"
REAL_METADATA = compute_engine.Credentials
VERDICT = {
    "decision": "ALLOW", "risk_score": 1, "owasp_tag": "SAFE: Compliant Action", "reason": "ok",
}


@pytest.fixture(autouse=True)
def ledger(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "guard.db"))
    monkeypatch.setattr(budget_store, "_tracker", None)


@pytest.fixture
def project(monkeypatch, tmp_path):
    """A project directory of the test's own, whose .env is read as usual."""
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(config, "PROJECT_ROOT", root)
    monkeypatch.setattr(config, "dotenv_values", dotenv_values)
    monkeypatch.delenv("ENV_FILE_PATH", raising=False)
    return root


def key_file(path: Path, text="key-v1\n", mode=0o600) -> Path:
    path.write_text(text)
    path.chmod(mode)
    return path


def refused(match: str, call=get_settings) -> ConfigError:
    """The error, which must hold no secret and no other error."""
    with pytest.raises(ConfigError, match=match) as caught:
        call()
    assert CANARY not in str(caught.value)
    assert caught.value.__cause__ is None
    return caught.value


class FakeManager:
    """Secret Manager. Set `key`, or `status`, `body` or `error` for a failure."""

    def __init__(self):
        self.key = "key-v1"
        self.status = 200
        self.body = None
        self.error = None
        self.delay = 0.0
        self.calls = []
        self.options = []
        self.threads = []
        self.scopes = []
        self.began = threading.Event()

    def credentials(self, scopes):
        """Of the metadata service, as there is no credentials file."""
        self.scopes.append(scopes)
        credentials = SimpleNamespace(token=None)

        def refresh(request):
            credentials.token = "canary-secret-token"

        credentials.refresh = refresh
        return credentials

    def client(self, **options):
        self.options.append(options)
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def get(self, url, headers):
        key = self.key
        self.calls.append((url, headers))
        self.threads.append(threading.current_thread())
        self.began.set()
        time.sleep(self.delay)
        if self.error is not None:
            raise self.error
        body = self.body
        if body is None:
            body = json.dumps(
                {"payload": {"data": base64.b64encode(key.encode()).decode()}}
            ).encode()
        return httpx2.Response(self.status, content=body)


@pytest.fixture
def manager(monkeypatch, tmp_path):
    fake = FakeManager()
    monkeypatch.setattr(secrets, "SECURE_CONNECT_PATH", str(tmp_path / "no-secure-connect"))
    # No credentials of whoever runs the tests.
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("CLOUDSDK_CONFIG", str(tmp_path / "no-gcloud"))
    monkeypatch.setattr(compute_engine, "Credentials", fake.credentials)
    monkeypatch.setattr(secrets, "httpx2", SimpleNamespace(Client=fake.client))
    return fake


@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(value=1000.0)
    monkeypatch.setattr(secrets, "_clock", lambda: now.value)
    return now


@pytest.fixture
def model(monkeypatch):
    """An OpenAI-compatible service for both roles. It records the keys it is sent."""
    state = SimpleNamespace(seen=[], status=200)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            state.seen.append(self.headers["Authorization"])
            body = json.dumps({
                "choices": [
                    {"message": {"content": json.dumps(VERDICT)}, "finish_reason": "stop"}
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }).encode()
            self.send_response(state.status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name, value in {
        "PROVIDER": "openai",
        "BASE_URL": f"http://127.0.0.1:{server.server_port}",
        "MODEL": "m",
        "INPUT_COST_PER_1M_USD": "1",
        "OUTPUT_COST_PER_1M_USD": "1",
    }.items():
        monkeypatch.setenv(f"CLASSIFIER_{name}", value)
    state.url = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()
    server.server_close()


def web() -> TestClient:
    return TestClient(
        app_main.app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000),
        headers={"X-Requested-With": "AgentGuard"},
    )


# --- where keys come from ---


def test_resolve_key_from_env_and_dotenv(monkeypatch, project):
    key_file(project / ".env", "GEMINI_API_KEY=from-dotenv\n")
    assert get_settings().classifier.api_key == "from-dotenv"
    assert "GEMINI_API_KEY" not in os.environ
    monkeypatch.setenv("GEMINI_API_KEY", "from-environment")
    settings = get_settings()
    assert settings.classifier.api_key == settings.agent.api_key == "from-environment"


@posix
def test_resolve_key_from_file(monkeypatch, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(key_file(tmp_path / "gemini", "key-g\r\n")))
    settings = get_settings()
    assert settings.classifier.api_key == settings.agent.api_key == "key-g"
    assert config.get_env_model_defaults()[0].api_key == "key-g"

    monkeypatch.setenv("CLASSIFIER_API_KEY_FILE", str(key_file(tmp_path / "c", " key-c \n\n")))
    monkeypatch.setenv("AGENT_FALLBACK_PROVIDER", "gemini")
    monkeypatch.setenv("AGENT_FALLBACK_MODEL", settings.agent.model)
    monkeypatch.setenv("AGENT_FALLBACK_API_KEY_FILE", str(key_file(tmp_path / "a", "key-a")))
    settings = get_settings()
    assert settings.classifier.api_key == settings.agent.api_key == "key-c"
    assert settings.agent_fallback.api_key == "key-a"
    assert "key-c" not in repr(settings) and "key-c" not in os.environ.values()


@posix
def test_a_relative_key_file_starts_at_the_project_root(monkeypatch, tmp_path):
    key_file(tmp_path / "key")
    monkeypatch.setattr(secrets, "_ROOT", str(tmp_path))
    monkeypatch.setenv("GEMINI_API_KEY_FILE", "key")
    assert get_settings().classifier.api_key == "key-v1"


@pytest.mark.parametrize("ending", ["_FILE", "_SECRET"])
def test_a_fallback_key_alone_is_not_a_fallback(monkeypatch, ending):
    """As with the key itself: a forgotten provider must not pass unnoticed."""
    monkeypatch.setenv(f"AGENT_FALLBACK_API_KEY{ending}", "x")
    refused("AGENT_FALLBACK_PROVIDER")


async def test_resolve_key_from_gcp_secret_manager(monkeypatch, manager):
    monkeypatch.setenv("GEMINI_API_KEY_SECRET", REFERENCE)
    settings = await aget_settings()
    assert settings.classifier.api_key == settings.agent.api_key == "key-v1"
    [(url, headers)] = manager.calls
    assert url == (
        "https://secretmanager.googleapis.com/v1/projects/p1/secrets/s1/versions/latest:access"
    )
    assert headers["Authorization"] == "Bearer canary-secret-token"
    assert manager.options[0]["follow_redirects"] is False
    assert manager.options[0]["timeout"] == 5.0
    assert manager.scopes == [["https://www.googleapis.com/auth/cloud-platform"]]
    assert manager.threads[0] is not threading.main_thread()


@pytest.mark.parametrize("reference", [
    REFERENCE, REFERENCE.replace("gcp:", "gcp://"), REFERENCE.replace("latest", "12"),
])
def test_accepted_references(reference):
    resource = secrets.parse_reference("X", reference)
    assert resource.startswith("projects/p1/secrets/s1/versions/")


@pytest.mark.parametrize("reference", [
    "projects/p1/secrets/s1/versions/latest",
    "aws:projects/p1/secrets/s1/versions/latest",
    "gcp:projects/p1/secrets/s1",
    "gcp:projects/p1/secrets/s1/versions/newest",
    "gcp:projects/p1/secrets/s1/versions/1/../../x",
    "gcp:projects/../secrets/s1/versions/1",
    "gcp:projects/p1/secrets/./versions/1",
    "gcp:projects/p1/secrets/s1/versions/1?x=canary-secret",
    "gcp:projects/p1/secrets/s1/versions/1@canary-secret.example",
    "gcp:https://canary-secret.example/projects/p1/secrets/s1/versions/1",
    "gcp:projects/p1/secrets/s1/versions/١",
])
def test_invalid_secret_uri_rejected(monkeypatch, manager, reference):
    monkeypatch.setenv("GEMINI_API_KEY_SECRET", reference)
    refused("GEMINI_API_KEY_SECRET must be gcp:")
    refused("GEMINI_API_KEY_SECRET must be gcp:", get_settings_without_secrets)
    assert manager.calls == [] and manager.scopes == []


@pytest.mark.parametrize("case", [
    "credentials", "refresh", "no token", "network", "status", "redirect", "not json", "no payload",
    "not base64", "not ascii", "empty", "too long", "huge",
])
def test_gcp_secret_manager_error_does_not_leak_credentials(monkeypatch, manager, caplog, case):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("GEMINI_API_KEY_SECRET", REFERENCE)
    leak = RuntimeError(f"{CANARY} in an error")
    expected = "RuntimeError"

    def fails(*args, **kwargs):
        raise leak

    if case == "credentials":
        monkeypatch.setattr(compute_engine, "Credentials", fails)
    elif case == "refresh":
        monkeypatch.setattr(
            compute_engine, "Credentials", lambda scopes: SimpleNamespace(refresh=fails)
        )
    elif case == "no token":
        credentials = SimpleNamespace(refresh=lambda request: None, token=None)
        monkeypatch.setattr(compute_engine, "Credentials", lambda scopes: credentials)
        expected = "no access token"
    elif case == "network":
        manager.error = leak
    elif case == "status":
        manager.status, manager.body, expected = 403, CANARY.encode(), "HTTP 403"
    elif case == "redirect":
        manager.status, expected = 307, "HTTP 307"
    elif case == "not json":
        manager.body, expected = CANARY.encode(), "JSONDecodeError"
    elif case == "no payload":
        manager.body, expected = json.dumps({CANARY: 1}).encode(), "KeyError"
    elif case == "not base64":
        manager.body, expected = json.dumps({"payload": {"data": f"!{CANARY}"}}).encode(), "Error"
    elif case == "huge":
        manager.body, expected = b" " * 100_000, "response too large"
    else:
        manager.key = {
            "not ascii": f"{CANARY} é", "empty": "\n", "too long": CANARY + "k" * 5000,
        }[case]
        expected = "unusable value"
    error = refused("GEMINI_API_KEY_SECRET could not be loaded from secret manager")
    assert expected in str(error)
    assert error.__context__ is None  # nor anything a log might follow to it
    assert CANARY not in caplog.text


def credentials_file(path: Path, kind: str, **changes) -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    info = {
        "authorized_user": {
            "client_id": "c", "client_secret": CANARY, "refresh_token": CANARY,
        },
        "external_account_authorized_user": {
            "audience": "a", "token_url": "https://sts.googleapis.com/v1/token",
            "refresh_token": CANARY, "client_id": "c", "client_secret": CANARY,
        },
        "impersonated_service_account": {
            "service_account_impersonation_url": "https://x/y@z:generateAccessToken",
            "source_credentials": {
                "type": "authorized_user", "client_id": "c",
                "client_secret": CANARY, "refresh_token": CANARY,
            },
        },
        "service_account": {
            "client_email": "a@b.example", "token_uri": "https://oauth2.googleapis.com/token",
            "private_key": key.decode(), "project_id": "p1",
        },
        "external_account": {
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token",
            "credential_source": {"file": "/nonexistent"},
        },
    }.get(kind, {})
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"type": kind, **info, **changes}))
    return path


@pytest.fixture
def recorders(monkeypatch, manager, tmp_path):
    """A gcloud that records being run, and keys it could see."""
    ran = tmp_path / "gcloud-ran"
    gcloud = tmp_path / "bin" / "gcloud"
    gcloud.parent.mkdir()
    gcloud.write_text(f"#!/bin/sh\n/usr/bin/env > {ran}\n")
    gcloud.chmod(0o755)
    monkeypatch.setenv("PATH", str(gcloud.parent))
    monkeypatch.setenv("CLOUDSDK_CONFIG", str(tmp_path / "gcloud"))
    monkeypatch.setenv("GEMINI_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("OPENAI_API_KEY", CANARY)
    return SimpleNamespace(
        ran=ran, gcloud_path=tmp_path / "gcloud" / "application_default_credentials.json"
    )


@posix
@pytest.mark.filterwarnings("ignore")  # the library's, about user credentials
def test_the_library_would_run_gcloud_with_the_keys(recorders):
    """Why the file is checked before the library reads it."""
    credentials_file(recorders.gcloud_path, "authorized_user")
    google.auth.default()
    assert CANARY in recorders.ran.read_text()


@posix
@pytest.mark.parametrize("place", ["gcloud", "explicit", "explicit gcloud"])
@pytest.mark.parametrize("kind", [
    "authorized_user", "external_account_authorized_user", "impersonated_service_account",
    "unknown",
])
def test_user_credentials_are_refused_and_gcloud_is_not_run(
    monkeypatch, recorders, manager, tmp_path, place, kind
):
    path = tmp_path / "adc.json" if place == "explicit" else recorders.gcloud_path
    credentials_file(path, kind)
    if place != "gcloud":
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    error = refused("GEMINI_API_KEY_SECRET could not be .*gcloud user credentials are not accepted")
    assert error.__context__ is None and str(path) not in str(error)
    assert not recorders.ran.exists() and manager.calls == []


@posix
@pytest.mark.parametrize(("kind", "place"), [
    ("service_account", "explicit"), ("service_account", "gcloud"), ("external_account", "explicit"),
    ("external_account", "gcloud"),
])
def test_service_account_and_workload_identity_are_accepted(
    monkeypatch, recorders, manager, tmp_path, kind, place
):
    def refresh(self, request):
        self.token = "t"

    for credentials in (service_account.Credentials, identity_pool.Credentials):
        monkeypatch.setattr(credentials, "refresh", refresh)
    monkeypatch.setattr(identity_pool.Credentials, "get_project_id", lambda self, request: None)
    path = credentials_file(
        tmp_path / "adc.json" if place == "explicit" else recorders.gcloud_path, kind
    )
    if place == "explicit":
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    assert get_settings().classifier.api_key == "key-v1"
    assert not recorders.ran.exists()


@pytest.fixture
def helper(tmp_path, monkeypatch):
    """A credential command that records the environment it is given, then fails."""
    ran = tmp_path / "helper-ran"
    script = tmp_path / "helper"
    script.write_text(f"#!/bin/sh\n/usr/bin/env > {ran}\nexit 1\n")
    script.chmod(0o755)
    monkeypatch.setenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1")
    return SimpleNamespace(ran=ran, script=str(script))


def executable_source(helper) -> dict:
    return {"executable": {"command": helper.script, "timeout_millis": 5000}}


@posix
def test_the_library_would_run_an_executable_source_with_the_keys(
    monkeypatch, recorders, helper, tmp_path
):
    path = credentials_file(
        tmp_path / "adc.json", "external_account", credential_source=executable_source(helper)
    )
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    with pytest.raises(google.auth.exceptions.RefreshError):
        google.auth.default(scopes=[secrets.CLOUD_SCOPE])
    assert CANARY in helper.ran.read_text()


@posix
@pytest.mark.parametrize("form", [
    "executable", "with a file", "aws", "nested", "in a list", "other case", "command only",
    "outside the source",
])
def test_executable_credential_sources_are_refused_and_not_run(
    monkeypatch, recorders, helper, manager, tmp_path, form
):
    source = executable_source(helper)
    changes = {
        "executable": {"credential_source": source},
        "with a file": {"credential_source": {"file": "/nonexistent", **source}},
        "aws": {
            "credential_source": {"environment_id": "aws1", **source},
            "subject_token_type": "urn:ietf:params:aws:token-type:aws4_request",
        },
        "nested": {"credential_source": {"file": "/nonexistent", "subject_token": source}},
        "in a list": {"credential_source": {"url": "https://x.example", "format": [[source]]}},
        "other case": {"credential_source": {"Executable": {"Command": helper.script}}},
        "command only": {"credential_source": {"command": helper.script}},
        "outside the source": {"subject_token_supplier": source},
    }[form]
    path = credentials_file(tmp_path / "adc.json", "external_account", **changes)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    error = refused("GEMINI_API_KEY_SECRET could not be .*credentials that run a command")
    assert error.__context__ is None and helper.script not in str(error)
    assert not helper.ran.exists() and not recorders.ran.exists() and manager.calls == []


@pytest.fixture
def secure_connect(monkeypatch, helper, tmp_path):
    """A SecureConnect command, and credentials whose token address is an mTLS one."""
    metadata = tmp_path / "context_aware_metadata.json"
    metadata.write_text(json.dumps({"cert_provider_command": [helper.script]}))
    # The default of a parameter, so it cannot be moved by changing the constant.
    monkeypatch.setattr(
        google.auth.transport._mtls_helper.get_client_ssl_credentials, "__defaults__",
        (False, str(metadata), None),
    )
    monkeypatch.setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
    token = tmp_path / "token"
    token.write_text("t")
    path = credentials_file(
        tmp_path / "adc.json", "external_account",
        token_url="https://sts.mtls.googleapis.com/v1/token",
        credential_source={"file": str(token)},
    )
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    return metadata


@posix
def test_the_library_would_run_the_secure_connect_command(recorders, secure_connect, helper):
    with pytest.raises(google.auth.exceptions.GoogleAuthError):
        google.auth.default(scopes=[secrets.CLOUD_SCOPE])
    assert CANARY in helper.ran.read_text()


@posix
@pytest.mark.parametrize("seen", [True, False], ids=["there", "made after the check"])
def test_the_secure_connect_command_is_not_run(
    monkeypatch, recorders, secure_connect, helper, manager, seen
):
    if seen:
        monkeypatch.setattr(secrets, "SECURE_CONNECT_PATH", str(secure_connect))
    refused("credentials that run a command")
    assert not helper.ran.exists() and manager.calls == []


class FakeRequest:
    """The library's HTTP transport. `sent` is called before each answer."""

    urls: list = []
    sent = staticmethod(lambda: None)

    def __call__(self, url, method, body, headers, timeout, **kwargs):
        assert timeout is not None and timeout <= 5
        assert kwargs["allow_redirects"] is False
        self.urls.append(url)
        self.sent()
        answer = {
            "access_token": "t", "expires_in": 3600, "token_type": "Bearer", "projectId": "p1",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        }
        return SimpleNamespace(status=200, data=json.dumps(answer).encode(), headers={})


@posix
@pytest.mark.parametrize("bad", ["executable", "gcloud"])
def test_a_file_replaced_after_the_check_is_not_read(
    monkeypatch, recorders, helper, manager, tmp_path, bad
):
    """Replaced right after the check and at every request: nothing in it is run."""
    path = tmp_path / "adc.json" if bad == "executable" else recorders.gcloud_path
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    token = tmp_path / "token"
    token.write_text("t")
    credentials_file(path, "external_account", credential_source={"file": str(token)})
    replaced = []

    def replace():
        if bad == "executable":
            new = credentials_file(
                tmp_path / "new", "external_account", credential_source=executable_source(helper)
            )
        else:
            new = credentials_file(tmp_path / "new", "authorized_user")
        os.replace(new, path)
        replaced.append(new)

    check = secrets._credentials_info

    def check_then_replace():
        info = check()
        replace()
        return info

    with monkeypatch.context() as patch:
        patch.setattr(secrets, "_credentials_info", check_then_replace)
        patch.setattr(FakeRequest, "urls", [])
        patch.setattr(FakeRequest, "sent", staticmethod(replace))
        patch.setattr(google.auth.transport.requests, "Request", FakeRequest)
        assert get_settings().classifier.api_key == "key-v1"
        assert "https://sts.googleapis.com/v1/token" in FakeRequest.urls
    assert len(replaced) > 1
    assert not helper.ran.exists() and not recorders.ran.exists()
    # Reading the path again, as google.auth.default() does, would have run it.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        if bad == "executable":
            with pytest.raises(google.auth.exceptions.RefreshError):
                google.auth.default(scopes=[secrets.CLOUD_SCOPE])
            assert helper.ran.exists()
        else:
            google.auth.default()
            assert recorders.ran.exists()
    # And the check itself refuses the new file at the next fetch.
    secrets.clear_cache()
    refused("not accepted")


@posix
def test_a_broken_credentials_link_is_not_taken_for_none(recorders, manager):
    """It does not fall back to the identity of the machine."""
    recorders.gcloud_path.parent.mkdir()
    recorders.gcloud_path.symlink_to("nowhere")
    refused("could not be loaded")
    assert manager.scopes == [] and manager.calls == []


def test_the_default_credentials_function_is_not_used(monkeypatch, manager):
    def default(*args, **kwargs):
        raise AssertionError

    monkeypatch.setattr(google.auth, "default", default)
    monkeypatch.setenv("GEMINI_API_KEY_SECRET", REFERENCE)
    assert get_settings().classifier.api_key == "key-v1"


def test_the_secure_connect_path_is_the_one_the_library_uses():
    assert secrets.SECURE_CONNECT_PATH == (
        google.auth.transport._mtls_helper.CONTEXT_AWARE_METADATA_PATH
    )


@posix
@pytest.mark.parametrize("changes", [
    {"credential_source": {"url": "http://127.0.0.1:1/", "headers": {"Metadata": "True"}}},
    {
        "credential_source": {
            "environment_id": "aws1", "url": "http://169.254.169.254/x",
            "region_url": "http://169.254.169.254/y",
            "regional_cred_verification_url": "https://sts.{region}.amazonaws.com/",
        },
        "subject_token_type": "urn:ietf:params:aws:token-type:aws4_request",
    },
    {"credential_source": {"file": "/x", "format": {
        "type": "json", "subject_token_field_name": "t"
    }}},
])
def test_sources_that_run_nothing_are_accepted(
    monkeypatch, recorders, manager, tmp_path, changes
):
    def refresh(self, request):
        self.token = "t"

    for credentials in (aws.Credentials, identity_pool.Credentials):
        monkeypatch.setattr(credentials, "refresh", refresh)
        monkeypatch.setattr(credentials, "get_project_id", lambda self, request: None)
    path = credentials_file(tmp_path / "adc.json", "external_account", **changes)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    assert get_settings().classifier.api_key == "key-v1"


@posix
@pytest.mark.parametrize("case", ["large", "pipe", "deep"])
def test_reading_the_credentials_file_is_bounded(monkeypatch, recorders, manager, tmp_path, case):
    path = tmp_path / "adc.json"
    if case == "pipe":
        os.mkfifo(path)  # must not wait for a writer
    elif case == "deep":
        path.write_text('{"type": "external_account", "a": ' + "[" * 30_000 + "]" * 30_000 + "}")
    else:
        credentials_file(path, "service_account", padding="x" * secrets.MAX_RESPONSE_BYTES)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    refused("could not be loaded")
    assert manager.calls == []


@pytest.fixture
def google_requests(monkeypatch, manager):
    """The URLs sent to Google's token services, which are fake."""
    monkeypatch.setattr(FakeRequest, "urls", [])
    monkeypatch.setattr(google.auth.transport.requests, "Request", FakeRequest)
    return FakeRequest.urls


@posix
@pytest.mark.parametrize(("token_uri", "sent"), [
    ("https://tokens.example/token", True),  # the host is the operator's choice
    ("http://oauth2.googleapis.com/token", False),
    ("HTTP://oauth2.googleapis.com/token", False),
    ("http://127.0.0.1:1/token", False),
    ("http://metadata.google.internal/token", False),
    ("ftp://oauth2.googleapis.com/token", False),
    ("//oauth2.googleapis.com/token", False),
])
def test_a_service_account_grant_is_sent_over_https_only(
    recorders, manager, google_requests, token_uri, sent
):
    credentials_file(recorders.gcloud_path, "service_account", token_uri=token_uri)
    if sent:
        assert get_settings().classifier.api_key == "key-v1"
        assert token_uri in google_requests
    else:
        error = refused("GEMINI_API_KEY_SECRET could not be .*not HTTPS is not accepted")
        assert error.__context__ is None and token_uri not in str(error)
        assert google_requests == [] and manager.calls == []


@posix
@pytest.mark.parametrize(("source", "token_url", "count"), [
    ("http://169.254.169.254/id", "https://sts.example/t", 2),
    ("http://127.0.0.1:1/id", "https://sts.example/t", 2),
    ("http://127.0.0.1:1/id", "http://127.0.0.1:1/t", 1),  # the token was read, not sent
    ("http://tokens.example/id", "https://sts.example/t", 0),
    ("http://169.254.169.254.tokens.example/id", "https://sts.example/t", 0),
    ("http://169.254.169.254@tokens.example/id", "https://sts.example/t", 0),
    ("http://user:pass@169.254.169.254/id", "https://sts.example/t", 0),
])
def test_workload_identity_uses_plain_http_for_local_metadata_only(
    recorders, manager, google_requests, source, token_url, count
):
    credentials_file(
        recorders.gcloud_path, "external_account", token_url=token_url,
        credential_source={"url": source, "headers": {"Metadata": "True"}},
    )
    if count == 2:
        assert get_settings().classifier.api_key == "key-v1"
        assert source in google_requests and token_url in google_requests
    else:
        refused("not HTTPS is not accepted")
        assert google_requests == [source][:count] and manager.calls == []


@posix
def test_a_redirect_of_a_grant_is_not_followed(monkeypatch, recorders, manager):
    """Google's real transport, from its session on."""
    credentials_file(recorders.gcloud_path, "service_account")
    sent = []

    def send(self, request, **kwargs):
        sent.append(request.url)
        response = requests.Response()
        response.status_code, response.request, response.url = 307, request, request.url
        response.headers["Location"] = "http://tokens.example/token"
        response.raw = io.BytesIO(b"{}")
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    refused("could not be loaded")
    assert set(sent) == {"https://oauth2.googleapis.com/token"} and manager.calls == []


@posix
def test_netrc_credentials_are_not_sent(monkeypatch, recorders, manager, tmp_path):
    """Google's real transport, from its session on."""
    source, token_url = "http://169.254.169.254/id", "https://sts.example/t"
    netrc = key_file(
        tmp_path / "netrc",
        f"machine 169.254.169.254 login u password {CANARY}\n"
        f"machine sts.example login u password {CANARY}\n",
    )
    monkeypatch.setenv("NETRC", str(netrc))
    assert requests.sessions.get_netrc_auth(source) == ("u", CANARY)  # it would be used
    credentials_file(
        recorders.gcloud_path, "external_account", token_url=token_url,
        credential_source={"url": source, "headers": {"Metadata": "True"}},
    )
    sent = {}

    def send(self, request, **kwargs):
        sent[request.url] = request.headers
        response = requests.Response()
        response.status_code, response.request, response.url = 200, request, request.url
        response.raw = io.BytesIO(json.dumps({
            "access_token": "t", "expires_in": 3600, "token_type": "Bearer",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        }).encode())
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    assert get_settings().classifier.api_key == "key-v1"
    assert sent[source]["Metadata"] == "True"
    assert "Authorization" not in sent[source] and "Authorization" not in sent[token_url]


@posix
def test_the_metadata_service_is_read_over_plain_http(monkeypatch, recorders, manager):
    """The library's own requests to it, which the check must let through."""
    urls = []

    class Metadata:
        def __call__(self, url, method, body, headers, timeout, **kwargs):
            urls.append(url)
            assert headers["metadata-flavor"] == "Google"
            answer = {
                "email": "a@p1.iam.gserviceaccount.com", "scopes": [], "aliases": [],
                "access_token": "t", "expires_in": 3600,
            }
            return SimpleNamespace(
                status=200, data=json.dumps(answer).encode(),
                headers={"content-type": "application/json", "metadata-flavor": "Google"},
            )

    monkeypatch.setattr(google.auth.transport.requests, "Request", Metadata)
    monkeypatch.setattr(compute_engine, "Credentials", REAL_METADATA)
    assert get_settings().classifier.api_key == "key-v1"
    assert urls and all(url.startswith("http://metadata.google.internal/") for url in urls)


@pytest.mark.parametrize(("method", "body", "headers", "accepted"), [
    ("GET", None, None, True),
    ("PUT", None, {"X-aws-ec2-metadata-token-ttl-seconds": "300"}, True),
    ("POST", None, None, False),
    ("PUT", b"grant", None, False),
    ("GET", None, {"authorization": "Bearer t"}, False),
])
def test_nothing_secret_is_sent_to_a_local_address(method, body, headers, accepted):
    url = "http://169.254.169.254/x"
    assert secrets._may_request(url, method, body, headers) is accepted


@posix
def test_metadata_credentials_are_accepted(monkeypatch, recorders, manager):
    def refresh(self, request):
        assert self._scopes == [secrets.CLOUD_SCOPE]
        self.token = "t"

    monkeypatch.setattr(REAL_METADATA, "refresh", refresh)
    monkeypatch.setattr(compute_engine, "Credentials", REAL_METADATA)
    assert get_settings().classifier.api_key == "key-v1"
    assert not recorders.ran.exists()


@pytest.mark.parametrize("content", [None, CANARY, "[]"])
def test_an_unusable_credentials_file_is_refused(monkeypatch, manager, tmp_path, content):
    path = tmp_path / "adc.json"
    if content is not None:
        path.write_text(content)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    monkeypatch.setenv("GEMINI_API_KEY_SECRET", REFERENCE)
    refused("could not be loaded")
    assert manager.scopes == [] and manager.calls == []


SOURCE_VALUES = {"": "key-v1", "_FILE": "/nonexistent/key", "_SECRET": REFERENCE}


@pytest.mark.parametrize("name", secrets.KEY_NAMES)
@pytest.mark.parametrize("pair", [("", "_FILE"), ("", "_SECRET"), ("_FILE", "_SECRET")])
def test_conflict_between_env_file_and_secret_raises_config_error(
    monkeypatch, project, manager, name, pair
):
    for role in ("CLASSIFIER", "AGENT"):
        monkeypatch.setenv(f"{role}_FALLBACK_PROVIDER", "gemini")
        monkeypatch.setenv(f"{role}_FALLBACK_MODEL", "m")
        monkeypatch.setenv(f"{role}_FALLBACK_INPUT_COST_PER_1M_USD", "1")
        monkeypatch.setenv(f"{role}_FALLBACK_OUTPUT_COST_PER_1M_USD", "1")
    first, second = (name + ending for ending in pair)
    match = f"only one of {first}, {second} may be set"
    for ending in pair:
        monkeypatch.setenv(name + ending, SOURCE_VALUES[ending])
    refused(match)
    refused(match, get_settings_without_secrets)
    # One in .env, the other in the environment.
    key_file(project / ".env", f"{first}={SOURCE_VALUES[pair[0]]}\n")
    monkeypatch.delenv(first)
    refused(match)
    # An empty value in the environment clears the one in .env.
    monkeypatch.setenv(first, "")
    monkeypatch.setenv(second, "")
    get_settings()
    assert manager.calls == []


@pytest.mark.parametrize(("name", "value"), [
    ("SECRET_CACHE_TTL_SEC", "-1"), ("SECRET_CACHE_TTL_SEC", "nan"),
    ("SECRET_CACHE_TTL_SEC", "86401"), ("SECRET_CACHE_TTL_SEC", CANARY),
    ("SECRET_PERMISSIONS_MODE", CANARY), ("SECRET_ALLOW_SYMLINK_FILES", CANARY),
])
def test_bad_secret_settings_are_refused(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    refused(name)


def test_secret_settings_and_their_defaults(monkeypatch):
    settings = get_settings()
    assert (settings.secret_cache_ttl_sec, settings.secret_permissions_mode) == (300.0, "warn")
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", "0")
    monkeypatch.setenv("SECRET_PERMISSIONS_MODE", "refuse")
    settings = get_settings()
    assert (settings.secret_cache_ttl_sec, settings.secret_permissions_mode) == (0.0, "refuse")


@posix
async def test_settings_without_secrets_read_no_key(monkeypatch, manager, tmp_path):
    """The ledger, key database, audit and cleanup work while keys cannot be read."""
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("AGENT_API_KEY_FILE", str(tmp_path / "absent"))
    manager.error = OSError("down")
    with pytest.raises(ConfigError):
        get_settings()
    calls = len(manager.calls)
    settings = get_settings_without_secrets()
    assert settings.classifier.api_key == settings.agent.api_key == secrets.UNRESOLVED
    tracker = budget_store.get_tracker()
    held = tracker.reserve(
        "s", 0.001, rates=settings.rates_for(settings.classifier), ttl_sec=60
    )
    tracker.charge_estimated(held)
    await tracker.acheck_budget("s")
    audit.trace("a" * 32, "t", {})
    get_sandbox_provider()
    auth.create_key("someone", "admin")
    limits.check_store_at_startup()
    await limits.run_limiter.arelease("none")
    assert len(manager.calls) == calls


# --- permissions ---


@posix
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o777, 0o620, 0o601])
def test_secret_file_group_or_other_readable_refused(monkeypatch, tmp_path, mode):
    path = key_file(tmp_path / "key", CANARY, mode)
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(path))
    for call in (get_settings, secrets.check_secret_permissions_at_startup):
        refused("GEMINI_API_KEY_FILE file has overly permissive permissions", call)


@posix
@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_secret_file_0600_and_0400_accepted(monkeypatch, tmp_path, mode):
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(key_file(tmp_path / "key", mode=mode)))
    secrets.check_secret_permissions_at_startup()
    assert get_settings().classifier.api_key == "key-v1"


@posix
def test_secret_file_symlink_rejected_by_default_and_allowed_with_flag(monkeypatch, tmp_path):
    # As Kubernetes mounts one: key -> ..data/key, ..data -> a dated directory.
    (tmp_path / "..2026").mkdir()
    target = key_file(tmp_path / "..2026" / "key")
    (tmp_path / "..data").symlink_to("..2026")
    link = tmp_path / "key"
    link.symlink_to("..data/key")
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(link))
    refused("GEMINI_API_KEY_FILE file could not be read")
    monkeypatch.setenv("SECRET_ALLOW_SYMLINK_FILES", "1")
    assert get_settings().classifier.api_key == "key-v1"
    target.chmod(0o644)
    refused("overly permissive")
    monkeypatch.setenv("GEMINI_API_KEY_FILE", "key")
    refused("absolute path")


@posix
def test_a_link_put_in_place_after_resolution_is_refused(monkeypatch, tmp_path):
    key_file(tmp_path / "other", CANARY)
    link = tmp_path / "key"
    link.symlink_to("other")
    monkeypatch.setenv("SECRET_ALLOW_SYMLINK_FILES", "1")
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(link))
    monkeypatch.setattr(secrets.os.path, "realpath", lambda path: path)  # resolved, then swapped
    refused("could not be read")


@posix
@pytest.mark.parametrize("case", ["absent", "directory", "pipe", "empty", "large", "binary",
                                  "spaces", "parent", "nul"])
def test_unusable_secret_files_are_refused(monkeypatch, tmp_path, case):
    path = tmp_path / "key"
    match = "could not be read"
    if case == "directory":
        path.mkdir(mode=0o700)
    elif case == "pipe":
        os.mkfifo(path, 0o600)  # must not wait for a writer
    elif case == "empty":
        key_file(path, "\n")
        match = "must not be empty"
    elif case == "large":
        key_file(path, "k" * 4097)
        match = "at most 4096 bytes"
    elif case == "binary":
        key_file(path)
        path.write_bytes(CANARY.encode() + b"\xff")
        match = "printable ASCII"
    elif case == "spaces":
        key_file(path, f"{CANARY} two")
        match = "printable ASCII"
    name = str(path)
    if case == "parent":
        name, match = "data/../key", r"must not contain '\.\.'"
    if case == "nul":
        name = f"{path}\0"
    refused(match, lambda: secrets.resolve_api_key("X_API_KEY", {"X_API_KEY_FILE": name}))


@posix
def test_a_key_of_the_largest_size_is_accepted(monkeypatch, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(key_file(tmp_path / "key", "k" * 4096)))
    assert get_settings().classifier.api_key == "k" * 4096


def test_non_posix_secret_file_fails_closed(monkeypatch, tmp_path, project, caplog):
    path = str(key_file(tmp_path / "key"))
    key_file(project / ".env", "")
    with monkeypatch.context() as patch:
        patch.setattr(secrets.os, "name", "nt")
        with pytest.raises(ConfigError, match="X_API_KEY_FILE needs POSIX"):
            secrets.resolve_api_key("X_API_KEY", {"X_API_KEY_FILE": path})
        with caplog.at_level(logging.WARNING):
            secrets.check_secret_permissions_at_startup()
        with pytest.raises(ConfigError, match="cannot be checked"):
            secrets.check_secret_permissions_at_startup(
                SimpleNamespace(secret_permissions_mode="refuse")
            )
    assert "cannot be checked" in caplog.text
    monkeypatch.delattr(secrets.os, "O_NOFOLLOW")
    refused("needs POSIX", lambda: secrets.resolve_api_key("X", {"X_FILE": path}))


def startup_outcome(caplog) -> str:
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        try:
            secrets.check_secret_permissions_at_startup()
        except ConfigError as exc:
            assert CANARY not in str(exc)
            return "refused"
    return "warned" if f"chmod 600 {config.env_file_path()}" in caplog.text else "quiet"


@posix
def test_dotenv_world_readable_warns_at_startup_and_refuses_in_strict_mode(
    monkeypatch, project, tmp_path, caplog
):
    assert startup_outcome(caplog) == "quiet"  # there is no .env
    path = key_file(project / ".env", f"GEMINI_API_KEY={CANARY}\n", 0o644)
    assert startup_outcome(caplog) == "warned" and CANARY not in caplog.text
    assert get_settings().classifier.api_key == CANARY
    monkeypatch.setenv("SECRET_PERMISSIONS_MODE", "refuse")
    assert startup_outcome(caplog) == "refused"
    path.chmod(0o600)
    assert startup_outcome(caplog) == "quiet"
    # The mode may also be set in .env itself.
    monkeypatch.delenv("SECRET_PERMISSIONS_MODE")
    key_file(path, "SECRET_PERMISSIONS_MODE=refuse\n", 0o640)
    assert startup_outcome(caplog) == "refused"
    # The diagnostic names the settings file selected by ENV_FILE_PATH, not .env.
    selected = key_file(tmp_path / "settings.env", "", 0o644)
    monkeypatch.setenv("ENV_FILE_PATH", str(selected))
    assert startup_outcome(caplog) == "warned"
    assert f"{selected} is accessible by group or other users" in caplog.text
    monkeypatch.setenv("SECRET_PERMISSIONS_MODE", "refuse")
    with pytest.raises(ConfigError, match=f"chmod 600 {re.escape(str(selected))}"):
        secrets.check_secret_permissions_at_startup()


@posix
def test_dotenv_symlink_to_private_and_permissive_targets(monkeypatch, project, tmp_path, caplog):
    target = key_file(tmp_path / "target", "GEMINI_API_KEY=key-v1\n")
    (project / ".env").symlink_to(target)
    for mode in (0o600, 0o644):
        target.chmod(mode)
        refused(r"the settings file could not be opened")
        refused(r"the settings file could not be opened", get_settings_without_secrets)
        assert startup_outcome(caplog) == "refused"
    # The file cannot allow itself to be a link.
    key_file(target, "SECRET_ALLOW_SYMLINK_FILES=1\nGEMINI_API_KEY=key-v1\n")
    refused(r"the settings file could not be opened")

    monkeypatch.setenv("SECRET_ALLOW_SYMLINK_FILES", "1")
    for mode, expected in ((0o600, ("quiet", "quiet")), (0o644, ("warned", "refused"))):
        target.chmod(mode)
        assert get_settings().classifier.api_key == "key-v1"
        for setting, outcome in zip(("warn", "refuse"), expected, strict=True):
            monkeypatch.setenv("SECRET_PERMISSIONS_MODE", setting)
            assert startup_outcome(caplog) == outcome

    target.rename(tmp_path / "moved")  # now a broken link
    refused(r"the settings file could not be opened")


@posix
def test_a_dotenv_that_cannot_be_read_is_not_taken_for_absent(monkeypatch, project):
    path = project / ".env"
    os.mkfifo(path, 0o600)
    refused(r"the settings file could not be opened")
    path.rename(project / "pipe")
    path.write_bytes(CANARY.encode() + b"\xff")
    refused(r"the settings file must be UTF-8")
    real = os.open

    def denied(name, *args, **kwargs):
        if str(name).endswith(".env"):
            raise PermissionError(CANARY)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(secrets.os, "open", denied)
    refused(r"the settings file could not be opened \(PermissionError\)")


def test_env_file_path_replaces_the_project_env(monkeypatch, project, tmp_path):
    key_file(project / ".env", "GEMINI_API_KEY=from-project\n")
    other = key_file(tmp_path / "other.env", "GEMINI_API_KEY=from-override\n")
    monkeypatch.setenv("ENV_FILE_PATH", str(other))
    assert get_settings().classifier.api_key == "from-override"


def test_env_file_path_naming_a_missing_file_does_not_fall_back(monkeypatch, project, tmp_path):
    key_file(project / ".env", "GEMINI_API_KEY=from-project\n")
    monkeypatch.setenv("ENV_FILE_PATH", str(tmp_path / "missing.env"))
    values, found, _ = config.read_env()
    assert "GEMINI_API_KEY" not in values and not found
    assert get_settings().classifier.api_key == ""


def test_env_file_path_must_be_absolute(monkeypatch, project):
    monkeypatch.setenv("ENV_FILE_PATH", "relative-canary.env")
    with pytest.raises(ConfigError, match="ENV_FILE_PATH must be an absolute path") as caught:
        get_settings()
    assert "relative-canary" not in str(caught.value)


def test_env_file_path_in_the_file_itself_is_ignored(project, tmp_path):
    key_file(tmp_path / "other.env", "GEMINI_API_KEY=from-other\n")
    key_file(project / ".env", f"ENV_FILE_PATH={tmp_path / 'other.env'}\nGEMINI_API_KEY=from-project\n")
    assert get_settings().classifier.api_key == "from-project"


@posix
def test_env_file_path_gets_the_env_checks(monkeypatch, project, tmp_path, caplog):
    other = key_file(tmp_path / "other.env", f"GEMINI_API_KEY={CANARY}\n", 0o644)
    monkeypatch.setenv("ENV_FILE_PATH", str(other))
    assert startup_outcome(caplog) == "warned" and CANARY not in caplog.text
    monkeypatch.setenv("SECRET_PERMISSIONS_MODE", "refuse")
    assert startup_outcome(caplog) == "refused"
    monkeypatch.delenv("SECRET_PERMISSIONS_MODE")
    other.chmod(0o600)
    link = tmp_path / "link.env"
    link.symlink_to(other)
    monkeypatch.setenv("ENV_FILE_PATH", str(link))
    refused(r"^the settings file could not be opened \(OSError\)")  # and not ".env"
    monkeypatch.setenv("SECRET_ALLOW_SYMLINK_FILES", "1")
    assert get_settings().classifier.api_key == CANARY


@posix
def test_which_settings_file_checks_run_after_startup(monkeypatch, project, tmp_path, caplog):
    """As docs/secrets_management.md says: all but the permission check, for every read."""
    path = key_file(tmp_path / "other.env", "GEMINI_API_KEY=key-v1\n")
    monkeypatch.setenv("ENV_FILE_PATH", str(path))
    monkeypatch.setenv("SECRET_PERMISSIONS_MODE", "refuse")
    assert startup_outcome(caplog) == "quiet"
    path.chmod(0o666)
    assert get_settings().classifier.api_key == "key-v1"  # not checked again
    assert startup_outcome(caplog) == "refused"
    path.write_bytes(b"\xff")
    refused("the settings file must be UTF-8")
    path.rename(tmp_path / "moved")
    path.symlink_to(tmp_path / "moved")
    refused("the settings file could not be opened")


class NullOutput:
    async def write(self, data):
        pass

    async def flush(self):
        pass


@posix
async def test_app_lifespan_and_mcp_arun_stdio_check_permissions(monkeypatch, tmp_path, project):
    async def stdio():
        await mcp_stdio.arun_stdio(stdin_stream=io.BytesIO(b""), stdout=NullOutput())

    def boot():
        with web():
            pass

    checked = []
    real = secrets.check_secret_permissions_at_startup
    monkeypatch.setattr(
        secrets, "check_secret_permissions_at_startup",
        lambda *args: checked.append(threading.current_thread()) or real(*args),
    )
    path = key_file(tmp_path / "key")
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(path))
    await asyncio.to_thread(boot)
    await stdio()
    assert len(checked) == 2

    path.chmod(0o644)
    with pytest.raises(ConfigError, match="overly permissive"):
        await asyncio.to_thread(boot)
    with pytest.raises(ConfigError, match="overly permissive"):
        await stdio()
    assert len(checked) == 4

    # Refused by the check alone: get_settings does not look at the mode of .env.
    path.chmod(0o600)
    key_file(project / ".env", "", 0o644)
    monkeypatch.setenv("SECRET_PERMISSIONS_MODE", "refuse")
    get_settings()
    with pytest.raises(ConfigError, match="chmod 600"):
        await asyncio.to_thread(boot)
    with pytest.raises(ConfigError, match="chmod 600"):
        await stdio()


# --- rotation ---


def run(client):
    response = client.post("/api/run", json={"prompt": "hello", "session_id": "s"})
    assert response.status_code == 200
    return response.text


@posix
def test_file_key_rotation_without_restart(monkeypatch, tmp_path, model):
    path = key_file(tmp_path / "key", "key-v1\n")
    monkeypatch.setenv("CLASSIFIER_API_KEY_FILE", str(path))
    with web() as client:
        run(client)
        assert set(model.seen) == {"Bearer key-v1"}
        os.replace(key_file(tmp_path / "new", "key-v2\n"), path)
        model.seen.clear()
        run(client)
        assert set(model.seen) == {"Bearer key-v2"}
        # Same size, same time: nothing about the file is remembered.
        before = path.stat()
        path.write_text("key-v3\n")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        model.seen.clear()
        run(client)
        assert set(model.seen) == {"Bearer key-v3"}


def test_dotenv_key_rotation_without_restart(project):
    path = key_file(project / ".env", "GEMINI_API_KEY=key-v1\n")
    assert get_settings().classifier.api_key == "key-v1"
    os.replace(key_file(project / "new", "GEMINI_API_KEY=key-v2\n"), path)
    assert get_settings().classifier.api_key == "key-v2"


async def test_secret_manager_rotation_on_ttl_and_subsequent_401_invalidation(
    monkeypatch, manager, clock, model
):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", "60")
    assert get_settings().classifier.api_key == "key-v1"
    manager.key = "key-v2"
    clock.value += 59
    assert get_settings().classifier.api_key == "key-v1" and len(manager.calls) == 1
    clock.value += 1
    assert get_settings().classifier.api_key == "key-v2" and len(manager.calls) == 2

    # A refusal of the key: the call is not repeated, and its settings do not change.
    for status in (401, 403):
        old = get_settings().classifier
        fetched, sent = len(manager.calls), len(model.seen)
        manager.key = f"key-after-{status}"
        model.status = status
        with pytest.raises(ModelError):
            await get_provider(old).classify("s", "p", OwaspVerdict)
        assert len(model.seen) == sent + 1 and len(manager.calls) == fetched
        assert old.api_key != manager.key
        assert get_settings().classifier.api_key == manager.key
        assert len(manager.calls) == fetched + 1

    # Other failures say nothing about the key.
    fetched = len(manager.calls)
    for status in (400, 429, 500):
        model.status = status
        with pytest.raises(ModelError):
            await get_provider(get_settings().classifier).classify("s", "p", OwaspVerdict)
    # Nor does the refusal of a key that is no longer the one in use.
    model.status = 401
    with pytest.raises(ModelError):
        await get_provider(old).classify("s", "p", OwaspVerdict)
    get_settings()
    assert len(manager.calls) == fetched


@pytest.mark.parametrize(("status", "fetches"), [(401, 2), (403, 2), (429, 1)])
async def test_a_key_gemini_refuses_is_fetched_again(monkeypatch, manager, status, fetches):
    monkeypatch.setenv("GEMINI_API_KEY_SECRET", REFERENCE)

    async def generate(**kwargs):
        raise errors.ClientError(status, {"error": {"code": status, "status": "X", "message": "m"}})

    models = SimpleNamespace(generate_content=generate)
    client = SimpleNamespace(aio=SimpleNamespace(models=models))
    monkeypatch.setattr(gemini_provider, "_client", lambda *args: client)
    with pytest.raises(ModelError):
        await get_provider(get_settings().classifier).classify("s", "p", OwaspVerdict)
    get_settings()
    assert len(manager.calls) == fetches


def test_a_ttl_of_zero_disables_the_cache(monkeypatch, manager):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", "0")
    for key in ("key-v1", "key-v2"):
        manager.key = key
        assert get_settings().classifier.api_key == key
    assert len(manager.calls) == 2


@pytest.mark.parametrize("ttl", ["300", "0"])
@pytest.mark.parametrize("fails", [False, True])
def test_concurrent_callers_share_one_fetch(monkeypatch, manager, ttl, fails):
    """And its failure: a stampede on a service that is down would wait in line."""
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", ttl)
    manager.delay = 0.5
    manager.error = OSError("down") if fails else None

    def resolve(_):
        try:
            return get_settings().classifier.api_key
        except ConfigError as exc:
            return str(exc)

    with ThreadPoolExecutor(8) as pool:
        found = set(pool.map(resolve, range(8)))
    assert len(manager.calls) == 1 and len(found) == 1
    assert ("OSError" in found.pop()) is fails
    # A failure is not kept for later callers.
    manager.error, manager.delay = None, 0
    assert get_settings().classifier.api_key == "key-v1"


def test_a_key_refused_during_a_fetch_is_not_kept(monkeypatch, manager, clock):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    get_settings()
    clock.value += 1000
    manager.began.clear()
    manager.delay = 0.3  # a second fetch, of the same key, is under way
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(get_settings)
        assert manager.began.wait(5)
        secrets.invalidate_by_value("key-v1")
        manager.key = "key-v2"
        assert pending.result().classifier.api_key == "key-v1"
    assert get_settings().classifier.api_key == "key-v2"


def test_forgetting_a_key_nobody_has(manager):
    secrets.invalidate_by_value("")
    secrets.invalidate_by_value("unknown")


def test_the_cache_shows_no_key(monkeypatch, manager):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    get_settings()
    assert "key-v1" not in repr(secrets._cache)


async def test_expired_secret_cache_does_not_block_event_loop(
    monkeypatch, manager, model, tmp_path, timing_scale
):
    """TTL 0: every settings read fetches, and none may happen on the loop's thread."""
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", "0")
    monkeypatch.setenv("PATH", str(tmp_path))  # no docker
    monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", model.url)
    monkeypatch.setattr(cloudrun_provider, "_cached_token", ("token", time.time() + 600))
    monkeypatch.setattr(docker_provider, "_swept", False)
    await asyncio.to_thread(budget_store.get_tracker)
    manager.delay = 0.2

    longest = 0.0
    stop = asyncio.Event()

    async def heartbeat():
        nonlocal longest
        while not stop.is_set():
            start = time.monotonic()
            await asyncio.sleep(0.01)
            longest = max(longest, time.monotonic() - start)

    # On this loop, unlike TestClient, which would use one of its own.
    transport = httpx2.ASGITransport(
        app=app_main.app, client=("127.0.0.1", 50000),
        raise_app_exceptions=False,  # without the lifespan, the MCP mount cannot answer
    )
    headers = {"X-Requested-With": "AgentGuard"}
    request = SandboxRequest(code="print(1)")
    beat = asyncio.create_task(heartbeat())
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://127.0.0.1", headers=headers, timeout=60
    ) as client:
        probe = {
            "provider": "openai", "base_url": model.url, "model": "m", "no_api_key": True,
            "input_cost_per_1m_usd": 1, "output_cost_per_1m_usd": 1,
        }
        for step in (
            lambda: client.get("/api/model-settings"),
            lambda: client.post("/api/model-settings/test", json=probe),
            lambda: client.get("/api/config"),
            lambda: client.post("/api/run", json={"prompt": "hello"}),
            lambda: DockerSandboxProvider().health_check(),
            lambda: DockerSandboxProvider().execute(request),
            lambda: CloudRunSandboxProvider().health_check(),
            lambda: CloudRunSandboxProvider().execute(request),
        ):
            before = len(manager.calls)
            result = await step()
            assert len(manager.calls) > before  # it did wait for a fetch
            if isinstance(result, httpx2.Response):
                assert result.status_code == 200, result.text
    stop.set()
    await beat
    assert threading.current_thread() not in manager.threads
    assert longest < 0.15 * timing_scale


async def test_a_failed_fetch_takes_no_run_lease(monkeypatch, manager, model):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "1")
    manager.status = 503
    monkeypatch.setattr(auth, "_stdio", True)
    for reply, reason in (
        (await mcp_server.guard_execute_sandbox("print(1)", "s"), "Guard error. Failing closed."),
        (
            await mcp_server.guard_check_action("execute_python", "{}", "s"),
            "Guard error: classifier failed (ConfigError).",
        ),
    ):
        assert (reply["decision"], reply["reason"]) == ("BLOCK", reason)
    manager.status = 200
    assert await limits.run_limiter.aacquire("local") is not None


def test_web_requests_are_refused_while_a_key_cannot_be_fetched(monkeypatch, manager, model):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", "0")
    with web() as client:
        assert client.get("/api/config").status_code == 200
        manager.status, manager.body = 503, CANARY.encode()
        response = client.get("/api/config")
        assert response.status_code == 503 and CANARY not in response.text
        manager.status, manager.body = 200, None
        assert client.get("/api/config").status_code == 200


INITIALIZE = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"},
    },
}


def test_requests_that_need_no_key_do_not_wait_for_one(monkeypatch, manager, model):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", "0")
    accept = {"Accept": "application/json, text/event-stream"}
    ours = accept | {"Origin": "http://127.0.0.1"}

    with web() as client:
        manager.status, manager.body = 503, CANARY.encode()
        manager.calls.clear()
        for expected, send in (
            (400, lambda: client.get("/health", headers={"Host": "evil.example"})),
            (200, lambda: client.get("/")),
            (200, lambda: client.get("/api/auth/session")),
            (200, lambda: client.get("/api/budget/s")),
            (200, lambda: client.post("/mcp", json=INITIALIZE, headers=ours)),
            (200, lambda: client.post("/mcp", json=INITIALIZE, headers=accept)),
            (403, lambda: client.post(
                "/mcp", json=INITIALIZE, headers=accept | {"Origin": "http://evil.example"}
            )),
            (421, lambda: client.post(
                "/mcp", json=INITIALIZE, headers=accept | {"Host": "x.localhost"}
            )),
            (413, lambda: client.post("/api/run", content=b"x" * 2_000_000)),
        ):
            response = send()
            assert response.status_code == expected, response.text
        assert manager.calls == []

        response = client.get("/health")  # its providers may still ask for the key
        assert response.status_code == 200 and response.json()["status"] == "ok"
        for response in (
            client.post("/api/run", json={"prompt": "hello"}),
            client.get("/api/model-settings"),
        ):
            assert response.status_code == 503 and CANARY not in response.text
            assert response.json() == {"detail": "Service unavailable."}

        monkeypatch.setenv("AUTH_MODE", "required")
        key = auth.create_key("alice", "client")
        manager.calls.clear()
        assert client.get("/health").json() == {"status": "ok"}
        assert client.post("/api/auth/login", json={"key": key}).status_code == 200
        assert manager.calls == []


@pytest.mark.parametrize("preset", [None, "loop"])
def test_a_fetch_that_fails_after_admission_still_ends_the_run(
    monkeypatch, manager, model, preset
):
    monkeypatch.setenv("CLASSIFIER_API_KEY_SECRET", REFERENCE)
    monkeypatch.setenv("SECRET_CACHE_TTL_SEC", "0")
    acquire = limits.acquire_lease_cancellable

    async def acquire_then_fail(*args, **kwargs):
        lease = await acquire(*args, **kwargs)
        manager.status = 503
        return lease

    monkeypatch.setattr(limits, "acquire_lease_cancellable", acquire_then_fail)
    with web() as client:
        response = client.post("/api/run", json={"prompt": "hello", "preset": preset})
    assert response.status_code == 200
    events = [json.loads(line) for line in response.text.splitlines()]
    assert events[0]["type"] == "run_started"
    assert events[-1]["type"] in ("run_finished", "run_error")
    blocked = [e["result"]["guard"]["decision"] for e in events if e["type"] == "step_finished"]
    assert blocked == ["BLOCK"] and model.seen == []


DOCS = Path(config.__file__).resolve().parents[1]


def test_rotation_documented():
    text = (DOCS / "docs" / "secrets_management.md").read_text()
    for needed in (
        "os.replace", "versions/latest", "SECRET_CACHE_TTL_SEC", ".env", "chmod 600",
        "SECRET_ALLOW_SYMLINK_FILES", "SECRET_PERMISSIONS_MODE", "401", "Trust the directory",
    ):
        assert needed in text
    example = (DOCS / ".env.example").read_text()
    for name in secrets.KEY_NAMES:
        for ending in ("_FILE", "_SECRET"):
            assert f"# {name}{ending}=" in example
    assert "docs/secrets_management.md" in (DOCS / "README.md").read_text()
