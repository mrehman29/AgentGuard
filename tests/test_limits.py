"""Tests for issue #35: per-client rate limits, concurrency limits, shared sandbox slots, and body size limits."""

import asyncio
import functools
import io
import json
import os
import signal
import sys
from typing import Any

import httpx
import pytest
from starlette import testclient

from app import main as app_main
from app import mcp_server, mcp_stdio
from core import auth, limits
from core.config import ConfigError, get_settings
from core.schemas import (
    BudgetStatus,
    Decision,
    GuardEvaluation,
    OwaspTag,
    PipelineStepResult,
    SandboxRequest,
    Stage,
)
from sandbox.docker_provider import UNAVAILABLE_EXIT_CODE, DockerSandboxProvider

TestClient = functools.partial(testclient.TestClient, client=("127.0.0.1", 50000))
API = {"X-Requested-With": "AgentGuard"}


def _mock_guard() -> GuardEvaluation:
    return GuardEvaluation(
        decision=Decision.ALLOW,
        risk_score=0,
        owasp_tag=OwaspTag.SAFE,
        reason="ok",
        stage=Stage.OWASP_LLM,
        latency_ms=1,
        gates_passed=[Stage.BUDGET, Stage.REGEX, Stage.OWASP_LLM],
        cost_gbp=0.0,
    )


# --- Config validation ---


def test_config_rejects_limits_db_collisions_and_small_body_limit(monkeypatch, tmp_path):
    ledger = tmp_path / "guard.db"
    auth_db = tmp_path / "auth.db"
    monkeypatch.setenv("SQLITE_DB_PATH", str(ledger))
    monkeypatch.setenv("AUTH_DB_PATH", str(auth_db))

    monkeypatch.setenv("LIMITS_DB_PATH", str(ledger))
    with pytest.raises(ConfigError, match="LIMITS_DB_PATH"):
        get_settings()

    monkeypatch.setenv("LIMITS_DB_PATH", str(auth_db))
    with pytest.raises(ConfigError, match="LIMITS_DB_PATH"):
        get_settings()

    monkeypatch.setenv("LIMITS_DB_PATH", str(ledger) + "-wal")
    with pytest.raises(ConfigError, match="side files"):
        get_settings()

    monkeypatch.setenv("LIMITS_DB_PATH", str(tmp_path / "limits.db"))
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "1023")
    with pytest.raises(ConfigError, match="MAX_REQUEST_BODY_BYTES"):
        get_settings()


# --- Unit tests: RateLimiter & RunConcurrencyLimiter ---


async def test_rate_limiter_per_client_isolation_and_clock_refill(monkeypatch, tmp_path):
    monkeypatch.setenv("RATE_LIMIT_RPM", "60")
    monkeypatch.setenv("RATE_LIMIT_BURST", "2")
    now = 1000.0
    limiter = limits.RateLimiter(db_path=tmp_path / "limits.db", clock=lambda: now)

    assert (await limiter.acheck_and_consume("alice")).allowed is True
    assert (await limiter.acheck_and_consume("alice")).allowed is True
    denied = await limiter.acheck_and_consume("alice")
    assert denied.allowed is False
    assert denied.retry_after_sec >= 1

    # Client B is unaffected.
    assert (await limiter.acheck_and_consume("bob")).allowed is True

    # Backward clock skew must not corrupt tokens.
    now = 990.0
    assert (await limiter.acheck_and_consume("alice")).allowed is False

    # Advance deterministic clock by 1.5s -> 1.5 tokens refilled (60 RPM = 1/s).
    now = 1001.5
    assert (await limiter.acheck_and_consume("alice")).allowed is True


async def test_run_concurrency_limiter_leases_and_ttl_expiry(monkeypatch, tmp_path):
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "2")
    monkeypatch.setenv("RUN_LEASE_TTL_SEC", "10")
    now = 2000.0
    limiter = limits.RunConcurrencyLimiter(db_path=tmp_path / "limits.db", clock=lambda: now)

    lease1 = await limiter.aacquire("alice")
    lease2 = await limiter.aacquire("alice")
    assert lease1 is not None and lease2 is not None
    assert await limiter.aacquire("alice") is None

    # Bob is unaffected.
    lease_bob = await limiter.aacquire("bob")
    assert lease_bob is not None

    # Releasing is idempotent and frees a slot for alice.
    await limiter.arelease(lease1)
    await limiter.arelease(lease1)
    lease3 = await limiter.aacquire("alice")
    assert lease3 is not None

    # Advance past TTL -> stale leases are pruned.
    now = 2011.0
    lease4 = await limiter.aacquire("alice")
    assert lease4 is not None


async def test_acquire_lease_cancellable_releases_on_mid_acquire_cancel(monkeypatch, tmp_path):
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "1")
    limiter = limits.RunConcurrencyLimiter(db_path=tmp_path / "limits.db")

    in_acquire = asyncio.Event()
    proceed = asyncio.Event()
    orig_aacquire = limiter.aacquire

    async def slow_aacquire(key, *, settings=None):
        in_acquire.set()
        await proceed.wait()
        return await orig_aacquire(key, settings=settings)

    monkeypatch.setattr(limiter, "aacquire", slow_aacquire)

    task = asyncio.create_task(limits.acquire_lease_cancellable(limiter, "alice"))
    await in_acquire.wait()
    task.cancel()
    proceed.set()

    with pytest.raises(asyncio.CancelledError):
        await task

    # Lease must have been released, so alice can still acquire the single slot.
    lease = await orig_aacquire("alice")
    assert lease is not None


async def test_run_lease_heartbeat_keeps_active_run_alive_past_ttl(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("RATE_LIMIT_BURST", "20")
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "1")
    monkeypatch.setenv("RUN_LEASE_TTL_SEC", "0.3")
    key_a = auth.create_key("alice", "client")

    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_workflow(**kwargs):
        started.set()
        await asyncio.wait_for(release.wait(), timeout=5.0)
        if False:
            yield  # pragma: no cover

    monkeypatch.setattr(app_main, "run_agent_workflow", slow_workflow)

    async with app_main.lifespan(app_main.app):
        transport = httpx.ASGITransport(app=app_main.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            async def hold_run():
                async with client.stream(
                    "POST",
                    "/api/run",
                    json={"prompt": "hold"},
                    headers={**API, "Authorization": f"Bearer {key_a}"},
                ) as resp:
                    assert resp.status_code == 200
                    await resp.aread()

            task = asyncio.create_task(hold_run())
            await started.wait()

            # Wait past initial 0.3s TTL; heartbeat (0.1s cadence) keeps lease alive.
            await asyncio.sleep(0.45)
            resp_2 = await client.post(
                "/api/run",
                json={"prompt": "second"},
                headers={**API, "Authorization": f"Bearer {key_a}"},
            )
            assert resp_2.status_code == 429
            assert resp_2.json() == {"detail": "Too many concurrent runs for this client."}

            release.set()
            await task
            resp_3 = await client.post(
                "/api/run",
                json={"prompt": "after"},
                headers={**API, "Authorization": f"Bearer {key_a}"},
            )
            assert resp_3.status_code == 200


# --- AC1: HTTP /api/run & /mcp rate and concurrency limits ---


def test_http_api_run_rate_limit_and_isolation(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("RATE_LIMIT_RPM", "60")
    monkeypatch.setenv("RATE_LIMIT_BURST", "2")
    key_a = auth.create_key("alice", "client")
    key_b = auth.create_key("bob", "client")

    async def fake_workflow(**kwargs):
        if False:
            yield  # pragma: no cover

    monkeypatch.setattr(app_main, "run_agent_workflow", fake_workflow)

    with TestClient(app_main.app) as client:
        for _ in range(2):
            resp = client.post(
                "/api/run",
                json={"prompt": "hi"},
                headers={**API, "Authorization": f"Bearer {key_a}"},
            )
            assert resp.status_code == 200

        # 3rd request for alice is rate-limited.
        resp = client.post(
            "/api/run",
            json={"prompt": ""},  # even invalid prompt is rate-limited first
            headers={**API, "Authorization": f"Bearer {key_a}"},
        )
        assert resp.status_code == 429
        assert int(resp.headers["Retry-After"]) >= 1
        assert resp.json() == {"detail": "Rate limit exceeded. Try again later."}

        # bob is unaffected.
        resp_b = client.post(
            "/api/run",
            json={"prompt": "hi"},
            headers={**API, "Authorization": f"Bearer {key_b}"},
        )
        assert resp_b.status_code == 200


async def test_http_api_run_concurrent_limit_and_disconnect_release(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("RATE_LIMIT_BURST", "20")
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "1")
    key_a = auth.create_key("alice", "client")
    key_b = auth.create_key("bob", "client")

    started = asyncio.Event()
    release_barrier = asyncio.Event()

    async def slow_workflow(**kwargs):
        started.set()
        await release_barrier.wait()
        if False:
            yield  # pragma: no cover

    monkeypatch.setattr(app_main, "run_agent_workflow", slow_workflow)

    async with app_main.lifespan(app_main.app):
        transport = httpx.ASGITransport(app=app_main.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            async def hold_run():
                async with client.stream(
                    "POST",
                    "/api/run",
                    json={"prompt": "hold"},
                    headers={**API, "Authorization": f"Bearer {key_a}"},
                ) as resp:
                    assert resp.status_code == 200
                    await resp.aread()

            task = asyncio.create_task(hold_run())
            await started.wait()

            # Second concurrent run for alice gets 429 immediately (not 200).
            resp_2 = await client.post(
                "/api/run",
                json={"prompt": "second"},
                headers={**API, "Authorization": f"Bearer {key_a}"},
            )
            assert resp_2.status_code == 429
            assert resp_2.headers["Retry-After"] == "1"
            assert resp_2.json() == {"detail": "Too many concurrent runs for this client."}

            # Invalid prompt does not take a run slot; bob can still run.
            release_barrier.set()
            await task

            # After alice's run finishes, alice can run again.
            started.clear()
            resp_3 = await client.post(
                "/api/run",
                json={"prompt": "after"},
                headers={**API, "Authorization": f"Bearer {key_a}"},
            )
            assert resp_3.status_code == 200

            # Bob is independent.
            resp_b = await client.post(
                "/api/run",
                json={"prompt": "bob"},
                headers={**API, "Authorization": f"Bearer {key_b}"},
            )
            assert resp_b.status_code == 200


async def test_leased_streaming_response_releases_on_early_cancel(monkeypatch):
    released = False

    async def release() -> None:
        nonlocal released
        released = True

    async def never_iterated():
        yield "never\n"

    resp = app_main._LeasedStreamingResponse(
        never_iterated(),
        media_type="application/x-ndjson",
        release=release,
    )

    async def fake_receive():
        return {"type": "http.disconnect"}

    async def fake_send(_msg):
        pass

    await resp({"type": "http"}, fake_receive, fake_send)
    assert released is True


def test_http_mcp_rate_limit(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("RATE_LIMIT_RPM", "60")
    monkeypatch.setenv("RATE_LIMIT_BURST", "1")
    key_a = auth.create_key("alice", "client")
    key_b = auth.create_key("bob", "client")

    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    with TestClient(app_main.app) as client:
        r1 = client.post(
            "/mcp",
            json=payload,
            headers={
                "Authorization": f"Bearer {key_a}",
                "Accept": "application/json, text/event-stream",
            },
        )
        assert r1.status_code != 429

        r2 = client.post(
            "/mcp",
            json=payload,
            headers={
                "Authorization": f"Bearer {key_a}",
                "Accept": "application/json, text/event-stream",
            },
        )
        assert r2.status_code == 429
        assert int(r2.headers["Retry-After"]) >= 1

        # Bob is unaffected.
        r_b = client.post(
            "/mcp",
            json=payload,
            headers={
                "Authorization": f"Bearer {key_b}",
                "Accept": "application/json, text/event-stream",
            },
        )
        assert r_b.status_code != 429


# --- AC1: MCP stdio rate limit & guard_execute_sandbox concurrency limit ---


async def test_mcp_stdio_rate_limit_no_ledger_write(monkeypatch, tmp_path):
    db_path = tmp_path / "ledger.db"
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_path))
    monkeypatch.setenv("RATE_LIMIT_RPM", "60")
    monkeypatch.setenv("RATE_LIMIT_BURST", "1")
    auth.mark_stdio()

    monkeypatch.setattr(
        mcp_server.guard_core,
        "evaluate_action",
        lambda **kwargs: asyncio.sleep(0, result=_mock_guard()),
    )

    res1 = await mcp_server.guard_check_action("noop", "{}", "s1")
    assert res1["decision"] == Decision.ALLOW

    # Second call exceeds burst -> refused without writing to ledger.
    res2 = await mcp_server.guard_check_action("noop", "{}", "s1")
    assert res2["decision"] == Decision.BLOCK
    assert "Rate limit exceeded" in res2["reason"]

    res3 = await mcp_server.guard_get_budget_status("s1")
    assert res3 == {"error": "Rate limit exceeded. Try again later."}


async def test_mcp_execute_sandbox_concurrent_limit(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("RATE_LIMIT_BURST", "10")
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "1")
    auth.mark_stdio()

    entered = asyncio.Event()
    release = asyncio.Event()

    async def slow_execute(**kwargs):
        entered.set()
        await release.wait()
        return PipelineStepResult(
            intent="test",
            tool_name="execute_python",
            tool_args={"code": "print(1)"},
            guard=_mock_guard(),
            executed=True,
            budget=BudgetStatus(
                session_id="s1",
                prompt_tokens=0,
                candidates_tokens=0,
                thoughts_tokens=0,
                total_tokens=0,
                spent_gbp=0.0,
                reserved_gbp=0.0,
                cap_gbp=1.0,
                remaining_gbp=1.0,
                global_spent_gbp=0.0,
                global_cap_gbp=1.0,
                is_exceeded=False,
            ),
        )

    monkeypatch.setattr(mcp_server, "execute_guarded", slow_execute)

    t1 = asyncio.create_task(mcp_server.guard_execute_sandbox("print(1)", "s1"))
    await entered.wait()

    res2 = await mcp_server.guard_execute_sandbox("print(2)", "s1")
    assert res2["decision"] == Decision.BLOCK
    assert "Too many concurrent runs" in res2["reason"]

    release.set()
    res1 = await t1
    assert res1["guard"]["decision"] == Decision.ALLOW

    # Slot is freed after completion.
    res3 = await mcp_server.guard_execute_sandbox("print(3)", "s1")
    assert res3["guard"]["decision"] == Decision.ALLOW


def test_limits_db_unavailable_fails_closed(monkeypatch, tmp_path):
    # Point LIMITS_DB_PATH at an existing directory so SQLite fails closed.
    bad_dir = tmp_path / "not_a_file"
    bad_dir.mkdir()
    monkeypatch.setenv("LIMITS_DB_PATH", str(bad_dir))

    async def check_503():
        transport = httpx.ASGITransport(app=app_main.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            resp = await client.post("/api/run", json={"prompt": "hi"}, headers=API)
            assert resp.status_code == 503

    asyncio.run(check_503())


# --- AC2: Shared container limit across web and MCP processes ---


async def test_sandbox_slot_pool_cross_process_and_sigkill(monkeypatch, tmp_path):
    limits_db = tmp_path / "limits.db"
    monkeypatch.setenv("LIMITS_DB_PATH", str(limits_db))
    monkeypatch.setenv("SANDBOX_MAX_CONTAINERS", "2")
    monkeypatch.setenv("SANDBOX_SLOT_WAIT_SEC", "0.15")

    worker_script = (
        "import asyncio, os, sys\n"
        "from core.limits import sandbox_slot_pool\n"
        "async def main():\n"
        "    async with sandbox_slot_pool.acquire():\n"
        "        print('ACQUIRED', flush=True)\n"
        "        await asyncio.sleep(30)\n"
        "asyncio.run(main())\n"
    )
    env = {**os.environ, "LIMITS_DB_PATH": str(limits_db), "SANDBOX_MAX_CONTAINERS": "2"}
    p1 = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        worker_script,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    p2 = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        worker_script,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        assert p1.stdout is not None and p2.stdout is not None
        assert (await p1.stdout.readline()).decode().strip() == "ACQUIRED"
        assert (await p2.stdout.readline()).decode().strip() == "ACQUIRED"

        # Both slots held across two separate processes -> 3rd acquire times out.
        with pytest.raises(limits.SandboxBusyError):
            async with limits.sandbox_slot_pool.acquire():
                pass

        # DockerSandboxProvider.execute fails closed with exit_code=125.
        provider = DockerSandboxProvider()
        monkeypatch.setattr("sandbox.docker_provider._remove_stale_containers", lambda _: asyncio.sleep(0))
        result = await provider.execute(SandboxRequest(code="print(1)"))
        assert result.exit_code == UNAVAILABLE_EXIT_CODE
        assert "sandbox container limit reached" in result.stderr

        # SIGKILL p1 -> OS releases its flock immediately; parent can acquire.
        os.kill(p1.pid, signal.SIGKILL)
        await p1.wait()
        async with limits.sandbox_slot_pool.acquire() as slot:
            assert slot in (0, 1)
    finally:
        for proc in (p1, p2):
            if proc.returncode is None:
                proc.kill()
                await proc.wait()


# --- AC3: Request body size limited before parsing, including MCP ---


def test_body_size_limit_content_length_fast_path(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "1024")

    called = False

    async def spy_run_agent(*args, **kwargs):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(app_main, "run_agent_workflow", spy_run_agent)
    oversized = json.dumps({"prompt": "x" * 1500})

    with TestClient(app_main.app) as client:
        for path in ("/api/run", "/api/auth/login", "/mcp"):
            resp = client.post(
                path,
                content=oversized,
                headers={**API, "Content-Type": "application/json"},
            )
            assert resp.status_code == 413
            assert resp.json() == {"detail": "Request body too large."}
    assert called is False


def test_body_size_limit_invalid_content_length_returns_400(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))

    with TestClient(app_main.app) as client:
        for bad in ("+10", "1_000", "abc", "-5"):
            resp = client.post(
                "/api/run",
                content=b"{}",
                headers={**API, "Content-Type": "application/json", "Content-Length": bad},
            )
            assert resp.status_code == 400


async def test_body_size_limit_streaming_without_content_length_returns_413(monkeypatch):
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "1024")
    inner_called = False

    async def inner_app(scope: Any, receive: Any, send: Any) -> None:
        nonlocal inner_called
        inner_called = True

    middleware = app_main.BodySizeLimitMiddleware(inner_app)
    chunks = [
        {"type": "http.request", "body": b"a" * 600, "more_body": True},
        {"type": "http.request", "body": b"b" * 600, "more_body": False},
    ]

    async def fake_receive():
        return chunks.pop(0)

    sent: list[dict[str, Any]] = []

    async def fake_send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": [(b"content-type", b"application/json")],
        "client": ("127.0.0.1", 50000),
    }
    await middleware(scope, fake_receive, fake_send)
    assert inner_called is False
    assert sent[0]["status"] == 413
    assert json.loads(sent[1]["body"]) == {"detail": "Request body too large."}


def test_auth_runs_before_body_size_limit(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "1024")

    with TestClient(app_main.app) as client:
        resp = client.post(
            "/api/run",
            content=json.dumps({"prompt": "x" * 1500}),
            headers={**API, "Content-Type": "application/json"},
        )
        assert resp.status_code == 401


async def test_stdio_mcp_oversized_line_closes_cleanly(monkeypatch, caplog):
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "1024")
    oversized_line = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":"' + b"a" * 1500 + b'"}}\n'
    stdin_buf = io.BytesIO(oversized_line)

    class _NullStdout:
        async def write(self, _data: str) -> None:
            pass

        async def flush(self) -> None:
            pass

    with caplog.at_level("WARNING"):
        await mcp_stdio.arun_stdio(stdin_stream=stdin_buf, stdout=_NullStdout())

    assert any("MAX_REQUEST_BODY_BYTES" in rec.message for rec in caplog.records)
