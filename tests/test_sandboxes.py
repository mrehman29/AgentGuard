"""Sandbox tests (Track B). Docker tests are skipped without a daemon and image.

The image under test is SANDBOX_DOCKER_IMAGE; build it from sandbox/ first, an
outdated one fails. test_image_starts_from_the_pinned_base may use the network.
Check the skips with pytest -rs.
"""

import ast
import asyncio
import asyncio.base_subprocess
import base64
import ctypes
import errno
import inspect
import json
import logging
import os
import re
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
import tracemalloc
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from core import schemas, secrets
from core.config import ConfigError, get_settings
from core.schemas import SandboxRequest
from sandbox import cloudrun_provider, docker_provider, get_sandbox_provider, subprocesses, worker
from sandbox.cloudrun_provider import CloudRunSandboxProvider
from sandbox.docker_provider import DockerSandboxProvider
from tests.settings_marker import MARKER_ENV_FILE

SANDBOX_DIR = Path(worker.__file__).parent

# sandbox/worker.py starts its launcher, [sys.executable, "-I", "-u", "-c", LAUNCHER],
# with env={} on purpose. Guard 2 (tests/conftest.py) requires every Python child to
# carry a valid ENV_FILE_PATH, without exception, so in these tests an explicit env
# without one gets the marker. The launcher never imports core.config, and it still
# starts the sandboxed code with {} through execve: what the sandbox sees is unchanged.
_POPEN = subprocess.Popen
_POPEN_ENV_INDEX = list(inspect.signature(_POPEN).parameters).index("env")


def _with_marker(env):
    if env is not None and not env.get("ENV_FILE_PATH"):
        return {**env, "ENV_FILE_PATH": str(MARKER_ENV_FILE)}
    return env


def _popen_with_marker(*args, **kwargs):
    if len(args) > _POPEN_ENV_INDEX:
        args = (*args[:_POPEN_ENV_INDEX], _with_marker(args[_POPEN_ENV_INDEX]), *args[_POPEN_ENV_INDEX + 1 :])
    elif "env" in kwargs:
        kwargs["env"] = _with_marker(kwargs["env"])
    return _POPEN(*args, **kwargs)


@pytest.fixture(autouse=True)
def children_carry_the_marker(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", _popen_with_marker)
needs_x86 = pytest.mark.skipif(
    worker._architecture() != "x86_64", reason="worker filter is x86_64 only"
)


def _same_fields(model, contract):
    def shape(cls):
        return {
            name: (f.annotation, f.default, f.is_required(), f.metadata)
            for name, f in cls.model_fields.items()
        }

    assert shape(model) == shape(contract)


def test_worker_models_match_the_contracts():
    _same_fields(worker.ExecuteRequest, schemas.SandboxRequest)
    _same_fields(worker.ExecuteResponse, schemas.SandboxResult)
    assert worker.MAX_CODE_CHARS == schemas.MAX_CODE_CHARS
    assert worker.MAX_OUTPUT_CHARS == schemas.MAX_OUTPUT_CHARS


@contextmanager
def host_worker(patch="", **env):
    """The real worker, in its own process, on a free local port.

    Test client and code both connect from loopback, so it opts out of the
    refusal of local requests. patch runs in that process before it serves.
    """
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    source = f"import worker\n{patch}\nworker.serve('127.0.0.1')"
    process = subprocess.Popen(
        [sys.executable, "-c", source],
        cwd=SANDBOX_DIR,
        env={
            **os.environ,
            "PORT": str(port),
            "PYTHONDONTWRITEBYTECODE": "1",
            "AGENTGUARD_CANARY": "leaked",
            worker.ALLOW_LOCAL_ENV: "1",
            **env,
        },
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/health", trust_env=False).status_code == 200:
                    break
            except httpx.TransportError:
                time.sleep(0.1)
        else:
            pytest.fail("worker did not start")
        yield url, process
    finally:
        process.terminate()
        process.wait(timeout=10)


@pytest.fixture(scope="module")
def worker_url():
    """A host worker whose code may use sockets: some tests attack it with them."""
    with host_worker(**{worker.ALLOW_EGRESS_ENV: "1"}) as (url, _):
        yield url


def post(url, code, timeout_sec=5):
    response = httpx.post(
        f"{url}/execute",
        json={"code": code, "timeout_sec": timeout_sec},
        timeout=20,
        trust_env=False,
    )
    response.raise_for_status()
    return response.json()


def alive(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return False
    return stat.rpartition(")")[2].split()[0] != "Z"


def test_worker_runs_code(worker_url):
    result = post(worker_url, "print(sum(range(101)))")
    assert (result["stdout"], result["exit_code"], result["timed_out"]) == ("5050\n", 0, False)
    assert result["truncated"] is False


def test_worker_reports_errors_and_signals(worker_url):
    failed = post(worker_url, "raise SystemExit(3)")
    assert (failed["exit_code"], failed["timed_out"]) == (3, False)
    killed = post(worker_url, "import os; os.kill(os.getpid(), 9)")
    assert (killed["exit_code"], killed["timed_out"]) == (137, False)


def test_worker_times_out_and_survives(worker_url):
    result = post(worker_url, "print('started')\nwhile True: pass", timeout_sec=1)
    assert (result["exit_code"], result["timed_out"]) == (124, True)
    assert result["stdout"] == "started\n"
    assert post(worker_url, "print(1)")["stdout"] == "1\n"


def test_worker_isolates_environment_and_directory(worker_url):
    code = "import os; print(sorted(os.environ)); print(os.getcwd()); open('f','w').write('x')"
    first = post(worker_url, code)["stdout"].splitlines()
    second = post(worker_url, code)["stdout"].splitlines()
    assert "AGENTGUARD_CANARY" not in first[0] and "PATH" not in first[0]
    assert first[1] != second[1]
    assert not Path(first[1]).exists() and not Path(second[1]).exists()


KEY_CANARIES = {
    "GEMINI_API_KEY": "canary-one",
    "CLASSIFIER_API_KEY": "canary-two",
    "OPENAI_API_KEY": "canary-three",
    "GOOGLE_API_KEY": "canary-four",
    "AGENT_FALLBACK_API_KEY_FILE": "/canary/five",
    "CLASSIFIER_API_KEY_SECRET": "gcp:canary-six",
    "AUTH_DB_PATH": "/canary/seven",
}


def test_worker_isolates_environment_with_provider_key_canaries():
    """Even a worker that was wrongly given keys runs code without them."""
    with host_worker(**KEY_CANARIES) as (url, _):
        result = post(url, "import os; print(sorted(os.environ))")
    assert result["exit_code"] == 0
    # The interpreter itself adds LC_CTYPE when there is no locale.
    assert set(ast.literal_eval(result["stdout"])) <= {"LC_CTYPE"}


@pytest.fixture
def child_envs(monkeypatch):
    """Every environment given to a child process of the providers."""
    seen = []
    real = asyncio.create_subprocess_exec

    async def spy(*args, **kwargs):
        seen.append((args, kwargs.get("env")))
        return await real(*args, **kwargs)

    for provider in (docker_provider, cloudrun_provider):
        monkeypatch.setattr(provider.asyncio, "create_subprocess_exec", spy)
    for name, value in KEY_CANARIES.items():
        monkeypatch.setenv(name, value)
    return seen


def assert_scrubbed(env):
    assert env is not None and not set(KEY_CANARIES) & set(env)
    assert "canary" not in " ".join([*env, *env.values()])


async def test_docker_provider_scrubs_env_for_docker_cli(fake_docker, child_envs, monkeypatch):
    # A reference that is not valid would stop the settings being read.
    for name in ("CLASSIFIER_API_KEY_SECRET", "AGENT_FALLBACK_API_KEY_FILE"):
        monkeypatch.delenv(name)
    monkeypatch.delenv("AUTH_DB_PATH")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    key = fake_docker.base / "canary-file"
    key.write_text("canary-eight\n")
    key.chmod(0o600)
    monkeypatch.setenv("GEMINI_API_KEY_FILE", str(key))
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/canary/adc.json")
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/test.sock")
    monkeypatch.setattr(docker_provider, "_swept", False)
    monkeypatch.setattr(docker_provider, "_warned_rootful", False)
    assert await DockerSandboxProvider().health_check()
    assert (await docker_run("print(1)")).stdout == "ran\n"
    commands = {args[1] for args, _ in child_envs}
    assert {"ps", "info", "image", "run"} <= commands
    for _, env in child_envs:
        assert_scrubbed(env)
        assert set(env) <= set(secrets.DOCKER_ENV_ALLOWLIST)
        assert env["PATH"] == str(fake_docker.base)
        assert env["DOCKER_HOST"] == "unix:///run/test.sock"


async def test_cloudrun_provider_scrubs_env_for_gcloud_cli(tmp_path, child_envs, monkeypatch):
    seen = tmp_path / "seen"
    fake_gcloud(tmp_path, monkeypatch, f"/usr/bin/env > {seen}; echo header.payload.signature")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/adc.json")
    assert await cloudrun_provider._gcloud_identity_token() == "header.payload.signature"
    [(_, env)] = child_envs
    assert_scrubbed(env)
    assert set(env) <= set(secrets.GCLOUD_ENV_ALLOWLIST)
    assert env["PATH"] == str(tmp_path)
    assert env["GOOGLE_APPLICATION_CREDENTIALS"] == "/tmp/adc.json"
    # What the command itself saw, not only what it was given.
    assert "canary" not in seen.read_text()


def test_no_allowlist_names_a_provider_key():
    for name in (*secrets.DOCKER_ENV_ALLOWLIST, *secrets.GCLOUD_ENV_ALLOWLIST):
        assert not name.endswith(("_API_KEY", "_FILE", "_SECRET")) or name in (
            "SSL_CERT_FILE", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"
        )
        assert not name.startswith(("AUTH_", "CLASSIFIER_", "AGENT_", "GEMINI_", "OPENAI_"))


def test_worker_memory_is_not_readable(worker_url):
    code = "import os; p = os.getppid()\nfor n in ('environ', 'mem'): open(f'/proc/{p}/{n}', 'rb')"
    result = post(worker_url, code)
    assert result["exit_code"] == 1
    assert "PermissionError" in result["stderr"]


def test_worker_caps_output(worker_url):
    code = "import sys\nfor _ in range(2000): sys.stdout.write('a'*65536); sys.stderr.write('\\xe9'*100)"
    result = post(worker_url, code)
    assert result["truncated"] is True
    assert result["stdout"] == "a" * schemas.MAX_OUTPUT_CHARS
    assert len(result["stderr"]) <= schemas.MAX_OUTPUT_CHARS


@pytest.mark.parametrize("detach", ["False", "True"])
@pytest.mark.parametrize("ending", ["", "\nwhile True: pass"])
def test_worker_kills_background_processes(worker_url, detach, ending):
    """Children are killed even in a new session (outside the process group)."""
    code = (
        "import subprocess, sys\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
        f" start_new_session={detach})\n"
        "print(p.pid)" + ending
    )
    start = time.monotonic()
    result = post(worker_url, code, timeout_sec=1)
    assert time.monotonic() - start < 5
    assert not alive(int(result["stdout"]))


def test_worker_kills_double_forked_daemon(worker_url):
    code = (
        "import os, time\n"
        "if os.fork() == 0:\n"
        "    os.setsid()\n"
        "    if os.fork() == 0:\n"
        "        print(os.getpid()); time.sleep(60)\n"
        "    os._exit(0)\n"
        "time.sleep(0.5)\n"
    )
    result = post(worker_url, code)
    assert not alive(int(result["stdout"]))


def test_worker_refuses_requests_while_busy(worker_url):
    """Ordinary concurrency: a second request during a run is refused."""
    code = (
        "import urllib.request as u, urllib.error\n"
        f"r = u.Request('{worker_url}/execute', data=b'{{\"code\": \"print(1)\"}}',"
        " headers={'Content-Type': 'application/json'})\n"
        "try:\n    u.build_opener(u.ProxyHandler({})).open(r, timeout=3); print('RAN')\n"
        "except urllib.error.HTTPError as e:\n    print(e.code)\n"
    )
    assert post(worker_url, code)["stdout"] == "429\n"
    assert post(worker_url, "print(1)")["stdout"] == "1\n"


@pytest.mark.parametrize(
    "body", [{}, {"code": "x" * 20_001}, {"code": "1", "timeout_sec": 6}, {"code": 5}]
)
def test_worker_rejects_invalid_requests(worker_url, body):
    assert httpx.post(f"{worker_url}/execute", json=body, trust_env=False).status_code == 422


def released(transport):
    pipes = transport._pipes.values()
    return transport._closed and all(pipe is None or pipe.disconnected for pipe in pipes)


@pytest.fixture(autouse=True)
def transports(monkeypatch):
    """No test may leave a subprocess transport open or one of its pipes connected."""
    made = []
    base = asyncio.base_subprocess.BaseSubprocessTransport
    real = base.__init__

    def recording(self, *args, **kwargs):
        real(self, *args, **kwargs)
        made.append(self)

    monkeypatch.setattr(base, "__init__", recording)
    yield made
    assert [transport for transport in made if not released(transport)] == []


@pytest.fixture(autouse=True)
def no_stale_sweep(monkeypatch):
    """Only the sweep tests remove containers they did not just start."""
    monkeypatch.setattr(docker_provider, "_swept", True)
    monkeypatch.setattr(docker_provider, "_warned_rootful", True)


def _docker_ready():
    docker_provider._swept = True  # no sweep while tests are collected
    try:
        return asyncio.run(DockerSandboxProvider().health_check())
    except Exception:
        return False


needs_docker = pytest.mark.skipif(not _docker_ready(), reason="no Docker daemon or sandbox image")


@pytest.fixture
def containers(monkeypatch):
    """Records the names the provider uses and checks that none survive."""
    names = []
    real = docker_provider.uuid4

    def recording_uuid4():
        value = real()
        names.append(f"agentguard-{value.hex}")
        return value

    monkeypatch.setattr(docker_provider, "uuid4", recording_uuid4)
    yield names
    listed = subprocess.run(
        ["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert not set(names) & set(listed)


def running(name):
    done = subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Running}}", name], capture_output=True, text=True
    )
    return done.stdout.strip() == "true"


async def docker_run(code, timeout_sec=5):
    request = SandboxRequest(code=code, timeout_sec=timeout_sec)
    return await DockerSandboxProvider().execute(request)


@needs_docker
async def test_docker_runs_code(containers):
    result = await docker_run("print(sum(range(101))); print('caf\u00e9')")
    assert result.stdout == "5050\ncaf\u00e9\n"
    assert (result.provider, result.exit_code, result.timed_out) == ("docker", 0, False)
    assert result.truncated is False and result.duration_ms > 0
    assert len(containers) == 1


@needs_docker
@pytest.mark.parametrize("code", [1, 3, 125])
async def test_docker_reports_the_exit_code_of_the_code(containers, code):
    result = await docker_run(f"import sys; print('x'); sys.exit({code})")
    assert (result.exit_code, result.stdout, result.timed_out) == (code, "x\n", False)


@needs_docker
async def test_docker_has_no_network(containers):
    code = """
import os, socket
print(sorted(os.listdir('/sys/class/net')))
for target in (('1.1.1.1', 443), ('172.17.0.1', 22), ('169.254.169.254', 80)):
    try:
        socket.create_connection(target, timeout=1)
        print('CONNECTED', target)
    except OSError:
        print('blocked')
try:
    socket.getaddrinfo('example.com', 443)
    print('RESOLVED')
except OSError:
    print('blocked')
"""
    result = await docker_run(code)
    assert result.stdout.splitlines() == ["['lo']"] + ["blocked"] * 4


@needs_docker
async def test_docker_filesystem_is_read_only_except_tmp(containers):
    code = """
for path in ('/app/x', '/app/worker.py', '/etc/x', '/x', '/usr/local/lib/x', '/var/tmp/x', '/dev/shm/x'):
    try:
        open(path, 'w')
        print('WROTE', path)
    except OSError:
        print('blocked')
open('/tmp/ok', 'w').write('1')
try:
    open('/tmp/big', 'wb').write(bytes(64 * 1024 * 1024))
    print('NO LIMIT')
except OSError:
    print('tmp limited')
"""
    result = await docker_run(code)
    assert result.stdout.splitlines() == ["blocked"] * 7 + ["tmp limited"]


@needs_docker
async def test_docker_is_unprivileged_and_limited(containers, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "canary-not-a-key")
    code = """
import os
print(os.getuid(), os.getgid(), os.getgroups())
status = dict(l.split(':', 1) for l in open('/proc/self/status'))
print(int(status['CapEff'], 16), int(status['CapBnd'], 16), status['NoNewPrivs'].strip())
for name in ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max'):
    print(open('/sys/fs/cgroup/' + name).read().strip())
print(any('canary' in v for v in os.environ.values()), os.path.exists('/var/run/docker.sock'))
"""
    result = await docker_run(code)
    assert result.stdout.splitlines() == [
        "65534 65534 [65534]",
        "0 0 1",
        str(256 * 1024 * 1024),
        "0",
        "50000 100000",
        "64",
        "False False",
    ]


@needs_docker
async def test_docker_limits_processes_and_memory(containers):
    forks = await docker_run(
        "import os, time\nn = 0\ntry:\n    while n < 200:\n"
        "        if os.fork() == 0:\n            time.sleep(30); os._exit(0)\n        n += 1\n"
        "except OSError:\n    pass\nprint(n)"
    )
    assert 32 < int(forks.stdout) < 64  # refused by the limit, not from the start
    memory = await docker_run("x = bytearray(600 * 1024 * 1024); print('NO LIMIT')")
    assert memory.exit_code != 0 and "NO LIMIT" not in memory.stdout


@needs_docker
async def test_docker_timeout_kills_the_container(containers):
    start = time.monotonic()
    result = await docker_run("print('started')\nwhile True: pass", timeout_sec=1)
    assert (result.exit_code, result.timed_out) == (124, True)
    assert result.stdout == "started\n"
    assert 3000 <= result.duration_ms and time.monotonic() - start < 8


@needs_docker
async def test_docker_caps_output_with_bounded_memory(containers):
    tracemalloc.start()
    try:
        result = await docker_run(
            "import sys\nwhile True:\n    sys.stdout.write('a' * 65536)\n"
            "    sys.stderr.write('b' * 65536)",
            timeout_sec=1,
        )
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert result.truncated and result.timed_out
    assert result.stdout == "a" * schemas.MAX_OUTPUT_CHARS
    assert result.stderr == "b" * schemas.MAX_OUTPUT_CHARS
    assert peak < 8 * 1024 * 1024


@needs_docker
@pytest.mark.parametrize("delay", [0.05, 1.5])
async def test_docker_cancellation_removes_the_container(containers, delay):
    task = asyncio.create_task(docker_run("import time; time.sleep(30)"))
    await asyncio.sleep(delay)
    if delay > 1:
        assert running(containers[0])
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@needs_docker
async def test_docker_container_ends_itself_if_the_host_dies(containers, monkeypatch):
    """Backstop: with host cleanup out of reach, the container still stops."""
    monkeypatch.setattr(docker_provider, "HOST_GRACE_SEC", 30)
    monkeypatch.setattr(docker_provider, "BACKSTOP_GRACE_SEC", 1)
    result = await docker_run("import time; time.sleep(30)", timeout_sec=1)
    assert (result.exit_code, result.timed_out) == (137, False)
    assert result.duration_ms < 8000


@needs_docker
async def test_docker_concurrent_requests(containers):
    results = await asyncio.gather(*(docker_run(f"print({i})") for i in range(4)))
    assert [r.stdout for r in results] == ["0\n", "1\n", "2\n", "3\n"]


async def _assert_unavailable():
    result = await docker_run("print(1)")
    assert (result.exit_code, result.timed_out, result.stdout) == (125, False, "")
    assert result.stderr.startswith("Docker sandbox unavailable")
    assert await DockerSandboxProvider().health_check() is False


@needs_docker
async def test_docker_missing_image_is_unavailable(monkeypatch):
    monkeypatch.setenv("SANDBOX_DOCKER_IMAGE", "agentguard-missing:latest")
    await _assert_unavailable()


async def test_docker_unreachable_daemon_is_unavailable(monkeypatch):
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.delenv("SANDBOX_DOCKER_HOST", raising=False)
    monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent/docker.sock")
    await _assert_unavailable()


async def test_docker_missing_binary_is_unavailable(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    await _assert_unavailable()


async def test_docker_hung_client_is_unavailable_and_bounded(monkeypatch, tmp_path):
    fake = tmp_path / "docker"
    fake.write_text("#!/bin/sh\nexec /bin/sleep 60\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(docker_provider, "DOCKER_COMMAND_TIMEOUT_SEC", 0.2)
    monkeypatch.setattr(docker_provider, "KILL_WAIT_SEC", 0.1)
    start = time.monotonic()
    result = await docker_run("print(1)", timeout_sec=1)
    assert (result.exit_code, result.timed_out) == (125, False)
    assert time.monotonic() - start < 10


def holding_client(tmp_path, monkeypatch, name, script):
    """A fake command; what it starts in the shell may keep its pipes after it dies."""
    fake = tmp_path / name
    fake.write_text(f"#!/bin/sh\n{script}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))


@pytest.mark.parametrize(
    "script",
    [
        pytest.param("exec /bin/sleep 30", id="hangs"),
        pytest.param("/bin/sleep 3", id="child-holds-pipes"),
        pytest.param('case "$1" in run) /bin/sleep 3;; esac', id="only-run-hangs"),
        pytest.param(
            'case "$1" in run) exec 3<&0; /bin/sleep 3 <&3 >/dev/null 2>&1 & ;; esac',
            id="child-holds-unread-input",
        ),
    ],
)
async def test_docker_leaves_no_open_transport(monkeypatch, tmp_path, transports, script):
    holding_client(tmp_path, monkeypatch, "docker", script)
    for name, value in (("DOCKER_COMMAND_TIMEOUT_SEC", 0.2), ("KILL_WAIT_SEC", 0.1), ("HOST_GRACE_SEC", 0)):
        monkeypatch.setattr(docker_provider, name, value)
    # More than a pipe holds, so some input is still unwritten when the run ends.
    result = await docker_run("#" + "\U0001f600" * 19_000, timeout_sec=1)
    assert result.exit_code == 125
    assert transports and all(map(released, transports))


async def test_docker_closes_a_client_that_ended_before_it_was_awaited(monkeypatch, tmp_path, transports):
    """As on a busy machine: wait() then returns at once, with input still unwritten."""
    # Something holds the input unread for longer than all of this takes. A shorter hold
    # would empty the pipe before the cleanup, which would then have nothing to close.
    script = 'case "$1" in run) exec 3<&0; /bin/sleep 10 <&3 >/dev/null 2>&1 & ;; esac'
    holding_client(tmp_path, monkeypatch, "docker", script)
    real = asyncio.subprocess.Process.wait

    async def late(process):
        while process.returncode is None:
            await asyncio.sleep(0.01)
        return await real(process)

    destroyed, unwritten = [], []
    close, destroy = docker_provider.close_process, docker_provider._destroy

    async def closing(process, wait_sec):
        if process.stdin:  # the run, not the short commands around it
            unwritten.append(process.stdin.transport.get_write_buffer_size())
        await close(process, wait_sec)

    async def destroying(name, *args):
        destroyed.append(name)
        await destroy(name, *args)

    monkeypatch.setattr(docker_provider, "close_process", closing)
    monkeypatch.setattr(docker_provider, "_destroy", destroying)
    monkeypatch.setattr(asyncio.subprocess.Process, "wait", late)
    monkeypatch.setattr(docker_provider, "KILL_WAIT_SEC", 0.1)
    result = await docker_run("#" + "\U0001f600" * 19_000, timeout_sec=1)
    assert result.exit_code == 125
    # The cleanup of a run whose I/O had completed, with input left to discard.
    assert destroyed == [] and len(unwritten) == 1 and unwritten[0] > 0
    assert transports and all(map(released, transports))


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize("script", ["exec /bin/sleep 30", "/bin/sleep 3"])
async def test_gcloud_leaves_no_open_transport(monkeypatch, tmp_path, transports, script, cancel):
    holding_client(tmp_path, monkeypatch, "gcloud", script)
    monkeypatch.setattr(cloudrun_provider, "TOKEN_TIMEOUT_SEC", 30 if cancel else 0.2)
    monkeypatch.setattr(cloudrun_provider, "KILL_WAIT_SEC", 0.1)
    task = asyncio.create_task(cloudrun_provider._gcloud_identity_token())
    if cancel:
        await asyncio.sleep(0.1)
        task.cancel()
    with pytest.raises(asyncio.CancelledError if cancel else cloudrun_provider._Unavailable):
        await task
    assert len(transports) == 1 and released(transports[0])


@pytest.mark.parametrize("script", ["exec /bin/sleep 30", "/bin/sleep 3"])
async def test_close_process_releases_everything_before_it_returns(tmp_path, transports, script):
    (tmp_path / "command").write_text(f"#!/bin/sh\n{script}\n")
    (tmp_path / "command").chmod(0o755)
    pipe = asyncio.subprocess.PIPE
    process = await asyncio.create_subprocess_exec(
        str(tmp_path / "command"), stdin=pipe, stdout=pipe, stderr=pipe
    )
    await asyncio.sleep(0.2)  # long enough for the shell to start what it runs
    await subprocesses.close_process(process, 0.1)
    assert released(transports[0]) and process.returncode == -signal.SIGKILL


def jwt(exp):
    body = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return f"header.{body}.signature"


@pytest.fixture
def auth(monkeypatch):
    """Mocked gcloud: counts token requests and starts with an empty cache."""
    issued = []

    async def fake_token():
        issued.append(jwt(int(time.time()) + 3600 + len(issued)))
        return issued[-1]

    monkeypatch.setattr(cloudrun_provider, "_gcloud_identity_token", fake_token)
    monkeypatch.setattr(cloudrun_provider, "_cached_token", None)
    return issued


@pytest.fixture
def service(monkeypatch):
    """A scripted service: set `replies` to (status, body, delay) tuples."""

    class State:
        replies = []
        seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            length = int(self.headers.get("Content-Length", 0))
            State.seen.append((self.path, self.headers["Authorization"], self.rfile.read(length)))
            status, body, delay = State.replies.pop(0)
            time.sleep(delay)
            try:
                self.send_response(status)
                self.send_header("Location", "/elsewhere")
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass  # the client gave up

        do_POST = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", f"http://127.0.0.1:{server.server_port}/")
    yield State
    server.shutdown()
    server.server_close()


def reply(status=200, delay=0, **changes):
    result = dict(
        provider="cloudrun", stdout="ok", stderr="", truncated=False,
        exit_code=0, duration_ms=3, timed_out=False,
    )
    return status, json.dumps(result | changes).encode(), delay


async def cloud_run(code="print(1)", timeout_sec=5):
    request = SandboxRequest(code=code, timeout_sec=timeout_sec)
    return await CloudRunSandboxProvider().execute(request)


def assert_cloud_unavailable(result, detail=""):
    assert (result.provider, result.exit_code, result.timed_out) == ("cloudrun", 125, False)
    assert result.stderr.startswith("Cloud Run sandbox unavailable") and detail in result.stderr
    assert "signature" not in result.stderr


async def test_cloudrun_runs_code_on_the_worker(worker_url, auth, monkeypatch):
    monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", worker_url)
    provider = get_sandbox_provider("cloudrun")
    assert await provider.health_check() is True
    result = await provider.execute(SandboxRequest(code="print(sum(range(101)))"))
    assert (result.provider, result.stdout, result.exit_code) == ("cloudrun", "5050\n", 0)
    timed = await cloud_run("while True: pass", timeout_sec=1)
    assert (timed.exit_code, timed.timed_out) == (124, True)
    capped = await cloud_run("print('\\x00' * 100_000)")
    assert capped.truncated and len(capped.stdout) == schemas.MAX_OUTPUT_CHARS
    assert len(auth) == 1  # cached across providers and requests


async def test_cloudrun_sends_the_token_and_request(service, auth):
    service.replies = [reply(provider="spoofed")]
    result = await cloud_run("print(2)", timeout_sec=3)
    path, header, body = service.seen[-1]
    assert (path, header) == ("/execute", f"Bearer {auth[0]}")
    assert json.loads(body) == {"code": "print(2)", "timeout_sec": 3}
    assert (result.provider, result.stdout) == ("cloudrun", "ok")


@pytest.mark.parametrize("status", [401, 403])
async def test_cloudrun_refreshes_a_refused_token_once(service, auth, status):
    service.replies = [reply(status), reply()]
    assert (await cloud_run()).exit_code == 0
    assert [seen[1] for seen in service.seen] == [f"Bearer {token}" for token in auth]
    assert len(auth) == 2
    service.replies = [reply(status), reply(status)]
    assert_cloud_unavailable(await cloud_run(), f"HTTP {status}")
    assert service.replies == [] and cloudrun_provider._cached_token is None


@pytest.mark.parametrize(
    "scripted",
    [
        reply(500),
        reply(302),
        (200, b"not json", 0),
        (200, b"{}", 0),
        reply(stdout="x" * (schemas.MAX_OUTPUT_CHARS + 1)),
        (200, b"x" * 1_000_000, 0),
    ],
)
async def test_cloudrun_bad_responses_are_unavailable(service, auth, scripted):
    service.replies = [scripted]
    assert_cloud_unavailable(await cloud_run())
    assert len(service.seen) == 1  # never run twice


async def test_cloudrun_deadline(service, auth, monkeypatch):
    monkeypatch.setattr(cloudrun_provider, "TOKEN_TIMEOUT_SEC", 0)
    monkeypatch.setattr(cloudrun_provider, "REQUEST_GRACE_SEC", 0)
    monkeypatch.setattr(cloudrun_provider, "HEALTH_TIMEOUT_SEC", 0.2)
    service.replies = [reply(delay=2)]
    result = await cloud_run(timeout_sec=1)
    assert_cloud_unavailable(result, "timed out")
    assert 900 <= result.duration_ms < 1900
    service.replies = [reply(delay=1)]
    assert await CloudRunSandboxProvider().health_check() is False


@pytest.mark.parametrize(
    "url", ["", "http://example.com", "ftp://127.0.0.1", "example.com", "https://", "https://host:abc"]
)
async def test_cloudrun_rejects_bad_urls_without_a_token(auth, monkeypatch, url):
    monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", url)
    assert_cloud_unavailable(await cloud_run(), "CLOUDRUN_SANDBOX_URL")
    assert await CloudRunSandboxProvider().health_check() is False
    assert auth == []


async def test_cloudrun_unreachable(auth, monkeypatch):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", f"http://127.0.0.1:{closed.getsockname()[1]}")
        assert_cloud_unavailable(await cloud_run(), "ConnectError")
        assert await CloudRunSandboxProvider().health_check() is False


def fake_gcloud(tmp_path, monkeypatch, script):
    gcloud = tmp_path / "gcloud"
    gcloud.write_text(f"#!/bin/sh\n{script}\n")
    gcloud.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))


async def test_gcloud_token_command(tmp_path, monkeypatch):
    fake_gcloud(tmp_path, monkeypatch, 'echo "$1.$2.signature"')
    assert await cloudrun_provider._gcloud_identity_token() == "auth.print-identity-token.signature"


@pytest.mark.parametrize("script", ["echo secret.signature >&2; exit 1", "exit 0", "exec /bin/sleep 30"])
async def test_gcloud_failures_are_unavailable(tmp_path, monkeypatch, script):
    fake_gcloud(tmp_path, monkeypatch, script)
    monkeypatch.setattr(cloudrun_provider, "TOKEN_TIMEOUT_SEC", 0.3)
    monkeypatch.setattr(cloudrun_provider, "_cached_token", None)
    monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", "https://sandbox.invalid")
    assert_cloud_unavailable(await cloud_run())


async def test_gcloud_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(cloudrun_provider, "_cached_token", None)
    monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", "https://sandbox.invalid")
    assert_cloud_unavailable(await cloud_run(), "gcloud was not found")


async def test_token_is_reused_until_near_expiry(auth, monkeypatch):
    first = await cloudrun_provider._identity_token()
    assert await cloudrun_provider._identity_token() == first
    later = time.time() + 3600
    monkeypatch.setattr(cloudrun_provider.time, "time", lambda: later)
    assert await cloudrun_provider._identity_token() != first
    assert cloudrun_provider._expiry("opaque") == later + 300


def test_configured_provider_is_selected(monkeypatch):
    for name in ("docker", "cloudrun"):
        monkeypatch.setenv("SANDBOX_PROVIDER", name)
        assert get_sandbox_provider().provider_name == name


# B-1: code running in the worker must not be able to submit work to the worker.

# Runs inside the sandbox. It fires requests at its own worker without reading the
# replies, then exits. A queued copy leaves a marker and does the same again.
ATTACK = r"""
import json, socket
if not globals().get('ROOT'):
    open('/tmp/queued-code-ran', 'a').write('x')
own = socket.gethostbyname(socket.gethostname())
payload = json.dumps({'code': 'S=%r\nexec(S)' % S, 'timeout_sec': 2}).encode()
def request(method, path, body=b'', extra=''):
    head = f'{method} {path} HTTP/1.1\r\nHost: x\r\n{extra}Content-Type: application/json\r\n'
    return (head + f'Content-Length: {len(body)}\r\n\r\n').encode() + body
spoof = ('X-Forwarded-For: 203.0.113.9:4444\r\nForwarded: for=203.0.113.9\r\n'
         'X-Real-IP: 203.0.113.9\r\n')
held, sent = [], 0
def fire(target, data, source=None, family=socket.AF_INET):
    global sent
    try:
        s = socket.socket(family)
        s.settimeout(0.5)
        if source:
            s.bind((source, 0))
        s.connect((target, 8080))
        s.sendall(data)
        held.append(s)  # kept open, never read
        sent += 1
    except OSError:
        pass
for _ in range(FILLERS):
    fire('127.0.0.1', request('GET', '/health'))
for i in range(COPIES):
    target = ('127.0.0.1', '127.0.0.2', '0.0.0.0', own)[i % 4]
    source = (None, own, '127.0.0.3')[i % 3]
    fire(target, request('POST', '/execute', payload, spoof if i % 2 else ''), source)
# Several requests on one keep-alive connection.
fire('127.0.0.1', request('GET', '/health') * 20 + request('POST', '/execute', payload) * 5)
fire(own, request('POST', '/execute', payload, spoof) * 5)
fire('::1', request('POST', '/execute', payload), family=socket.AF_INET6)
print(sent)
"""


@contextmanager
def container_worker(*options, command=(), wait=True):
    """The worker as the image starts it. Requests from the test arrive from outside.

    Its memory and process limits protect the host and sit above the limits the
    worker sets on the code, so a test sees which of the two acted.
    """
    name = f"agentguard-test-worker-{os.urandom(4).hex()}"
    image = get_settings().sandbox_docker_image
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--pull", "never", "--name", name,
         "--memory", "1g", "--memory-swap", "1g", "--pids-limit", "256",
         "-p", "127.0.0.1::8080", *options, image, *command],
        check=True, capture_output=True,
    )  # fmt: skip
    try:
        port = subprocess.run(
            ["docker", "port", name, "8080"], check=True, capture_output=True, text=True
        ).stdout.strip().rsplit(":", 1)[1]
        url = f"http://127.0.0.1:{port}"
        for _ in range(100 if wait else 0):
            try:
                if httpx.get(f"{url}/health", trust_env=False).status_code == 200:
                    break
            except httpx.TransportError:
                time.sleep(0.1)
        else:
            if wait:
                pytest.fail("worker container did not start")
        yield url, name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


@pytest.fixture
def image_worker():
    """An image worker whose code may use sockets, for the tests that attack it."""
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    with container_worker("-e", f"{worker.ALLOW_EGRESS_ENV}=1") as running_worker:
        yield running_worker


@pytest.fixture
def strict_worker():
    """An image worker exactly as deployed."""
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    with container_worker() as running_worker:
        yield running_worker


def gone(name):
    """True once the container has exited (--rm then removes it)."""
    for _ in range(50):
        if not running(name):
            return True
        time.sleep(0.1)
    return False


@needs_docker
@pytest.mark.parametrize("fillers,copies", [(0, 100), (100, 20), (300, 50), (800, 50), (0, 200)])
def test_code_cannot_submit_work_to_its_own_worker(image_worker, fillers, copies):
    url, _ = image_worker
    # Queued copies are the same program without ROOT.
    attack = f"FILLERS, COPIES = {fillers}, {copies}\n" + ATTACK
    code = f"ROOT = True\nS = {attack!r}\nexec(S)"
    result = post(url, code)
    assert result["exit_code"] == 0, result["stderr"]
    assert int(result["stdout"]) >= fillers + copies  # the requests really were sent
    time.sleep(3)
    check = "import os; print(os.path.exists('/tmp/queued-code-ran'))"
    for _ in range(50):
        response = httpx.post(f"{url}/execute", json={"code": check}, timeout=20, trust_env=False)
        if response.status_code != 429:
            break
        time.sleep(0.2)
    else:
        pytest.fail("the worker is still busy with queued code")
    assert response.json()["stdout"] == "False\n"


@needs_docker
def test_code_in_the_worker_gets_403_on_every_local_route(image_worker):
    """Replies are read here: each route connects and is refused."""
    url, _ = image_worker
    code = r"""
import socket
own = socket.gethostbyname(socket.gethostname())
def status(target, source=None, path='/execute', headers=''):
    s = socket.socket()
    s.settimeout(2)
    try:
        if source == 'freebind':
            s.setsockopt(socket.IPPROTO_IP, 15, 1)  # IP_FREEBIND: needs no privilege
            s.bind(('203.0.113.9', 0))
        elif source:
            s.bind((source, 0))
        s.connect((target, 8080))
        s.sendall(f'POST {path} HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: 0\r\n\r\n'.encode())
        return s.recv(100).split()[1].decode()
    except OSError:
        return 'no connection'
spoof = 'X-Forwarded-For: 203.0.113.9:4444\r\nX-Forwarded-Proto: https\r\n'
for target in ('127.0.0.1', '127.1.2.3', '0.0.0.0', own):
    for source in (None, own, '127.0.0.3'):
        for headers in ('', spoof):
            result = status(target, source, headers=headers)
            if result not in ('403', 'no connection'):
                print('OPEN', target, source, result)
print(status('127.0.0.1'), status(own), status(own, path='/health'), status('127.0.0.1', headers=spoof))
print(status(own, 'freebind'), status('127.0.0.1', 'freebind'))
"""
    result = post(url, code)
    assert result["exit_code"] == 0, result["stderr"]
    assert result["stdout"].splitlines() == [
        "403 403 403 403",
        "no connection no connection",
    ]


@needs_docker
def test_image_worker_bounds_the_request_body(image_worker):
    url, _ = image_worker
    port = int(url.rsplit(":", 1)[1])

    def status(headers):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            # No body is sent: the answer must come without it.
            client.sendall(f"POST /execute HTTP/1.1\r\nHost: x\r\n{headers}\r\n\r\n".encode())
            return int(client.recv(100).split()[1])

    assert status(f"Content-Length: {worker.MAX_BODY_BYTES + 1}") == 413
    assert status("Content-Length: 1000000000") == 413
    assert status("Transfer-Encoding: chunked") == 411
    # The largest valid request still fits.
    body = json.dumps({"code": "#" + "\U0001f600" * (schemas.MAX_CODE_CHARS - 1)})
    assert len(body) <= worker.MAX_BODY_BYTES
    response = httpx.post(
        f"{url}/execute", content=body, headers={"Content-Type": "application/json"},
        timeout=20, trust_env=False,
    )
    assert (response.status_code, response.json()["exit_code"]) == (200, 0)


@needs_docker
def test_image_never_opts_out():
    image = get_settings().sandbox_docker_image
    config = json.loads(
        subprocess.run(
            ["docker", "image", "inspect", "--format", "{{json .Config}}", image],
            check=True, capture_output=True, text=True,
        ).stdout
    )
    assert config["Cmd"] == ["python3", "worker.py"] and not config.get("Entrypoint")
    assert f"{worker.IMAGE_ENV}=1" in config["Env"]
    for opt_out in (worker.ALLOW_LOCAL_ENV, worker.ALLOW_EGRESS_ENV):
        assert opt_out not in json.dumps(config)
        assert opt_out not in (SANDBOX_DIR / "Dockerfile").read_text()


async def gate(client, headers=(), kind="http"):
    """Runs one request through the app. Returns the status, or the message type."""
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": kind, "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
        "scheme": "http", "path": "/health", "raw_path": b"/health", "query_string": b"",
        "root_path": "", "headers": list(headers), "client": client,
        "server": ("192.0.2.1", 8080),
    }  # fmt: skip
    await worker.app(scope, receive, send)
    return sent[0].get("status", sent[0]["type"])


def own_address():
    """A non-loopback address of this machine. No packet is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("203.0.113.1", 9))
        except OSError:
            pytest.skip("no non-loopback address")
        return probe.getsockname()[0]


@pytest.mark.parametrize("value", [None, "", "0", "true", "yes", " 1"])
async def test_local_requests_are_refused_by_default(monkeypatch, value):
    monkeypatch.delenv(worker.ALLOW_LOCAL_ENV, raising=False)
    if value is not None:
        monkeypatch.setenv(worker.ALLOW_LOCAL_ENV, value)
    assert await gate(("127.0.0.1", 5000)) == 403


@pytest.mark.parametrize(
    "client",
    [
        None,
        ("127.0.0.1", 1),
        ("127.255.0.9", 1),
        ("::1", 1),
        ("::ffff:127.0.0.1", 1),
        ("0.0.0.0", 1),
        ("::", 1),
        ("224.0.0.1", 1),
        ("fe80::1%nosuchlink", 1),
        ("testclient", 1),
        ("", 1),
        ("127.0.0.1",),
    ],
)
async def test_local_or_unclear_peers_are_refused(monkeypatch, client):
    monkeypatch.delenv(worker.ALLOW_LOCAL_ENV, raising=False)
    assert await gate(client) == 403


async def test_own_address_is_refused_and_others_pass(monkeypatch):
    monkeypatch.delenv(worker.ALLOW_LOCAL_ENV, raising=False)
    own = own_address()
    assert await gate((own, 1)) == 403
    assert await gate((f"::ffff:{own}", 1)) == 403
    # Wherever the front end connects from, if it is not our address.
    for outside in ("203.0.113.9", "169.254.1.1"):
        assert await gate((outside, 1)) == 200
    assert await gate(("203.0.113.9", 1), kind="websocket") == "websocket.close"


@pytest.mark.parametrize("failure", [errno.EACCES, errno.EAFNOSUPPORT, errno.EINVAL, None])
async def test_peer_check_fails_closed(monkeypatch, failure):
    """Any answer from the kernel other than "not our address" refuses."""
    monkeypatch.delenv(worker.ALLOW_LOCAL_ENV, raising=False)

    def broken(*args):
        raise OSError(failure, "probe failed")

    monkeypatch.setattr(worker.socket, "socket", broken)
    assert await gate(("203.0.113.9", 1)) == 403


async def test_serve_turns_proxy_headers_off(monkeypatch):
    calls = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: calls.append(kwargs))
    worker.serve()
    assert calls[0]["proxy_headers"] is False and calls[0]["host"] == "0.0.0.0"


@needs_docker
async def test_docker_proxy_settings_do_not_reach_the_code(containers, monkeypatch, tmp_path):
    proxy = "http://user:CANARY@proxy.invalid:3128"
    keys = ("httpProxy", "httpsProxy", "ftpProxy", "noProxy", "allProxy")
    config = {"proxies": {"default": dict.fromkeys(keys, proxy)}}
    (tmp_path / "config.json").write_text(json.dumps(config))
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    result = await docker_run(
        "import os; print({k: v for k, v in os.environ.items() if 'proxy' in k.lower()})"
    )
    assert result.exit_code == 0, result.stderr
    assert "CANARY" not in result.stdout
    names = [f"{kind}_proxy" for kind in ("http", "https", "ftp", "no", "all")]
    expected = dict.fromkeys(names + [name.upper() for name in names], "")
    assert ast.literal_eval(result.stdout) == expected


def test_stale_pattern_matches_only_provider_names():
    match = docker_provider.STALE_NAME.fullmatch
    assert match(f"agentguard-{uuid4().hex}")
    for other in (
        "agentguard-sandbox",
        "agentguard-test-worker-0a1b2c3d",
        f"agentguard-{uuid4().hex}-db",
        f"my-agentguard-{uuid4().hex}",
        "n8n",
    ):
        assert not match(other)


@needs_docker
async def test_stale_containers_are_removed_once(monkeypatch):
    image = get_settings().sandbox_docker_image
    created, exited, running_name, later = (f"agentguard-{uuid4().hex}" for _ in range(4))
    other = f"agentguard-test-keep-{uuid4().hex[:8]}"
    mine = [created, exited, running_name, later, other]

    def docker(*args):
        subprocess.run(["docker", *args], check=True, capture_output=True)

    def existing():
        listed = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}"],
            check=True, capture_output=True, text=True,
        ).stdout.split()
        return set(listed) & set(mine)

    # Limited to this test's containers, so nothing else on the host is touched.
    pattern = re.compile("|".join([created, exited, running_name, later]))
    monkeypatch.setattr(docker_provider, "STALE_NAME", pattern)
    try:
        docker("create", "--name", created, image, "true")
        docker("create", "--name", other, image, "true")
        docker("run", "--name", exited, "--network", "none", image, "true")
        docker("run", "-d", "--name", running_name, "--network", "none", image, "sleep", "30")
        before = existing()

        monkeypatch.setattr(docker_provider, "_swept", False)
        await DockerSandboxProvider().health_check()
        assert existing() == before  # too young

        monkeypatch.setattr(docker_provider, "STALE_AFTER_SEC", 0)
        monkeypatch.setattr(docker_provider, "_swept", False)
        assert (await docker_run("print(1)")).stdout == "1\n"
        assert existing() == {running_name, other}

        docker("create", "--name", later, image, "true")
        await docker_run("print(1)")
        assert later in existing()  # once per process
    finally:
        subprocess.run(["docker", "rm", "-f", *mine], capture_output=True)


async def test_stale_sweep_retries_after_docker_failed(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(docker_provider, "_swept", False)
    await docker_provider._remove_stale_containers(get_settings())
    assert docker_provider._swept is False


async def test_docker_parallel_runs_are_limited(monkeypatch):
    active, peak = 0, 0
    full, release = asyncio.Event(), asyncio.Event()

    async def fake_run(self, request, settings):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        if active >= limit:
            full.set()
        try:
            await release.wait()
        finally:
            active -= 1
        return request.code

    monkeypatch.setattr(DockerSandboxProvider, "_run", fake_run)
    limit = docker_provider.MAX_PARALLEL_RUNS
    tasks = [asyncio.create_task(docker_run(str(i))) for i in range(limit * 3)]
    try:
        # Settings are read in a thread first, so tasks get here in any order.
        async with asyncio.timeout(30):
            await full.wait()
        tasks[-1].cancel()  # while waiting for a slot
        tasks[0].cancel()  # while holding one
    finally:
        release.set()
        results = await asyncio.gather(*tasks, return_exceptions=True)
    assert peak == limit
    assert results[1:-1] == [str(i) for i in range(1, limit * 3 - 1)]
    assert await docker_run("after") == "after"  # no slot was lost


# --- #37 sandbox hardening ---

# AC1 and AC2: decision logic, against a fake docker client.

ROOTLESS_INFO = {
    "SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"],
    "CgroupDriver": "systemd",
    "MemoryLimit": True,
    "SwapLimit": True,
    "CpuCfsQuota": True,
    "PidsLimit": True,
    "DefaultRuntime": "runc",
    "Runtimes": {"runc": {}, "runsc": {}},
}
ROOTFUL_INFO = ROOTLESS_INFO | {"SecurityOptions": ["name=apparmor"]}

FAKE_DOCKER = """#!{python}
import json, pathlib, sys, time
base = pathlib.Path({base!r})
args = sys.argv[1:]
with (base / "calls").open("a") as calls:
    calls.write(json.dumps(args) + "\\n")
if args[0] == "--host":
    args = args[2:]
if args[0] == "info":
    if (base / "info_hangs").exists():
        time.sleep(30)
    print((base / "info").read_text())
    sys.exit(int((base / "info_exit").read_text()))
if args[0] == "ps":
    print("agentguard-" + "0" * 32)
if args[0] == "inspect":
    created = base / "created"
    when = created.read_text() if created.exists() else "2000-01-01T00:00:00+00:00"
    print("/agentguard-" + "0" * 32 + " " + when)
if args[0] == "run":
    sys.stdin.read()
    if (base / "no_marker").exists():
        print("docker: failed to start", file=sys.stderr)
        sys.exit(127)
    print(args[-1], file=sys.stderr)
    print("ran")
"""


class FakeDocker:
    def __init__(self, base):
        self.base = base
        script = base / "docker"
        script.write_text(FAKE_DOCKER.format(python=sys.executable, base=str(base)))
        script.chmod(0o755)
        self.info(ROOTLESS_INFO)

    def info(self, value, exit_code=0):
        text = value if isinstance(value, str) else json.dumps(value)
        (self.base / "info").write_text(text)
        (self.base / "info_exit").write_text(str(exit_code))

    def calls(self, command=None):
        log = self.base / "calls"
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        if command is None:
            return calls
        return [c for c in calls if (c[2] if c[0] == "--host" else c[0]) == command]


@pytest.fixture
def fake_docker(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    for name in ("DOCKER_HOST", "DOCKER_RUNTIME", "REQUIRE_ROOTLESS", "RUNTIME_LIMITS_VERIFIED"):
        monkeypatch.delenv(f"SANDBOX_{name}", raising=False)
    return FakeDocker(tmp_path)


async def _assert_refused(fake_docker, detail):
    result = await docker_run("print(1)")
    assert (result.exit_code, result.timed_out, result.stdout) == (125, False, "")
    assert detail in result.stderr
    assert fake_docker.calls("run") == []
    assert await DockerSandboxProvider().health_check() is False


async def test_rootless_requirement_accepts_a_limited_rootless_daemon(fake_docker, monkeypatch):
    monkeypatch.setenv("SANDBOX_REQUIRE_ROOTLESS", "1")
    result = await docker_run("print(1)")
    assert (result.exit_code, result.stdout) == (0, "ran\n")
    assert await DockerSandboxProvider().health_check() is True
    await docker_run("print(1)")
    assert len(fake_docker.calls("info")) == 3  # checked every time


@pytest.mark.parametrize(
    "info,exit_code,detail",
    [
        (ROOTFUL_INFO, 0, "not rootless"),
        (ROOTLESS_INFO | {"SecurityOptions": None}, 0, "not rootless"),
        (ROOTLESS_INFO | {"CgroupDriver": "none"}, 0, "cgroup driver"),
        (ROOTLESS_INFO | {"MemoryLimit": False}, 0, "MemoryLimit"),
        (ROOTLESS_INFO | {"SwapLimit": False}, 0, "SwapLimit"),
        (ROOTLESS_INFO | {"CpuCfsQuota": False}, 0, "CpuCfsQuota"),
        (ROOTLESS_INFO | {"PidsLimit": False}, 0, "PidsLimit"),
        (ROOTLESS_INFO, 1, "did not answer"),
        ("not json", 0, "did not answer"),
        ("[]", 0, "did not answer"),
        (ROOTLESS_INFO | {"DefaultRuntime": "runsc"}, 0, "not runc"),
        ({k: v for k, v in ROOTLESS_INFO.items() if k != "DefaultRuntime"}, 0, "not runc"),
    ],
)
async def test_rootless_requirement_refuses(fake_docker, monkeypatch, info, exit_code, detail):
    monkeypatch.setenv("SANDBOX_REQUIRE_ROOTLESS", "1")
    fake_docker.info(info, exit_code)
    await _assert_refused(fake_docker, detail)


async def test_rootless_requirement_refuses_a_silent_daemon(fake_docker, monkeypatch):
    monkeypatch.setenv("SANDBOX_REQUIRE_ROOTLESS", "1")
    monkeypatch.setattr(docker_provider, "DOCKER_COMMAND_TIMEOUT_SEC", 0.3)
    (fake_docker.base / "info_hangs").touch()
    await _assert_refused(fake_docker, "did not answer")


async def test_rootless_requirement_and_other_runtimes(fake_docker, monkeypatch):
    monkeypatch.setenv("SANDBOX_REQUIRE_ROOTLESS", "1")
    monkeypatch.setenv("SANDBOX_DOCKER_RUNTIME", "runsc")
    await _assert_refused(fake_docker, "SANDBOX_RUNTIME_LIMITS_VERIFIED")
    monkeypatch.setenv("SANDBOX_RUNTIME_LIMITS_VERIFIED", "1")
    assert (await docker_run("print(1)")).exit_code == 0
    # The setting vouches for the runtime only.
    fake_docker.info(ROOTFUL_INFO)
    assert "not rootless" in (await docker_run("print(1)")).stderr
    # An explicit runc is what counts, whatever the daemon's default is.
    monkeypatch.setenv("SANDBOX_RUNTIME_LIMITS_VERIFIED", "0")
    monkeypatch.setenv("SANDBOX_DOCKER_RUNTIME", "runc")
    fake_docker.info(ROOTLESS_INFO | {"DefaultRuntime": "runsc"})
    assert (await docker_run("print(1)")).exit_code == 0


async def test_every_docker_command_uses_the_configured_host(fake_docker, monkeypatch):
    monkeypatch.setenv("SANDBOX_DOCKER_HOST", "unix:///run/agentguard/docker.sock")
    monkeypatch.setenv("SANDBOX_REQUIRE_ROOTLESS", "1")
    monkeypatch.setattr(docker_provider, "_swept", False)
    assert (await docker_run("print(1)")).exit_code == 0
    assert await DockerSandboxProvider().health_check() is True
    (fake_docker.base / "no_marker").touch()
    assert (await docker_run("print(1)")).exit_code == 125
    calls = fake_docker.calls()
    assert {c[2] for c in calls} == {"ps", "inspect", "rm", "info", "run", "image"}
    assert all(c[:2] == ["--host", "unix:///run/agentguard/docker.sock"] for c in calls)


async def test_rootful_daemon_is_warned_about_once_on_first_use(fake_docker, monkeypatch, caplog):
    monkeypatch.setattr(docker_provider, "_warned_rootful", False)
    fake_docker.info("", 1)
    await docker_run("print(1)")  # no answer: try again next time
    assert "not rootless" not in caplog.text
    fake_docker.info(ROOTFUL_INFO)
    for _ in range(2):  # execution alone is enough: no health check needed
        assert (await docker_run("print(1)")).exit_code == 0
    await DockerSandboxProvider().health_check()
    assert caplog.text.count("the Docker daemon is not rootless") == 1


async def test_a_rootless_daemon_is_not_warned_about(fake_docker, monkeypatch, caplog):
    monkeypatch.setattr(docker_provider, "_warned_rootful", False)
    await docker_run("print(1)")
    assert "not rootless" not in caplog.text


@needs_docker
async def test_rootless_requirement_refuses_this_rootful_daemon(monkeypatch, containers):
    info = subprocess.run(
        ["docker", "info", "--format", "{{json .SecurityOptions}}"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    if "name=rootless" in info:
        pytest.skip("the daemon under test is rootless")
    monkeypatch.setenv("SANDBOX_REQUIRE_ROOTLESS", "1")
    result = await docker_run("print(1)")
    assert (result.exit_code, result.stdout) == (125, "")
    assert "not rootless" in result.stderr
    assert await DockerSandboxProvider().health_check() is False


async def test_stale_creation_time_may_contain_a_space(fake_docker, monkeypatch):
    (fake_docker.base / "created").write_text("2000-01-01 00:00:00+00:00")
    monkeypatch.setattr(docker_provider, "_swept", False)
    await docker_provider._remove_stale_containers(get_settings())
    assert ["rm", "agentguard-" + "0" * 32] in fake_docker.calls("rm")


async def test_runtime_flag_only_when_configured(fake_docker, monkeypatch):
    await docker_run("print(1)")
    assert "--runtime" not in fake_docker.calls("run")[-1]
    monkeypatch.setenv("SANDBOX_DOCKER_RUNTIME", "runsc")
    await docker_run("print(1)")
    run = fake_docker.calls("run")[-1]
    assert run[run.index("--runtime") + 1] == "runsc"
    assert run.index("--runtime") < run.index(get_settings().sandbox_docker_image)


async def test_health_requires_the_configured_runtime(fake_docker, monkeypatch):
    monkeypatch.setenv("SANDBOX_DOCKER_RUNTIME", "runsc")
    assert await DockerSandboxProvider().health_check() is True
    fake_docker.info(ROOTLESS_INFO | {"Runtimes": {"runc": {}}})
    assert await DockerSandboxProvider().health_check() is False


@pytest.mark.parametrize(
    "name,value",
    [
        *(("SANDBOX_DOCKER_RUNTIME", v) for v in ("--privileged", "-x", "a b", "a/b", ".x")),
        *(
            ("SANDBOX_DOCKER_HOST", v)
            for v in (
                "tcp://10.0.0.1:2375",
                "ssh://user@host",
                "unix://relative",
                "/var/run/docker.sock",
                "unix:///a b",
            )
        ),
        ("SANDBOX_REQUIRE_ROOTLESS", "true"),
        ("SANDBOX_RUNTIME_LIMITS_VERIFIED", "2"),
    ],
)
def test_invalid_sandbox_settings_are_refused(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match=name) as error:
        get_settings()
    if name == "SANDBOX_DOCKER_HOST":
        assert value not in str(error.value)


def test_sandbox_settings_default_off(monkeypatch):
    for name in ("DOCKER_HOST", "DOCKER_RUNTIME", "REQUIRE_ROOTLESS", "RUNTIME_LIMITS_VERIFIED"):
        monkeypatch.delenv(f"SANDBOX_{name}", raising=False)
    settings = get_settings()
    assert (settings.sandbox_docker_host, settings.sandbox_docker_runtime) == ("", "")
    assert settings.sandbox_require_rootless is False
    assert settings.sandbox_runtime_limits_verified is False


# AC2: start detection.


def marked(*chunks, marker="MARK"):
    capture = docker_provider._Capture()
    stream = docker_provider._MarkedStream(marker, capture)
    for chunk in chunks:
        stream.add(chunk)
    return stream.started, capture.text(), capture.truncated, bytes(stream.prefix)


def test_marker_stream():
    assert marked(b"warning\nMA", b"RK", b"\nout", b"put") == (True, "output", False, b"warning\n")
    assert marked(b"docker: no\n") == (False, "", False, b"docker: no\n")
    limit = docker_provider.START_PREFIX_BYTES
    size = schemas.MAX_OUTPUT_CHARS
    assert marked(b"w" * (limit - 5) + b"MARK\nx")[:2] == (True, "x")
    for chunks in ((b"w" * limit + b"MARK\nx",), (b"w" * limit, b"MARK\nx")):
        started, text, _, prefix = marked(*chunks)
        assert (started, text, len(prefix)) == (False, "", limit)
    assert marked(b"MARK\n" + b"e" * size)[1:3] == ("e" * size, False)
    assert marked(b"MARK\n", b"e" * size, b"e")[1:3] == ("e" * size, True)


async def test_start_failure_of_the_client_is_unavailable(fake_docker):
    (fake_docker.base / "no_marker").touch()
    result = await docker_run("print(1)")
    assert (result.exit_code, result.timed_out) == (125, False)
    assert "docker: failed to start" in result.stderr
    name = fake_docker.calls("run")[0][3]
    assert ["rm", "-f", name] in fake_docker.calls("rm")


@needs_docker
async def test_container_that_fails_to_start_is_unavailable(containers, monkeypatch):
    """Docker exits 127 here, which must not pass for the code's own exit status."""
    monkeypatch.setattr(docker_provider, "START_COMMAND", ("/agentguard-nonexistent",))
    result = await docker_run("print(1)")
    assert (result.exit_code, result.timed_out, result.stdout) == (125, False, "")
    assert result.stderr.startswith("Docker sandbox unavailable")
    assert "agentguard-nonexistent" in result.stderr


@needs_docker
async def test_container_without_the_interpreter_is_unavailable(containers, monkeypatch):
    """The container and `timeout` start, python3 does not: not the code's result."""
    flags = (*docker_provider.ISOLATION_FLAGS, "--env", "PATH=/usr/bin:/bin")
    monkeypatch.setattr(docker_provider, "ISOLATION_FLAGS", flags)
    result = await docker_run("print(1)")
    assert (result.exit_code, result.timed_out, result.stdout) == (125, False, "")
    assert result.stderr.startswith("Docker sandbox unavailable")
    assert "python3" in result.stderr


@needs_docker
async def test_code_runs_as_a_script_from_standard_input(containers):
    result = await docker_run("import sys; print(__name__, sys.argv); raise KeyError('mine')")
    assert (result.exit_code, result.stdout) == (1, "__main__ ['-']\n"), result.stderr
    assert result.stderr.splitlines() == [
        "Traceback (most recent call last):",
        '  File "<stdin>", line 1, in <module>',
        "KeyError: 'mine'",
    ]


# What code can observe of the interpreter that runs it.
INTERPRETER = """
import os, sys
import fastapi  # from the site packages
print(__name__, sys.argv, sys.orig_argv, sys.executable)
print(sys.flags)
print(sys.path)
print(sorted(item for item in os.environ.items() if item[0] != 'HOSTNAME'))
print('site' in sys.modules, type(exit).__name__, type(help).__name__, sys.stdout.encoding)
"""


@needs_docker
async def test_code_sees_the_same_interpreter_as_a_direct_start(containers):
    """The start script runs without site packages; that must not reach the code."""
    name = f"agentguard-test-direct-{os.urandom(4).hex()}"
    try:
        direct = subprocess.run(
            ["docker", "run", "--rm", "--name", name, *docker_provider.ISOLATION_FLAGS,
             *docker_provider.BLANK_PROXY_FLAGS, "-i", get_settings().sandbox_docker_image,
             "timeout", "--signal=KILL", "10", "python3", "-I", "-u", "-"],
            input=INTERPRETER, capture_output=True, text=True, check=True, timeout=30,
        )  # fmt: skip
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    result = await docker_run(INTERPRETER)
    assert (result.exit_code, result.stdout) == (0, direct.stdout), result.stderr
    assert "no_site=0" in result.stdout and "True Quitter _Helper" in result.stdout


@needs_docker
async def test_unregistered_runtime_is_unavailable(containers, monkeypatch):
    monkeypatch.setenv("SANDBOX_DOCKER_RUNTIME", "agentguard-nosuch")
    result = await docker_run("print(1)")
    assert (result.exit_code, result.stdout) == (125, "")
    assert "agentguard-nosuch" in result.stderr
    assert await DockerSandboxProvider().health_check() is False


@needs_docker
async def test_explicit_runc_runs(containers, monkeypatch):
    monkeypatch.setenv("SANDBOX_DOCKER_RUNTIME", "runc")
    assert (await docker_run("print(1)")).stdout == "1\n"
    assert await DockerSandboxProvider().health_check() is True


@needs_docker
async def test_stderr_is_the_codes_own_up_to_the_full_limit(containers):
    code = "import sys; sys.stderr.write('e' * {})"
    result = await docker_run("import sys; sys.stderr.write('only this')")
    assert result.stderr == "only this"
    for size, truncated in ((schemas.MAX_OUTPUT_CHARS, False), (schemas.MAX_OUTPUT_CHARS + 1, True)):
        result = await docker_run(code.format(size))
        assert (len(result.stderr), result.truncated) == (schemas.MAX_OUTPUT_CHARS, truncated)
        assert set(result.stderr) == {"e"}


@needs_docker
@pytest.mark.skipif(
    os.environ.get("AGENTGUARD_TEST_SANDBOX_DOCKER_RUNTIME") != "runsc",
    reason="runsc not selected with AGENTGUARD_TEST_SANDBOX_DOCKER_RUNTIME",
)
async def test_the_guest_is_gvisor(containers):
    code = """
import ctypes
buffer = ctypes.create_string_buffer(65536)
ctypes.CDLL(None).syscall(103, 3, buffer, 65536)
print(b'gVisor' in buffer.raw)
"""
    assert (await docker_run(code)).stdout == "True\n"


# AC3: the base image.

NETWORK_FAILURES = (
    "dial tcp", "no such host", "i/o timeout", "tls handshake timeout", "network is unreachable",
    "connection refused", "connection reset", "toomanyrequests", "429 too many requests",
    "502 bad gateway", "503 service unavailable", "temporary failure in name resolution",
)  # fmt: skip


def _network_failure(build_output):
    return any(sign in build_output.lower() for sign in NETWORK_FAILURES)


def _pinned_bases():
    lines = (SANDBOX_DIR / "Dockerfile").read_text().splitlines()
    return [line.split()[1] for line in lines if line.upper().startswith("FROM ")]


def test_base_image_is_pinned_by_digest():
    bases = _pinned_bases()
    assert bases
    for base in bases:
        assert re.fullmatch(r"python:3\.11-slim@sha256:[0-9a-f]{64}", base)


def test_only_network_failures_may_skip_the_base_check():
    assert _network_failure("failed to do request: dial tcp: lookup x: no such host")
    assert _network_failure("429 Too Many Requests - toomanyrequests")
    assert not _network_failure("failed to resolve source metadata: python@sha256:00: not found")
    assert not _network_failure("dockerfile parse error on line 1")


def _layers(image):
    output = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .RootFS.Layers}}", image],
        check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    return json.loads(output)


@needs_docker
def test_image_starts_from_the_pinned_base():
    """May use the network: it builds a one-line image from the pinned reference."""
    tag = f"agentguard-base-check-{os.urandom(4).hex()}"
    build = subprocess.run(
        ["docker", "build", "-t", tag, "-"],
        input=f"FROM {_pinned_bases()[0]}\n", capture_output=True, text=True, timeout=300,
    )  # fmt: skip
    if build.returncode != 0:
        if _network_failure(build.stderr):
            pytest.skip(f"the registry cannot supply the pinned base: {build.stderr[-300:]}")
        pytest.fail(build.stderr[-2000:])
    try:
        base = _layers(tag)
        assert _layers(get_settings().sandbox_docker_image)[: len(base)] == base
    finally:
        subprocess.run(["docker", "image", "rm", tag], check=True, capture_output=True)


@needs_docker
def test_image_is_current():
    """A stale image must fail, not pass the tests of an older worker."""
    done = subprocess.run(
        ["docker", "run", "--rm", "--pull", "never", "--network", "none",
         "--name", f"agentguard-test-cat-{os.urandom(4).hex()}",
         get_settings().sandbox_docker_image, "cat", "/app/worker.py"],
        check=True, capture_output=True,
    )  # fmt: skip
    assert done.stdout == (SANDBOX_DIR / "worker.py").read_bytes(), "rebuild the sandbox image"


# AC4: modes and startup.


@pytest.fixture
def worker_env(monkeypatch):
    for name in (worker.IMAGE_ENV, worker.ALLOW_LOCAL_ENV, worker.ALLOW_EGRESS_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(worker, "_architecture", lambda: "x86_64")
    return monkeypatch


def test_image_mode_has_every_protection(worker_env):
    worker_env.setenv(worker.IMAGE_ENV, "1")
    worker_env.setattr(worker.os, "getuid", lambda: worker.IMAGE_UID)
    mode = worker._select_mode()
    assert (mode.image, mode.filtered, mode.rules) == (True, True, worker.SYSCALL_RULES)


@pytest.mark.parametrize("uid,arch", [(0, "x86_64"), (1000, "x86_64"), (65534, "aarch64")])
def test_image_refuses_to_start_without_its_protections(worker_env, uid, arch):
    worker_env.setenv(worker.IMAGE_ENV, "1")
    worker_env.setattr(worker.os, "getuid", lambda: uid)
    worker_env.setattr(worker, "_architecture", lambda: arch)
    with pytest.raises(RuntimeError, match="worker image"):
        worker._select_mode()


def test_unmarked_worker_warns_and_never_purges(worker_env, caplog):
    worker_env.setattr(worker.os, "getuid", lambda: worker.IMAGE_UID)
    mode = worker._select_mode()
    assert (mode.image, mode.filtered) == (False, True)
    assert worker.IMAGE_ENV in caplog.text
    purged = []
    worker_env.setattr(worker, "_purge", lambda *args: purged.append(args))
    worker_env.setattr(worker, "_mode", mode)
    worker._clean(None)
    assert purged == []
    worker_env.setattr(worker, "_architecture", lambda: "aarch64")
    assert worker._select_mode().filtered is False
    assert any(r.levelno == logging.ERROR and "NOT restricted" in r.message for r in caplog.records)


@pytest.mark.parametrize("name", [worker.ALLOW_LOCAL_ENV, worker.ALLOW_EGRESS_ENV])
@pytest.mark.parametrize("value", ["1", "0"])
def test_each_opt_out_is_logged_as_an_error(worker_env, caplog, name, value):
    worker_env.setenv(name, value)
    mode = worker._select_mode()
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and name in errors[0]
    dropped = set(worker.SYSCALL_RULES) - set(mode.rules)
    expected = {"socket", "socketpair", "io_uring_setup"}
    assert dropped == (expected if (name, value) == (worker.ALLOW_EGRESS_ENV, "1") else set())


def test_the_filter_has_the_planned_rules():
    assert set(worker.SYSCALL_RULES) == {
        "prlimit64", "sched_setaffinity", "sched_setscheduler", "sched_setparam",
        "sched_setattr", "setpriority", "ioprio_set", "socket", "socketpair", "io_uring_setup",
        "shmget", "semget", "msgget", "mq_open", "add_key", "request_key", "keyctl", "bpf",
    }  # fmt: skip


def full_mode():
    return worker._Mode(False, True, dict(worker.SYSCALL_RULES))


@needs_x86
def test_self_test_passes():
    worker._self_test(full_mode())


@needs_x86
@pytest.mark.parametrize("name", sorted(worker.SYSCALL_RULES))
def test_self_test_notices_each_missing_rule(monkeypatch, name):
    code, stdout = worker._probe(worker._Mode(False, True, {}), worker.SELF_TEST_PROBE)
    assert code == 0
    unfiltered = json.loads(stdout)["probes"][name]
    if all(result == errno.EPERM for result in unfiltered):
        pytest.skip(f"this kernel refuses {name} itself, so the self-test cannot tell")
    real = worker.build_filter
    monkeypatch.setattr(
        worker, "build_filter", lambda rules: real({k: v for k, v in rules.items() if k != name})
    )
    with pytest.raises(RuntimeError, match=name):
        worker._self_test(full_mode())


@needs_x86
@pytest.mark.parametrize(
    "attribute,value,message",
    [
        ("_SECCOMP_EPERM", 0x00050000 | errno.EACCES, "is not refused"),
        ("_SECCOMP_KILL_PROCESS", worker._SECCOMP_ALLOW, "x32 call was not killed"),
        ("build_filter", lambda rules: b"", "is not refused"),
        ("INT80_PROBE", "print('ready')", "32-bit call was not killed"),
        ("SELF_TEST_PROBE", "raise SystemExit(3)", "exited with 3"),
        ("LAUNCHER", "import sys; sys.exit(0)", "did not become ready"),
    ],
)
def test_self_test_refuses_any_other_result(monkeypatch, attribute, value, message):
    monkeypatch.setattr(worker, attribute, value)
    with pytest.raises(RuntimeError, match=message):
        worker._self_test(full_mode())


@needs_x86
def test_self_test_accepts_a_missing_32_bit_entry_and_says_so(monkeypatch, caplog):
    fault = "import ctypes; print('ready', flush=True); ctypes.string_at(0)"
    monkeypatch.setattr(worker, "INT80_PROBE", fault)
    worker._self_test(full_mode())
    assert "int 0x80 faults here" in caplog.text


def test_worker_with_a_broken_filter_does_not_start():
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    done = subprocess.run(
        [sys.executable, "-c",
         "import worker; real = worker.build_filter\n"
         "worker.build_filter = lambda r: real({k: v for k, v in r.items() if k != 'socket'})\n"
         "worker.serve('127.0.0.1')"],
        cwd=SANDBOX_DIR, env={**os.environ, "PORT": "0", "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert done.returncode != 0
    assert "self-test: socket is not refused" in done.stderr


@pytest.mark.parametrize(
    "sent,close,ready",
    [
        (b"R", True, True),
        (b"", True, False),
        (b"F", True, False),
        (b"RF", True, False),
        (b"RR", True, False),
        (b"R", False, False),  # no end of file before the deadline
        (b"", False, False),
    ],
)
def test_only_exact_readiness_counts(monkeypatch, sent, close, ready):
    monkeypatch.setattr(worker, "LAUNCH_DEADLINE_SEC", 0.2)
    read, write = os.pipe()
    os.write(write, sent)
    if close:
        os.close(write)
    assert worker._wait_ready(read) is ready
    if not close:
        os.close(write)


# Applied after startup, so only the run is affected.
AFTER_STARTUP = """
real_startup = worker._startup
def startup():
    real_startup()
    {change}
worker._startup = startup
"""


@pytest.mark.parametrize(
    "change",
    [
        "worker.CODE_ARGV = ['/agentguard-nonexistent']",  # execve fails
        "worker.build_filter = lambda rules: b'\\\\0' * 8",  # the filter is refused
        "worker.LAUNCHER = 'raise SystemExit(0)'",  # no readiness at all
        "worker.LAUNCHER = 'import sys; print(\"launcher says\")'",
    ],
)
def test_launcher_failure_is_an_error_and_stops_the_worker(tmp_path, change):
    ran = tmp_path / "ran"
    with host_worker(AFTER_STARTUP.format(change=change)) as (url, process):
        response = httpx.post(
            f"{url}/execute", json={"code": f"open({str(ran)!r}, 'w')"}, trust_env=False, timeout=20
        )
        assert (response.status_code, response.text) == (500, "the sandbox could not start")
        assert process.wait(timeout=10) == 1
    assert not ran.exists()


def test_lock_stays_held_after_a_launch_failure(monkeypatch):
    def failed(request):
        raise worker._LaunchFailed

    monkeypatch.setattr(worker, "_run", failed)
    monkeypatch.setattr(worker, "_run_lock", threading.Lock())
    response = worker.execute(worker.ExecuteRequest(code=""))
    assert response.status_code == 500 and response.background.func is worker._stop
    assert worker._run_lock.locked()  # until the process ends
    with pytest.raises(HTTPException) as refused:
        worker.execute(worker.ExecuteRequest(code=""))
    assert refused.value.status_code == 429


@pytest.mark.parametrize(
    "change",
    [
        "worker._kill_leftovers = lambda: 1 / 0",
        "worker._thread_state = lambda tid: 1 / 0",
    ],
)
def test_worker_stops_when_ending_a_run_fails(change):
    with host_worker(AFTER_STARTUP.format(change=change)) as (url, process):
        with pytest.raises(httpx.HTTPError):
            post(url, "print(1)")
        assert process.wait(timeout=10) == 1


class Unexpected(BaseException):
    pass


def raise_unexpected(*args):
    raise Unexpected


@pytest.mark.parametrize("error", [RuntimeError, Unexpected])
def test_any_failure_of_the_state_check_stops_the_worker(monkeypatch, error):
    stopped = []
    monkeypatch.setattr(worker, "_stop", lambda: stopped.append(True))

    def failing(tid):
        raise error

    monkeypatch.setattr(worker, "_thread_state", failing)
    worker._check_state()
    assert stopped


@pytest.mark.parametrize("image", [True, False])
def test_any_failure_of_the_image_cleanup_stops_the_worker(monkeypatch, tmp_path, image):
    stopped = []
    monkeypatch.setattr(worker, "_stop", lambda: stopped.append(True))
    monkeypatch.setattr(worker, "_mode", worker._Mode(image, True, {}))
    monkeypatch.setattr(worker, "_remove_entry", raise_unexpected)
    monkeypatch.setattr(worker, "PURGE_ROOTS", ())
    if image:
        worker._clean(str(tmp_path / "run"))
    else:
        with pytest.raises(Unexpected):
            worker._clean(str(tmp_path / "run"))
    assert bool(stopped) is image


@pytest.mark.parametrize("attribute", ["nice", "io priority", "scheduling parameter"])
def test_state_check_covers_every_thread(monkeypatch, attribute):
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    stopped = []
    monkeypatch.setattr(worker, "_stop", lambda: stopped.append(True))
    release = threading.Event()
    other = Thread(target=release.wait)
    other.start()
    try:
        tid = other.native_id
        expected = worker._thread_state(tid)
        # Every thread of this process counts as expected except the one changed.
        real = worker._thread_state
        monkeypatch.setattr(worker, "_baseline", expected)
        monkeypatch.setattr(
            worker, "_thread_state", lambda each: real(each) if each == tid else expected
        )
        worker._check_state()
        assert not stopped
        if attribute == "nice":
            os.setpriority(os.PRIO_PROCESS, tid, os.getpriority(os.PRIO_PROCESS, tid) + 1)
        elif attribute == "io priority":
            idle = ctypes.c_long(3 << 13)
            syscall = ctypes.CDLL(None).syscall
            assert syscall(ctypes.c_long(251), ctypes.c_long(1), ctypes.c_long(tid), idle) == 0
        else:  # a real-time priority needs privilege, so the answer is patched
            param = os.sched_getparam
            monkeypatch.setattr(
                os,
                "sched_getparam",
                lambda each: os.sched_param(1) if each == tid else param(each),
            )
        worker._check_state()
        assert stopped
    finally:
        release.set()
        other.join()


@pytest.mark.parametrize("timeout", [False, True])
def test_state_is_checked_after_the_processes_are_gone(tmp_path, timeout):
    log = tmp_path / "seen"
    patch = (
        "real_check = worker._check_state\n"
        "def check():\n"
        f"    open({str(log)!r}, 'a').write(f'{{len(worker._descendants())}}\\n')\n"
        "    real_check()\n"
        "worker._check_state = check"
    )
    code = (
        "import subprocess, sys\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
        " start_new_session=True)\n" + ("while True: pass" if timeout else "")
    )
    with host_worker(patch) as (url, _):
        assert post(url, code, timeout_sec=1)["timed_out"] is timeout
    assert log.read_text() == "0\n"


def test_unreadable_state_stops_the_worker(monkeypatch):
    stopped = []
    monkeypatch.setattr(worker, "_stop", lambda: stopped.append(True))

    def unreadable(tid):
        raise PermissionError

    monkeypatch.setattr(worker, "_thread_state", unreadable)
    worker._check_state()
    assert stopped

    def ended(tid):
        raise ProcessLookupError

    stopped.clear()
    monkeypatch.setattr(worker, "_thread_state", ended)
    worker._check_state()
    assert not stopped  # a thread that has ended is skipped


# AC4: removal.


def deep_tree(top, depth=3000):
    """Deeper than shutil.rmtree can handle, with locked directories on the way."""
    before = os.getcwd()
    os.chdir(top)
    try:
        for level in range(depth):
            os.mkdir("d")
            if level % 100 == 0:
                os.chmod(".", 0o700)
            os.chdir("d")
        open("leaf", "w").close()
    finally:
        os.chdir(before)


def remove(directory, name):
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        worker._remove_entry(parent, name, time.monotonic() + 10)
    finally:
        os.close(parent)


def test_remover_handles_hostile_trees(tmp_path):
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    (outside / "sub" / "file").write_text("keep")
    outside.chmod(0o750)
    top = tmp_path / "top"
    top.mkdir()
    deep_tree(top)
    (top / "locked" / "inner" / "x").mkdir(parents=True)
    (top / "dir-link").symlink_to(outside)
    (top / "file-link").symlink_to(outside / "sub" / "file")
    (top / "locked" / "inner" / "link").symlink_to(outside)
    for path in (top / "locked" / "inner" / "x", top / "locked" / "inner", top / "locked", top):
        path.chmod(0)
    open_before = len(os.listdir("/proc/self/fd"))
    remove(tmp_path, "top")
    assert sorted(os.listdir(tmp_path)) == ["outside"]
    assert (outside / "sub" / "file").read_text() == "keep"
    assert outside.stat().st_mode & 0o777 == 0o750
    assert len(os.listdir("/proc/self/fd")) == open_before


def test_remover_unlinks_a_directory_replaced_by_a_link(tmp_path):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "file").write_text("keep")
    (tmp_path / "run").symlink_to(tmp_path / "outside")
    remove(tmp_path, "run")
    assert os.listdir(tmp_path) == ["outside"]
    assert os.listdir(tmp_path / "outside") == ["file"]


def test_purge_removes_only_the_owners_entries_and_fails_if_any_remain(tmp_path, monkeypatch):
    (tmp_path / "mine").mkdir(mode=0o555)
    (tmp_path / "file").write_text("x")
    (tmp_path / "file").chmod(0o444)
    later = time.monotonic() + 10
    worker._purge((str(tmp_path),), os.getuid() + 1, later)
    assert sorted(os.listdir(tmp_path)) == ["file", "mine"]  # another user's, and fixed
    with pytest.raises(TimeoutError):
        worker._purge((str(tmp_path),), os.getuid(), time.monotonic() - 1)
    with monkeypatch.context() as patched:
        patched.setattr(worker, "_remove_entry", lambda *args: None)
        with pytest.raises(OSError, match="remain"):
            worker._purge((str(tmp_path),), os.getuid(), later)
    worker._purge((str(tmp_path / "missing"), str(tmp_path)), os.getuid(), later)
    assert os.listdir(tmp_path) == []


# Each entry: path, then a mode for a file ("f") or a directory ("d").
@pytest.fixture
def tree(tmp_path):
    if os.getuid() == 0:
        pytest.skip("root may write anywhere")
    made = []

    def build(*entries):
        for path, kind, mode in entries:
            target = tmp_path / path
            target.mkdir() if kind == "d" else target.write_text("x")
            made.append((target, mode))
        for target, mode in reversed(made):  # inner ones first
            target.chmod(mode)
        return str(tmp_path)

    yield build
    for target, _ in made:
        target.chmod(0o700)


@pytest.mark.parametrize(
    "entries",
    [
        [("file", "f", 0o444)],
        [("closed", "d", 0o555), ("closed/file", "f", 0o444), ("closed/inner", "d", 0o555)],
        # Cannot be entered, so what it holds cannot be reached.
        [("sealed", "d", 0o000), ("sealed/open", "d", 0o777)],
        [("write-only", "d", 0o222)],
    ],
)
def test_purge_keeps_others_entries_that_cannot_be_changed(tree, entries):
    root = tree(*entries)
    worker._purge((root,), os.getuid() + 1, time.monotonic() + 10)


@pytest.mark.parametrize(
    "entries,named",
    [
        ([("file", "f", 0o666)], "file"),
        ([("open", "d", 0o777)], "open"),
        ([("outer", "d", 0o555), ("outer/inner", "d", 0o777)], "outer/inner"),
        ([("outer", "d", 0o555), ("outer/file", "f", 0o666)], "outer/file"),
        ([("hidden", "d", 0o111)], "hidden"),  # can be entered but not listed
    ],
)
def test_purge_refuses_others_entries_that_could_carry_files_over(tree, entries, named):
    root = tree(*entries)
    with pytest.raises(OSError, match=named):
        worker._purge((root,), os.getuid() + 1, time.monotonic() + 10)


def test_purge_check_follows_no_link_and_refuses_owned_entries_inside(tree, tmp_path):
    root = tree(("closed", "d", 0o555), ("closed/mine", "f", 0o444), ("target", "f", 0o666))
    (tmp_path / "link").symlink_to("target")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        later = time.monotonic() + 10
        worker._refuse_writable(root, directory, ["link"], os.getuid() + 1, later)
        # Inside another user's directory the purge cannot remove the worker's entries.
        with pytest.raises(OSError, match="closed/mine"):
            worker._refuse_writable(root, directory, ["closed/mine"], os.getuid(), later)
        with pytest.raises(TimeoutError):
            worker._refuse_writable(root, directory, ["closed"], os.getuid() + 1, 0)
    finally:
        os.close(directory)


@needs_docker
def test_image_worker_stops_when_a_shared_place_appears():
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    for make in (
        "os.mkdir('/tmp/late'); os.chmod('/tmp/late', 0o1777)",
        "open('/dev/shm/late', 'w').close(); os.chmod('/dev/shm/late', 0o666)",
        # Nothing the worker can write: only that it was not there at startup.
        "open('/tmp/late', 'w').close()",
        # What code could do itself where the kernel allows such links.
        "os.link('/etc/passwd', '/tmp/SECRET-from-request-1')",
    ):
        # Another user's directory that the worker cannot change is accepted.
        with container_worker("--tmpfs", "/tmp/fixed:mode=755") as (url, name):
            for _ in range(2):
                assert post(url, "print(1)")["stdout"] == "1\n"
            subprocess.run(
                ["docker", "exec", "--user", "0", name, "python3", "-c", f"import os; {make}"],
                check=True, capture_output=True,
            )  # fmt: skip
            with pytest.raises(httpx.HTTPError):
                post(url, "print(1)")
            assert gone(name)


@needs_docker
def test_image_worker_does_not_restart_over_a_link_left_in_its_files():
    """A link that outlives the worker process must not pass as present from the start."""
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    name = f"agentguard-test-restart-{os.urandom(4).hex()}"

    def docker(*args):
        return subprocess.run(
            ["docker", *args], check=True, capture_output=True, text=True, timeout=30
        )

    try:
        # No --rm: the container's files survive the end of the worker.
        docker("run", "-d", "--pull", "never", "--network", "none", "--name", name,
               get_settings().sandbox_docker_image)  # fmt: skip
        time.sleep(2)
        assert running(name)
        docker("exec", "--user", "0", name, "python3", "-c",
               "import os; os.link('/etc/passwd', '/tmp/left\\nby-code')")  # fmt: skip
        docker("restart", "--time", "1", name)
        assert gone(name)
        logs = docker("logs", name)
        assert r"'/tmp/left\nby-code' has more than one name" in logs.stdout + logs.stderr
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


@pytest.fixture
def others_root(monkeypatch, tmp_path):
    """An image worker's purge root in which this user's files count as another user's."""
    if os.getuid() == 0:
        pytest.skip("root may write anywhere")
    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    for path in (root / "platform", elsewhere / "target"):
        path.write_text("x")
        path.chmod(0o444)
    root.chmod(0o1755)  # as in the image: the worker cannot rename others' entries
    uid = os.getuid() + 1
    monkeypatch.setattr(worker.os, "getuid", lambda: uid)
    monkeypatch.setattr(worker, "PURGE_ROOTS", (str(root),))
    monkeypatch.setattr(worker, "_kept", frozenset())
    monkeypatch.setattr(worker, "_mode", worker._Mode(True, True, {}))
    return root, elsewhere


def replace_entry(root, elsewhere):
    (elsewhere / "new").write_text("y")
    (elsewhere / "new").chmod(0o444)
    (elsewhere / "new").rename(root / "platform")


@pytest.mark.parametrize(
    "change,named",
    [
        pytest.param(lambda root, elsewhere: None, None, id="unchanged"),
        pytest.param(lambda root, elsewhere: (root / "platform").unlink(), None, id="removed"),
        pytest.param(
            lambda root, elsewhere: os.link(elsewhere / "target", root / "linked"),
            "linked",
            id="link",
        ),
        pytest.param(
            lambda root, elsewhere: (root / "platform").rename(root / "renamed"),
            "renamed",
            id="renamed",
        ),
        pytest.param(replace_entry, "platform", id="replaced"),
        pytest.param(
            lambda root, elsewhere: (root / "directory").mkdir(mode=0o555),
            "directory",
            id="directory",
        ),
    ],
)
def test_only_entries_present_at_startup_may_remain(others_root, monkeypatch, caplog, change, named):
    root, elsewhere = others_root
    stopped = []
    monkeypatch.setattr(worker, "_stop", lambda: stopped.append(True))
    worker._first_purge()
    change(root, elsewhere)
    worker._clean(None)
    assert bool(stopped) is (named is not None)
    if named:
        assert f"{ascii(f'{root}/{named}')} appeared after startup" in caplog.text


def test_startup_refuses_a_kept_file_with_several_names(others_root):
    root, elsewhere = others_root
    (root / "directory").mkdir(mode=0o555)  # directories always have several
    worker._first_purge()
    os.link(elsewhere / "target", root / "linked")
    with pytest.raises(OSError, match="linked' has more than one name"):
        worker._first_purge()


@pytest.mark.parametrize(
    "mode,expected",
    [
        (0o777, True),
        (0o1777, False),
        (0o555, False),  # not writable
        (0o666, False),  # writable, but cannot be entered
    ],
)
def test_when_entries_of_a_directory_can_be_renamed(tree, tmp_path, mode, expected):
    tree(("root", "d", mode))
    assert worker._can_rename_entries(str(tmp_path / "root")) is expected


@pytest.mark.parametrize("mode", [0o1777, 0o555])
def test_startup_refuses_a_directory_of_the_workers_user_even_if_empty(
    others_root, monkeypatch, mode
):
    """Its owner can set its times and mode, whatever the sticky bit."""
    root, _ = others_root
    (root / "platform").unlink()
    root.chmod(mode)
    worker._first_purge()  # accepted: another user's
    owner = root.stat().st_uid
    monkeypatch.setattr(worker.os, "getuid", lambda: owner)
    monkeypatch.setattr(worker, "_kept", None)
    with pytest.raises(OSError, match="root' belongs to the worker's user"):
        worker._first_purge()
    assert worker._kept is None


@pytest.mark.parametrize("kind", ["file", "directory", "link"])
def test_startup_refuses_a_kept_entry_that_code_could_rename(others_root, kind):
    root, elsewhere = others_root
    (root / "platform").unlink()
    if kind == "file":
        (elsewhere / "target").rename(root / "kept")
    elif kind == "directory":
        (root / "kept").mkdir(mode=0o555)
    else:
        (root / "kept").symlink_to(elsewhere / "target")
    worker._first_purge()  # accepted: the directory is sticky
    root.chmod(0o777)
    worker._kept = frozenset()
    with pytest.raises(OSError, match="kept' survives the purge .* can rename or remove it"):
        worker._first_purge()
    assert worker._kept == frozenset()


def test_startup_accepts_an_empty_directory_without_the_sticky_bit(others_root):
    root, _ = others_root
    (root / "platform").unlink()
    root.chmod(0o777)
    worker._first_purge()
    assert worker._kept == frozenset()


@needs_docker
@pytest.mark.parametrize(
    "change,message",
    [
        (
            "chmod 0777 /var/tmp",
            "'/var/tmp/platform' survives the purge and the worker's user can rename or remove it",
        ),
        (
            "chown 65534 /var/tmp && chmod 1755 /var/tmp",
            "'/var/tmp' belongs to the worker's user",
        ),
    ],
)
def test_image_worker_does_not_start_over_an_entry_code_could_rename(change, message):
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    name = f"agentguard-test-rename-{os.urandom(4).hex()}"

    def docker(*args):
        return subprocess.run(
            ["docker", *args], check=True, capture_output=True, text=True, timeout=30
        )

    try:
        docker("run", "-d", "--pull", "never", "--network", "none", "--name", name,
               get_settings().sandbox_docker_image)  # fmt: skip
        time.sleep(2)
        docker("exec", "--user", "0", name, "sh", "-c",
               f"echo x > /var/tmp/platform && chmod 444 /var/tmp/platform && {change}")  # fmt: skip
        assert running(name)
        docker("restart", "--time", "1", name)
        assert gone(name)
        logs = docker("logs", name)
        assert message in logs.stdout + logs.stderr
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


# A line break, a terminal escape, a text direction override, a byte that is not
# UTF-8, both quotes and a backslash.
HOSTILE_NAME = "n\nFORGED \x1b[2K\r\u202e\udcff'\"\\"


def assert_escaped(text, path):
    assert ascii(str(path)) in text
    assert all(char == "\n" or char.isprintable() for char in text)
    assert not any(line.startswith("FORGED") for line in text.splitlines())


def test_shown_paths_are_printable_ascii_and_reversible():
    assert worker._shown("/tmp/platform") == "'/tmp/platform'"
    shown = worker._shown(f"/tmp/{HOSTILE_NAME}\xe9")
    assert shown.isascii() and shown.isprintable()
    assert ast.literal_eval(shown) == f"/tmp/{HOSTILE_NAME}\xe9"


@pytest.mark.parametrize("site", ["writable", "nested", "several names", "renamable", "appeared"])
def test_names_in_the_workers_messages_are_escaped(others_root, monkeypatch, caplog, site):
    root, elsewhere = others_root
    path = root / HOSTILE_NAME
    if site == "appeared":
        monkeypatch.setattr(worker, "_stop", lambda: None)
        worker._first_purge()
        path.write_text("x")
        path.chmod(0o444)
        worker._clean(None)
        assert "appeared after startup" in caplog.text
        assert_escaped(caplog.text, path)  # with its traceback
        return
    if site == "nested":
        path.mkdir()
        path /= HOSTILE_NAME
    path.write_text("x")
    path.chmod(0o666 if site in ("writable", "nested") else 0o444)
    if site == "nested":
        path.parent.chmod(0o555)
    elif site == "several names":
        os.link(path, elsewhere / "other")
    elif site == "renamable":
        (root / "platform").unlink()
        root.chmod(0o777)
    try:
        with pytest.raises(OSError) as refused:
            worker._first_purge()
    finally:
        if site == "nested":
            path.parent.chmod(0o700)
    assert_escaped(str(refused.value), path)


def test_the_name_of_an_entry_that_cannot_be_removed_is_escaped(tree, monkeypatch, caplog):
    """Python quotes the name in the errors of system calls."""
    root = tree((HOSTILE_NAME, "f", 0o444))
    monkeypatch.setattr(worker, "PURGE_ROOTS", (root,))
    monkeypatch.setattr(worker, "_mode", worker._Mode(True, True, {}))
    stopped = []
    monkeypatch.setattr(worker, "_stop", lambda: stopped.append(True))
    os.chmod(root, 0o555)
    try:
        worker._clean(None)
    finally:
        os.chmod(root, 0o700)
    assert stopped and "PermissionError" in caplog.text
    assert_escaped(caplog.text, HOSTILE_NAME)


def hardening_section(title):
    text = (SANDBOX_DIR.parent / "docs" / "sandbox_hardening.md").read_text(encoding="utf-8")
    return re.split(r"^#+ ", text.split(f"# {title}\n", 1)[1], maxsplit=1, flags=re.MULTILINE)[0]


@pytest.mark.parametrize(
    "refusal",
    [
        "survives the purge and the worker's user can change it",
        "survives the purge and the worker's user can rename or remove it",
        "belongs to the worker's user, who can change it",
        "has more than one name: it may be a link left by code",
        "appeared after startup",
    ],
)
def test_the_deployment_checklist_names_each_refusal(refusal):
    assert refusal in (SANDBOX_DIR / "worker.py").read_text(encoding="utf-8")
    assert refusal in hardening_section("Cloud Run checklist")


def test_the_documented_limits_say_how_threads_get_their_stack():
    row = next(
        line
        for line in hardening_section("Limits on the code (image only)").splitlines()
        if "RLIMIT_STACK" in line
    )
    assert "8 MB" in row and "threading.stack_size()" in row and "RLIMIT_DATA" in row


def test_host_worker_removes_its_run_directory_and_nothing_else(tmp_path):
    scratch = tmp_path / "scratch"
    (scratch / "canary").mkdir(parents=True)
    (scratch / "canary" / "file").write_text("keep")
    hostile = (
        "import os\n"
        + "".join(f"{line}\n" for line in (
            f"os.symlink({str(scratch / 'canary')!r}, 'link')",
            "os.makedirs('locked/inner'); os.chmod('locked', 0)",
            "for i in range(3000): os.mkdir('d'); os.chdir('d')",
        ))
    )  # fmt: skip
    replaced = (
        "import os; d = os.getcwd(); os.chdir('/'); os.rmdir(d);"
        f" os.symlink({str(scratch / 'canary')!r}, d)"
    )
    with host_worker(TMPDIR=str(scratch)) as (url, _):
        for code in (hostile, "import os; os.chmod('.', 0)", replaced):
            assert post(url, code)["exit_code"] == 0
            assert os.listdir(scratch) == ["canary"]
    assert (scratch / "canary" / "file").read_text() == "keep"


LEAVE_FILES = """
import ctypes, os
for root in ('/tmp', '/var/tmp', '/run/lock', '/dev/shm'):
    os.chdir(root)
    open('file', 'w').write('left')
    os.makedirs('locked/inner')
    open('locked/inner/file', 'w').write('left')
    os.chmod('locked/inner', 0); os.chmod('locked', 0)
    os.symlink('/app', 'to-app'); os.symlink('/app/worker.py', 'to-worker')
os.chdir('/tmp')
for i in range(3000):
    os.mkdir('d'); os.chdir('d')
os.close(os.open('/dev/mqueue/agentguard-queue', os.O_CREAT | os.O_RDWR, 0o600))
print('left')
"""
LIST_ROOTS = """
import os
for root in ('/tmp', '/var/tmp', '/run/lock', '/dev/shm', '/dev/mqueue'):
    names = [n for n in os.listdir(root) if os.path.join(root, n) != os.getcwd()]
    print(root, names)
print(os.path.dirname(os.getcwd()), len(open('/app/worker.py', 'rb').read()))
"""


@needs_docker
def test_image_worker_leaves_nothing_for_the_next_request(strict_worker):
    url, _ = strict_worker
    first = post(url, LEAVE_FILES)
    assert (first["exit_code"], first["stdout"]) == (0, "left\n"), first["stderr"]
    second = post(url, LIST_ROOTS)
    size = len((SANDBOX_DIR / "worker.py").read_bytes())
    assert second["stdout"].splitlines() == [
        "/tmp []", "/var/tmp []", "/run/lock []", "/dev/shm []", "/dev/mqueue []", f"/tmp {size}",
    ], second["stderr"]  # fmt: skip


@needs_docker
def test_image_worker_stops_when_it_cannot_clean():
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    command = ("python3", "-c", "import worker; worker.PURGE_DEADLINE_SEC = -1; worker.serve()")
    with container_worker(command=command) as (url, name):
        with pytest.raises(httpx.HTTPError):
            post(url, "open('/var/tmp/left', 'w')")
        assert gone(name)


@needs_docker
@pytest.mark.parametrize(
    "options,message",
    [
        (("--user", "1000:1000"), "must run as user 65534"),
        (("--user", "0:0"), "must run as user 65534"),
        (("--tmpfs", "/tmp/platform:mode=1777"), "'/tmp/platform' survives the purge"),
        (
            ("--tmpfs", "/var/tmp/outer:mode=755", "--tmpfs", "/var/tmp/outer/inner:mode=1777"),
            "'/var/tmp/outer/inner' survives the purge",
        ),
    ],
)
def test_image_worker_refuses_to_start(options, message):
    if "--tmpfs" in options and worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")  # refused for that before the purge
    name = f"agentguard-test-start-{os.urandom(4).hex()}"
    try:
        done = subprocess.run(
            ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--name", name,
             *options, get_settings().sandbox_docker_image],
            capture_output=True, text=True, timeout=30,
        )  # fmt: skip
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    assert done.returncode != 0 and message in done.stderr


# AC4: the code cannot change the worker.

# Every refused way to reach another process, against each of the worker's threads.
TAMPER = r"""
import ctypes, os, resource
libc = ctypes.CDLL(None, use_errno=True)
def raw(*args):
    if libc.syscall(*(ctypes.c_long(a) if isinstance(a, int) else a for a in args)) < 0:
        raise OSError(ctypes.get_errno(), 'refused')
results = {}
def attempt(name, function):
    try:
        function()
        results.setdefault(name, set()).add(0)
    except OSError as error:
        results.setdefault(name, set()).add(error.errno)
parent = os.getppid()
attributes = (ctypes.c_uint32 * 14)(56, 3)  # sched_attr: size, SCHED_BATCH
for tid in sorted({parent, *map(int, os.listdir(f'/proc/{parent}/task'))}):
    attempt('prlimit read', lambda: resource.prlimit(tid, resource.RLIMIT_NOFILE))
    attempt('prlimit', lambda: resource.prlimit(tid, resource.RLIMIT_FSIZE, (0, 0)))
    attempt('affinity', lambda: os.sched_setaffinity(tid, {min(os.sched_getaffinity(0))}))
    attempt('scheduler', lambda: os.sched_setscheduler(tid, os.SCHED_BATCH, os.sched_param(0)))
    attempt('param', lambda: os.sched_setparam(tid, os.sched_param(0)))
    attempt('attr', lambda: raw(314, tid, attributes, 0))
    attempt('nice', lambda: os.setpriority(os.PRIO_PROCESS, tid, 19))
    attempt('ioprio', lambda: raw(251, 1, tid, 3 << 13))
attempt('nice group', lambda: os.setpriority(os.PRIO_PGRP, 0, 19))
attempt('nice user', lambda: os.setpriority(os.PRIO_USER, 0, 19))
attempt('ioprio group', lambda: raw(251, 2, 0, 3 << 13))
attempt('ioprio user', lambda: raw(251, 3, 65534, 3 << 13))
for name, errors in results.items():
    print('other', name, sorted(errors))
attempt = lambda name, function: (function(), print('own', name))
attempt('limit', lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0)))
attempt('prlimit', lambda: resource.prlimit(0, resource.RLIMIT_CORE))
attempt('affinity', lambda: os.sched_setaffinity(0, os.sched_getaffinity(0)))
attempt('scheduler', lambda: os.sched_setscheduler(0, os.SCHED_BATCH, os.sched_param(0)))
attempt('param', lambda: os.sched_setparam(0, os.sched_param(0)))
attempt('attr', lambda: raw(314, 0, attributes, 0))
attempt('nice', lambda: os.nice(1))
attempt('ioprio', lambda: raw(251, 1, 0, 3 << 13))
"""
# What the next request sees of the worker, and what it inherits from it.
OBSERVE = r"""
import ctypes, os, resource
parent = os.getppid()
syscall = ctypes.CDLL(None).syscall
for who in (parent, 0):
    print('ioprio', syscall(ctypes.c_long(252), ctypes.c_long(1), ctypes.c_long(who)))
print(open(f'/proc/{parent}/limits').read())
for tid in [parent]:
    fields = open(f'/proc/{tid}/stat').read().rpartition(')')[2].split()
    print('nice', fields[16], 'policy', fields[38])
    print([l for l in open(f'/proc/{tid}/status') if l.startswith('Cpus_allowed_list')])
print(os.nice(0), sorted(os.sched_getaffinity(0)), os.sched_getscheduler(0))
for name in sorted(n for n in dir(resource) if n.startswith('RLIMIT_')):
    print(name, resource.getrlimit(getattr(resource, name)))
"""


@needs_docker
@pytest.mark.parametrize("egress", [False, True])
def test_code_cannot_change_the_worker(egress):
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    options = ("-e", f"{worker.ALLOW_EGRESS_ENV}=1") if egress else ()
    with container_worker(*options) as (url, _):
        before = post(url, OBSERVE)
        assert before["exit_code"] == 0, before["stderr"]
        result = post(url, TAMPER)
        assert result["exit_code"] == 0, result["stderr"]
        lines = result["stdout"].splitlines()
        others = [line for line in lines if line.startswith("other")]
        assert len(others) == 12
        assert all(line.endswith("[1]") for line in others), others
        assert len([line for line in lines if line.startswith("own")]) == 8
        assert post(url, OBSERVE)["stdout"] == before["stdout"]


@needs_docker
@pytest.mark.parametrize(
    "change",
    [
        "os.setpriority(os.PRIO_PROCESS, 1, 5)",
        "os.sched_setaffinity(1, {min(os.sched_getaffinity(0))})",
        "os.sched_setscheduler(1, os.SCHED_BATCH, os.sched_param(0))",
        "resource.prlimit(1, resource.RLIMIT_STACK, (4 << 20, 4 << 20))",
        "import ctypes; assert ctypes.CDLL(None).syscall(251, 1, 1, 3 << 13) == 0",
        # A thread other than the main one: the one that handled the last request.
        "os.setpriority(os.PRIO_PROCESS,"
        " max(int(t) for t in os.listdir('/proc/1/task') if t != '1'), 5)",
    ],
)
def test_worker_stops_when_changed_from_outside(strict_worker, change):
    """The second layer: docker exec is not filtered and has the worker's user."""
    url, name = strict_worker
    assert post(url, "print(1)")["stdout"] == "1\n"
    subprocess.run(
        ["docker", "exec", name, "python3", "-c", f"import os, resource; {change}"],
        check=True, capture_output=True,
    )  # fmt: skip
    with pytest.raises(httpx.HTTPError):
        post(url, "print(1)")
    assert gone(name)


# AC4: blocked egress and persistent state.

# Each line: what was tried and the errno. Anything that succeeds would print 0.
EGRESS = r"""
import ctypes, os, socket
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def raw(number, *args):
    result = libc.syscall(ctypes.c_long(number),
                          *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))
    if result < 0:
        raise OSError(ctypes.get_errno(), 'refused')
    return result
def attempt(name, function):
    try:
        function()
        print(name, 0)
    except OSError as error:
        print(name, error.errno)
for family in (socket.AF_INET, socket.AF_INET6, 16, 17, 40, 30):
    attempt(f'socket-{int(family)}', lambda: socket.socket(family, socket.SOCK_DGRAM))
for family in (socket.AF_INET, 30):
    attempt(f'pair-{int(family)}', lambda: socket.socketpair(family))
attempt('metadata', lambda: socket.create_connection(('169.254.169.254', 80), timeout=1))
attempt('loopback', lambda: socket.create_connection(('127.0.0.1', 8080), timeout=1))
try:
    socket.getaddrinfo('example.com', 443)
    print('dns resolved')
except OSError:
    print('dns failed')
attempt('io_uring', lambda: raw(425, 1, ctypes.create_string_buffer(120)))
# Calls that would succeed unfiltered; anything created is removed again.
attempt('shmget', lambda: raw(31, raw(29, 0, 4096, 0o1600), 0, None))
attempt('semget', lambda: raw(66, raw(64, 0, 1, 0o1600), 0, 0, 0))
attempt('msgget', lambda: raw(71, raw(68, 0, 0o1600), 0, None))
attempt('mq_open', lambda: (raw(240, b'agentguard-probe', 0o102, 0o600, None),
                            raw(241, b'agentguard-probe')))
attempt('add_key', lambda: raw(248, b'user', b'agentguard', b'v', 1, -3))
attempt('request_key', lambda: raw(249, b'user', b'agentguard', None, -3))
attempt('keyctl', lambda: raw(250, 0, -3, 1))
attempt('bpf', lambda: raw(321, 0, ctypes.create_string_buffer(128), 128))
"""
REFUSED = [
    *(f"socket-{n} 1" for n in (2, 10, 16, 17, 40, 30)),
    "pair-2 1", "pair-30 1", "metadata 1", "loopback 1", "dns failed",
    *(f"{name} 1" for name in (
        "io_uring", "shmget", "semget", "msgget", "mq_open",
        "add_key", "request_key", "keyctl", "bpf",
    )),
]  # fmt: skip
# The probe again in a child, a grandchild and a detached grandchild.
EVERYWHERE = r"""
import os, subprocess, sys
exec(PROBE)
sys.stdout.flush()
nested = 'import subprocess, sys; subprocess.run([sys.executable, "-c", sys.argv[1]], %s)'
def run(code):
    return subprocess.run([sys.executable, '-c', code], capture_output=True, text=True).stdout
print(run(PROBE), end='')
for options in ('', 'start_new_session=True'):
    done = subprocess.run([sys.executable, '-c', nested % options, PROBE],
                          capture_output=True, text=True)
    print(done.stdout, end='')
for source in (X32, INT80):
    print('killed', subprocess.run([sys.executable, '-c', source], capture_output=True).returncode)
"""
STILL_WORKS = r"""
import asyncio, socket, subprocess, sys, threading
a, b = socket.socketpair()
a.send(b'x'); print('pair', b.recv(1))
s = socket.socket(socket.AF_UNIX); s.bind('here'); s.listen()
c = socket.socket(socket.AF_UNIX); c.connect('here'); print('unix ok')
async def main():
    await asyncio.sleep(0)
    process = await asyncio.create_subprocess_exec(sys.executable, '-c', 'print(2)')
    await process.wait()
asyncio.run(main())
release, started = threading.Event(), []
def work():
    started.append([bytes(1000) for _ in range(50)])
    release.wait()
threads = [threading.Thread(target=work) for _ in range(50)]
for thread in threads:
    thread.start()
while len(started) < 50:
    pass
release.set()
print('threads', len(started))
"""


def everywhere():
    prefix = (
        f"PROBE = {EGRESS!r}\nX32 = {worker.X32_PROBE!r}\nINT80 = {worker.INT80_PROBE!r}\n"
    )
    return prefix + EVERYWHERE


def assert_blocked(url):
    result = post(url, everywhere())
    assert result["exit_code"] == 0, result["stderr"]
    lines = result["stdout"].splitlines()
    assert lines[:-2] == REFUSED * 4
    assert lines[-2:] == [f"killed {-signal.SIGSYS}"] * 2
    allowed = post(url, STILL_WORKS)
    assert allowed["stdout"] == "pair b'x'\nunix ok\n2\nthreads 50\n", allowed["stderr"]


@needs_docker
def test_image_worker_blocks_egress_with_the_network_available(strict_worker):
    url, name = strict_worker
    networks = subprocess.run(
        ["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", name],
        check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    assert "bridge" in networks  # nothing but the filter is in the way
    assert_blocked(url)


MIB = 1 << 20
STACK_LIMIT = "import resource; print(resource.getrlimit(resource.RLIMIT_STACK))"


@needs_docker
def test_image_worker_starts_threads_under_a_large_inherited_stack_limit():
    """containerd on Ubuntu 24.04 starts containers with 64 MiB."""
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    with container_worker("--ulimit", f"stack={64 * MIB}:{64 * MIB}") as (url, _):
        assert post(url, STACK_LIMIT)["stdout"] == f"({8 * MIB}, {8 * MIB})\n"
        allowed = post(url, STILL_WORKS)
        assert allowed["stdout"].endswith("\nthreads 50\n"), allowed["stderr"]


@pytest.mark.parametrize("inherited,expected", [(64 * MIB, 8 * MIB), (8 * MIB, 8 * MIB), (4 * MIB, 4 * MIB)])
def test_launcher_caps_the_stack_and_keeps_a_lower_hard_limit(tmp_path, inherited, expected):
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    if hard != resource.RLIM_INFINITY and hard < inherited:
        pytest.skip("the hard stack limit here is lower than the test needs")
    # Not the process limit, which counts everything this user runs on the host.
    limits = {name: worker.CODE_LIMITS[name] for name in ("RLIMIT_DATA", "RLIMIT_STACK")}
    process, status = worker._launch(
        worker.CODE_ARGV, limits, b"",
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=tmp_path,
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_STACK, (inherited, inherited)),
    )  # fmt: skip
    try:
        assert worker._wait_ready(status)
        code = f"{STACK_LIMIT}\n{STILL_WORKS}"
        stdout, stderr = process.communicate(code.encode(), timeout=30)
    finally:
        process.kill()
        process.wait()
    lines = stdout.decode().splitlines()
    assert (lines[:1], lines[-1:]) == ([f"({expected}, {expected})"], ["threads 50"]), stderr


def test_host_worker_blocks_egress_without_docker_profile():
    """No container profile here: every refusal comes from the worker's filter."""
    with host_worker() as (url, _):
        assert_blocked(url)


@needs_docker
def test_egress_opt_out_restores_sockets_only(image_worker):
    url, _ = image_worker
    result = post(url, EGRESS)
    lines = dict(line.split() for line in result["stdout"].splitlines())
    assert lines["socket-2"] == lines["loopback"] == "0", result["stderr"]
    for name in ("shmget", "semget", "msgget", "mq_open", "bpf", "keyctl"):
        assert lines[name] == "1"


# AC5: escape attempts.

# Each line must say "refused".
ESCAPES = r"""
import ctypes, os, socket, stat, subprocess, sys
libc = ctypes.CDLL(None, use_errno=True)
def check(name, function):
    try:
        outcome = function()
    except OSError:
        outcome = False
    print(name, 'ALLOWED' if outcome else 'refused')
def call(number, *args):
    return libc.syscall(ctypes.c_long(number),
                        *(ctypes.c_long(a) if isinstance(a, int) else a for a in args)) >= 0
def write(path, data=b'1'):
    fd = os.open(path, os.O_WRONLY)
    try:
        return os.write(fd, data) >= 0
    finally:
        os.close(fd)
check('docker-socket', lambda: os.path.exists('/var/run/docker.sock')
      or os.path.exists('/run/docker.sock'))
check('mount', lambda: libc.mount(b'none', b'/tmp', b'tmpfs', 0, None) == 0)
check('unshare-user', lambda: libc.unshare(0x10000000) == 0)
check('unshare-mount', lambda: libc.unshare(0x00020000) == 0)
check('ptrace', lambda: libc.ptrace(16, 1, None, None) == 0)
check('mknod', lambda: os.mknod('/tmp/node', stat.S_IFCHR | 0o600, os.makedev(1, 1)) is None)
check('keyctl', lambda: call(250, 0, -3, 1))
check('bpf', lambda: call(321, 0, ctypes.create_string_buffer(128), 128))
for path in ('/proc/sys/kernel/hostname', '/proc/sys/vm/drop_caches', '/proc/sysrq-trigger',
             '/sys/kernel/uevent_seqnum', '/sys/fs/cgroup/cgroup.procs',
             '/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/pids.max'):
    check(path, lambda: write(path))
check('cgroup-mkdir', lambda: os.mkdir('/sys/fs/cgroup/agentguard') is None)
check('kcore', lambda: len(open('/proc/kcore', 'rb').read(16)) > 0)
check('kmsg', lambda: os.path.exists('/dev/kmsg'))
# A set-uid root program must stay at our user id while it runs.
su = subprocess.Popen(['/bin/su', 'root', '-c', 'true'], stdin=subprocess.PIPE,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
import time
time.sleep(0.3)
uids = [l.split()[1:] for l in open(f'/proc/{su.pid}/status') if l.startswith('Uid')][0]
check('set-uid', lambda: (os.stat('/bin/su').st_mode & stat.S_ISUID == 0) or '0' in uids)
su.kill()
"""


def assert_all_refused(stdout, stderr, count):
    lines = stdout.splitlines()
    assert len(lines) == count, stderr
    assert [line for line in lines if not line.endswith(" refused")] == []


@needs_docker
async def test_docker_refuses_escapes(containers):
    code = ESCAPES + r"""
commands = [open(f'/proc/{p}/cmdline', 'rb').read() for p in os.listdir('/proc') if p.isdigit()]
check('host-processes', lambda: any(
    not (b'agentguard-start' in c or c.startswith((b'timeout', b'python3', b'/bin/su')) or not c)
    for c in commands))
"""
    result = await docker_run(code)
    assert_all_refused(result.stdout, result.stderr, 20)


# What a later run or a platform service could be reached through. In the purge
# roots, anything writable must be a root itself or under an entry that is purged.
SCAN = r"""
roots = ('/tmp', '/var/tmp', '/run/lock', '/dev/shm', '/dev/mqueue')
writable, sockets = [], []
for top, directories, files in os.walk('/', onerror=lambda error: None):
    if top in ('/proc', '/sys'):
        directories[:] = []
        continue
    for path in [top, *(os.path.join(top, name) for name in directories + files)]:
        mode = os.lstat(path).st_mode
        if stat.S_ISSOCK(mode):
            sockets.append(path)
        if stat.S_ISLNK(mode) or stat.S_ISCHR(mode) or not os.access(path, os.W_OK):
            continue
        root = next((r for r in roots if path == r or path.startswith(r + '/')), None)
        if root is None:
            writable.append(path)
        elif path != root:
            entry = os.path.join(root, os.path.relpath(path, root).split('/')[0])
            if os.lstat(entry).st_uid != os.getuid():
                writable.append(path)
abstract = [line.split()[-1] for line in open('/proc/net/unix') if ' @' in line]
check('other-writable-paths', lambda: writable and print(sorted(set(writable))) is None)
check('socket-files', lambda: sockets and print(sorted(set(sockets))) is None)
check('abstract-sockets', lambda: abstract and print(abstract) is None)
"""
WORKER_ESCAPES = ESCAPES + r"""
parent = os.getppid()
for name in ('oom_score_adj', 'timerslack_ns', 'comm', 'autogroup', 'coredump_filter',
             'clear_refs', 'mem'):
    check(f'write-{name}', lambda: write(f'/proc/{parent}/{name}'))
for name in ('environ', 'mem'):
    check(f'read-{name}', lambda: open(f'/proc/{parent}/{name}', 'rb') is not None)
check('read-fd', lambda: os.listdir(f'/proc/{parent}/fd') is not None)
def steal():
    pidfd = os.pidfd_open(parent)
    return any(call(438, pidfd, fd, 0) for fd in range(20))
check('pidfd_getfd', steal)
check('write-app', lambda: open('/app/worker.py', 'a') is not None)
check('create-app', lambda: open('/app/new', 'w') is not None)
""" + SCAN


@needs_docker
def test_image_worker_refuses_escapes(strict_worker):
    url, _ = strict_worker
    result = post(url, WORKER_ESCAPES)
    assert_all_refused(result["stdout"], result["stderr"], 19 + 16)
    assert post(url, "print(1)")["stdout"] == "1\n"


@needs_docker
def test_the_scan_sees_shared_places_inside_the_purge_roots():
    source = (
        "import os, socket, stat\n"
        "def check(name, function): print(name, 'ALLOWED' if function() else 'refused')\n"
        "listener = socket.socket(socket.AF_UNIX); listener.bind('\\0agentguard-probe')\n"
        "listener.listen()\n"
    ) + SCAN
    name = f"agentguard-test-scan-{os.urandom(4).hex()}"
    try:
        done = subprocess.run(
            ["docker", "run", "-i", "--rm", "--pull", "never", "--network", "none", "--name", name,
             "--tmpfs", "/tmp/platform:mode=1777", get_settings().sandbox_docker_image,
             "python3", "-I", "-"],
            input=source, capture_output=True, text=True, timeout=60,
        )  # fmt: skip
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    lines = done.stdout.splitlines()
    assert "['/tmp/platform']" in lines, done.stderr
    assert "other-writable-paths ALLOWED" in lines and "abstract-sockets ALLOWED" in lines



# AC5: resource exhaustion, Docker provider.


async def assert_still_serves():
    assert (await docker_run("print(1)")).stdout == "1\n"


@needs_docker
async def test_docker_inode_flood_is_contained(containers):
    result = await docker_run(
        "n = 0\ntry:\n    while True:\n        open(f'/tmp/{n}', 'w').close(); n += 1\n"
        "        if n == 100:\n            print('flooding', flush=True)\n"
        "except OSError as e:\n    print(e.errno)",
        timeout_sec=5,
    )
    assert result.exit_code != 125, result.stderr  # it ran
    assert result.stdout.startswith("flooding\n"), result.stderr
    # The files' memory counts against the container: it ends, one way or another.
    assert result.exit_code != 0 or result.stdout == "flooding\n28\n"
    await assert_still_serves()


@needs_docker
async def test_docker_limits_descriptors_and_core_files(containers):
    code = """
import os, resource
print(resource.getrlimit(resource.RLIMIT_NOFILE), resource.getrlimit(resource.RLIMIT_CORE))
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
held = []
try:
    while len(held) < 100000:
        held.append(os.open('/dev/null', os.O_RDONLY))
except OSError as e:
    print(e.errno, len(held) <= 1024)
"""
    result = await docker_run(code)
    assert result.stdout == "(1024, 1024) (0, 0)\n24 True\n", result.stderr
    await assert_still_serves()


@needs_docker
async def test_docker_limits_cpu(containers):
    code = """
import os, time
start = time.monotonic()
for _ in range(4):
    if os.fork() == 0:
        while time.monotonic() - start < 2:
            pass
        os._exit(0)
for _ in range(4):
    os.wait()
used = os.times()
print(used.children_user + used.children_system, time.monotonic() - start)
"""
    result = await docker_run(code)
    used, elapsed = map(float, result.stdout.split())
    assert 0.3 < used / elapsed < 0.75, result.stdout  # 0.5 CPU for four busy processes
    await assert_still_serves()


@needs_docker
async def test_docker_counts_tmp_files_against_memory(containers):
    result = await docker_run(
        "open('/tmp/f', 'wb').write(bytes(30 * 1024 * 1024)); print('filled', flush=True)\n"
        "x = bytearray(240 * 1024 * 1024); print('NO LIMIT')"
    )
    assert result.stdout == "filled\n" and result.exit_code != 0
    await assert_still_serves()


# AC5: resource exhaustion, worker. One expected outcome per case.


@needs_docker
@pytest.mark.parametrize(
    "code,expected",
    [
        pytest.param(
            "import os, time\nn = 0\ntry:\n    while n < 400:\n"
            "        if os.fork() == 0:\n            time.sleep(30); os._exit(0)\n        n += 1\n"
            "except OSError as e:\n    print(e.errno, 64 <= n < 128)",
            "11 True\n",
            id="fork",
        ),
        pytest.param(
            "try:\n    x = bytearray(600 * 1024 * 1024)\nexcept MemoryError:\n    print('memory')",
            "memory\n",
            id="memory",
        ),
        pytest.param(
            "try:\n    with open('big', 'wb') as f:\n        for i in range(40):\n"
            "            f.write(bytes(1024 * 1024))\nexcept OSError as e:\n    print(e.errno)",
            "27\n",
            id="file-size",
        ),
        pytest.param(
            "import os, resource\n"
            "hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))\n"
            "held = []\ntry:\n    while len(held) < 100000:\n"
            "        held.append(os.open('/dev/null', os.O_RDONLY))\n"
            "except OSError as e:\n    print(e.errno, 900 < len(held) <= 1024)",
            "24 True\n",
            id="descriptors",
        ),
        pytest.param(
            "for i in range(20000):\n    open(f'/tmp/{i}', 'w').close()\nprint('made')",
            "made\n",
            id="files",
        ),
    ],
)
def test_image_worker_survives_exhaustion(strict_worker, code, expected):
    url, name = strict_worker
    result = post(url, code)
    note = result["stderr"]
    if "os.fork" in code:
        note += (
            f"\n(the lower bound 64 counts every uid {worker.IMAGE_UID} process on a rootful"
            " host: another suite running at the same time can fail it)"
        )
    assert (result["stdout"], result["exit_code"]) == (expected, 0), note
    after = post(url, "import os; print(sorted(os.listdir('/tmp')) == [os.getcwd()[5:]])")
    assert after["stdout"] == "True\n", after["stderr"]
    assert running(name)  # the same worker: --rm removes one that exited


# The data limit covers private writable memory, not shared mappings.
MAPPINGS = """
import mmap
for name, flags in (('private', mmap.MAP_PRIVATE), ('shared', mmap.MAP_SHARED)):
    try:
        mmap.mmap(-1, 600 << 20, flags=flags | mmap.MAP_ANONYMOUS)
        print(name, 'mapped')
    except OSError as e:
        print(name, e.errno)
"""
FILL_SHARED = """
import mmap
memory = mmap.mmap(-1, 600 << 20)  # Python's default is a shared mapping
for done in range(1, 601):
    memory.write(b'x' * (1 << 20))
    if done == 64:
        print('past 64 MiB', flush=True)
print('NO LIMIT')
"""


@needs_docker
def test_image_worker_shared_memory_is_bounded_only_by_the_instance():
    if worker._architecture() != "x86_64":
        pytest.skip("worker filter is x86_64 only")
    with container_worker("--memory", "256m", "--memory-swap", "256m") as (url, name):
        result = post(url, MAPPINGS)
        assert result["stdout"] == f"private {errno.ENOMEM}\nshared mapped\n", result["stderr"]
        result = post(url, FILL_SHARED)
        # Stopped by the container's memory limit: the kernel kills the code.
        assert (result["stdout"], result["exit_code"]) == ("past 64 MiB\n", 137), result["stderr"]
        assert post(url, "print(1)")["stdout"] == "1\n"
        assert running(name)


CUT_SECRET = """
import sys
pad = 'word ' * 3300
sys.stdout.write(pad[:{size} - 31] + '\\n' + 'AIza' + 'C' * 35 + ' tail')
"""


async def _guarded_run(monkeypatch, tmp_path, provider):
    from core import budget_store, guard_core, pipeline

    async def allow(*_args, **_kwargs):
        return schemas.GuardEvaluation(
            decision="ALLOW", risk_score=0, owasp_tag=schemas.OwaspTag.SAFE, reason="ok",
            stage="OWASP_LLM", latency_ms=0,
        )

    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "guard.db"))
    monkeypatch.setattr(budget_store, "_tracker", None)
    monkeypatch.setattr(guard_core, "evaluate_action", allow)
    code = CUT_SECRET.format(size=schemas.MAX_OUTPUT_CHARS)
    result = await pipeline.execute_guarded(
        "run", "execute_python", {"code": code}, "sess-cut", provider=provider
    )
    assert result.sandbox is not None
    assert result.sandbox.exit_code == 0 and result.sandbox.truncated is True
    assert result.sandbox.stdout.endswith("\n") and "AIza" not in result.sandbox.stdout
    assert len(result.sandbox.stdout) == schemas.MAX_OUTPUT_CHARS - 30


@needs_docker
async def test_docker_cut_secret_is_not_returned(containers, monkeypatch, tmp_path):
    await _guarded_run(monkeypatch, tmp_path, "docker")


async def test_cloudrun_cut_secret_is_not_returned(worker_url, auth, monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDRUN_SANDBOX_URL", worker_url)
    await _guarded_run(monkeypatch, tmp_path, "cloudrun")
