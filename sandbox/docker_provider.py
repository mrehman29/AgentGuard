"""Docker provider (PLAN.md B.2): one throwaway, isolated container per request."""

import asyncio
import json
import logging
import re
import secrets
import time
from contextlib import suppress
from datetime import datetime
from uuid import uuid4

from core.config import Settings, aget_settings
from core.limits import SandboxBusyError, sandbox_slot_pool
from core.schemas import MAX_OUTPUT_CHARS, SandboxRequest, SandboxResult
from core.secrets import DOCKER_ENV_ALLOWLIST, scrubbed_child_env
from sandbox.base import SandboxProvider
from sandbox.subprocesses import close_process

logger = logging.getLogger(__name__)

TIMEOUT_EXIT_CODE = 124
UNAVAILABLE_EXIT_CODE = 125
HOST_GRACE_SEC = 2  # host deadline = timeout_sec + this
BACKSTOP_GRACE_SEC = 5  # in-container limit, in case this process dies first
DOCKER_COMMAND_TIMEOUT_SEC = 5
KILL_ATTEMPTS = 5
KILL_WAIT_SEC = 0.5
READ_CHUNK_BYTES = 64 * 1024
MAX_PARALLEL_RUNS = 4  # containers at once per process, 256 MB each
STALE_NAME = re.compile(r"agentguard-[0-9a-f]{32}")  # only names made by execute()
STALE_AFTER_SEC = 60  # younger ones may belong to a run that is just starting
# How much of stderr may precede the start marker: only the docker client writes there.
START_PREFIX_BYTES = 8 * 1024
# Runtimes whose enforcement of the resource flags needs no separate verification.
DEFAULT_RUNTIMES = ("runc", "io.containerd.runc.v2")
ROOTLESS_OPTION = "name=rootless"
REQUIRED_LIMITS = ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit")

# Run in the container as: timeout --signal=KILL <seconds> python3 -I -S -u -c
# <script> <marker>. The script reports the marker and then becomes the
# interpreter that reads the code. So the marker shows that the container and the
# interpreter started, and a start failure is never reported as a result.
START_COMMAND = ("timeout", "--signal=KILL")
START_SCRIPT = (
    "import os, sys\n"
    "sys.stderr.write(sys.argv[1] + '\\n')\n"
    "sys.stderr.flush()\n"
    "os.execv(sys.executable, ['python3', '-I', '-u', '-'])"
)

ISOLATION_FLAGS = (
    "--network", "none",
    "--read-only",
    "--tmpfs", "/tmp:size=32m",
    "--ipc", "none",  # no writable /dev/shm
    "--memory", "256m",
    "--memory-swap", "256m",
    "--cpus", "0.5",
    "--pids-limit", "64",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--user", "65534:65534",
    "--pull", "never",  # run only the locally built image
    "--log-driver", "none",  # output is not also written to the host disk
    "--ulimit", "nofile=1024:1024",
    "--ulimit", "core=0:0",
)

# The docker client copies proxy settings, passwords included, from its config
# into containers. Setting each variable to empty overrides that.
BLANK_PROXY_FLAGS = tuple(
    flag
    for kind in ("HTTP", "HTTPS", "FTP", "NO", "ALL")
    for name in (f"{kind}_PROXY", f"{kind.lower()}_proxy")
    for flag in ("--env", f"{name}=")
)


class _Capture:
    """Keeps the first bytes of a stream and discards the rest."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.truncated = False

    def add(self, chunk: bytes) -> None:
        room = MAX_OUTPUT_CHARS - len(self.data)
        self.data += chunk[:room]
        self.truncated = self.truncated or len(chunk) > room

    async def drain(self, stream: asyncio.StreamReader) -> None:
        while chunk := await stream.read(READ_CHUNK_BYTES):
            self.add(chunk)

    def text(self) -> str:
        return self.data.decode("utf-8", errors="replace")


class _MarkedStream:
    """Passes on to a capture only what follows the marker line.

    What precedes it is kept apart, up to START_PREFIX_BYTES, to explain why a
    container did not start. Without the marker nothing reaches the capture.
    """

    def __init__(self, marker: str, capture: _Capture) -> None:
        self.line = marker.encode() + b"\n"
        self.capture = capture
        self.prefix = bytearray()
        self.started = False
        self._searching = True

    def add(self, chunk: bytes) -> None:
        if self.started:
            self.capture.add(chunk)
        elif self._searching:
            self.prefix += chunk
            at = self.prefix.find(self.line, 0, START_PREFIX_BYTES)
            if at >= 0:
                self.started = True
                self.capture.add(bytes(self.prefix[at + len(self.line) :]))
                del self.prefix[at:]
            elif len(self.prefix) >= START_PREFIX_BYTES:
                self._searching = False
                del self.prefix[START_PREFIX_BYTES:]

    async def drain(self, stream: asyncio.StreamReader) -> None:
        while chunk := await stream.read(READ_CHUNK_BYTES):
            self.add(chunk)


async def _feed(stream: asyncio.StreamWriter, data: bytes) -> None:
    try:
        with suppress(BrokenPipeError, ConnectionResetError):
            stream.write(data)
            await stream.drain()
    finally:
        stream.close()


def _docker_argv(settings: Settings) -> list[str]:
    """The start of every docker command, so all of them reach the same daemon."""
    host = settings.sandbox_docker_host
    return ["docker", "--host", host] if host else ["docker"]


async def _docker(settings: Settings, *args: str) -> tuple[int, str, str]:
    """Run a short docker command. Returns (exit code, stdout, stderr)."""
    try:
        process = await asyncio.create_subprocess_exec(
            *_docker_argv(settings),
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=scrubbed_child_env(DOCKER_ENV_ALLOWLIST),
        )
    except OSError as exc:
        return UNAVAILABLE_EXIT_CODE, "", type(exc).__name__
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), DOCKER_COMMAND_TIMEOUT_SEC)
    except TimeoutError:
        return UNAVAILABLE_EXIT_CODE, "", "docker command timed out"
    finally:
        await close_process(process, KILL_WAIT_SEC)
    return (
        process.returncode,
        stdout.decode("utf-8", errors="replace"),
        stderr.decode("utf-8", errors="replace"),
    )


async def _remove(name: str, settings: Settings) -> None:
    code, _, stderr = await _docker(settings, "rm", "-f", name)
    if code != 0 and "No such container" not in stderr and "already in progress" not in stderr:
        logger.error("could not remove container %s: %s", name, stderr[:500])


async def _destroy(
    name: str, process: asyncio.subprocess.Process, io: asyncio.Future, settings: Settings
) -> None:
    """Kill the container by name, then the docker client, and leave nothing behind."""
    # The container may not exist yet, so repeat while the client is still running.
    for _ in range(KILL_ATTEMPTS):
        code, _, _ = await _docker(settings, "rm", "-f", name)
        done, _pending = await asyncio.wait({io}, timeout=KILL_WAIT_SEC)
        if done or code == UNAVAILABLE_EXIT_CODE:  # finished, or docker is not answering
            break
    # Also if something else still holds the client's pipes, which would keep io waiting.
    await close_process(process, KILL_WAIT_SEC)
    await asyncio.wait({io}, timeout=KILL_WAIT_SEC)
    if not io.done():
        io.cancel()
        await asyncio.wait({io})
    if not io.cancelled():
        io.exception()  # mark as retrieved
    await _remove(name, settings)


_swept = False


async def _remove_stale_containers(settings: Settings) -> None:
    """Once per process: remove stopped containers that an earlier run left behind.

    `--rm` and the backstop never apply to a container that was created but not
    started, for example because the process died in between.
    """
    global _swept
    if _swept:
        return
    _swept = True
    code, listing, _ = await _docker(
        settings, "ps", "-a", "--format", "{{.Names}}",
        "--filter", "status=created", "--filter", "status=exited", "--filter", "status=dead",
    )  # fmt: skip
    if code != 0:
        _swept = False  # docker did not answer: try again next time
        return
    names = [name for name in listing.split() if STALE_NAME.fullmatch(name)]
    if not names:
        return
    _, details, _ = await _docker(
        settings, "inspect", "--format", "{{.Name}} {{.Created}}", *names
    )
    for line in details.splitlines():
        try:
            name, created = line.split(maxsplit=1)
            age = time.time() - datetime.fromisoformat(created).timestamp()
        except ValueError:
            continue
        if age >= STALE_AFTER_SEC:
            # No -f: a container that is running after all is left alone.
            await _docker(settings, "rm", name.lstrip("/"))


async def _daemon_info(settings: Settings) -> dict | None:
    """`docker info`, or None if the daemon did not give a readable answer."""
    code, stdout, _ = await _docker(settings, "info", "--format", "{{json .}}")
    if code != 0:
        return None
    try:
        info = json.loads(stdout)
    except ValueError:
        return None
    return info if isinstance(info, dict) else None


def _is_rootless(info: dict) -> bool:
    options = info.get("SecurityOptions")
    return isinstance(options, list) and ROOTLESS_OPTION in options


def _rootless_problem(info: dict | None, settings: Settings) -> str | None:
    """Why this daemon does not meet SANDBOX_REQUIRE_ROOTLESS, or None if it does."""
    if info is None:
        return "docker info did not answer."
    if not _is_rootless(info):
        return "the daemon is not rootless."
    if info.get("CgroupDriver") in (None, "", "none"):
        return "the daemon has no cgroup driver, so resource limits are ignored."
    missing = [name for name in REQUIRED_LIMITS if info.get(name) is not True]
    if missing:
        return f"the daemon does not report these limits: {', '.join(missing)}."
    runtime = settings.sandbox_docker_runtime or info.get("DefaultRuntime")
    if runtime not in DEFAULT_RUNTIMES and not settings.sandbox_runtime_limits_verified:
        # The fields above describe the daemon, not what this runtime enforces.
        return (
            "the runtime is not runc; verify that it enforces the limits, then set"
            " SANDBOX_RUNTIME_LIMITS_VERIFIED=1."
        )
    return None


_warned_rootful = False


async def _daemon_problem(settings: Settings) -> str | None:
    """Checked before every run and health check; nothing about it is cached.

    Without the rootless requirement, only warns once that the daemon is rootful.
    """
    global _warned_rootful
    if settings.sandbox_require_rootless:
        problem = _rootless_problem(await _daemon_info(settings), settings)
        return problem and f"rootless Docker is required: {problem}"
    if not _warned_rootful:
        info = await _daemon_info(settings)
        if info is not None:
            _warned_rootful = True
            if not _is_rootless(info):
                logger.warning(
                    "the Docker daemon is not rootless: access to it is equivalent to root"
                    " on this host (see docs/sandbox_hardening.md)"
                )
    return None


class DockerSandboxProvider(SandboxProvider):
    provider_name = "docker"

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        wait_start = time.monotonic()
        # Read once, so that the cleanup of a run reaches the daemon that ran it.
        settings = await aget_settings()
        await _remove_stale_containers(settings)
        try:
            # Waiting for a slot does not count against the deadline.
            async with sandbox_slot_pool.acquire(settings=settings):
                return await self._run(request, settings)
        except (SandboxBusyError, OSError):
            return self._unavailable("sandbox container limit reached; try again later.", wait_start)

    async def _run(self, request: SandboxRequest, settings: Settings) -> SandboxResult:
        start = time.monotonic()
        if problem := await _daemon_problem(settings):
            return self._unavailable(problem, start)
        name = f"agentguard-{uuid4().hex}"
        runtime = settings.sandbox_docker_runtime
        marker = f"agentguard-start-{secrets.token_hex(16)}"
        out, err = _Capture(), _Capture()
        marked = _MarkedStream(marker, err)
        timed_out = False

        try:
            process = await asyncio.create_subprocess_exec(
                *_docker_argv(settings), "run", "--rm", "--name", name,
                *(("--runtime", runtime) if runtime else ()),
                *ISOLATION_FLAGS,
                *BLANK_PROXY_FLAGS,
                "-i", settings.sandbox_docker_image,
                *START_COMMAND, str(request.timeout_sec + BACKSTOP_GRACE_SEC),
                # -S: the first interpreter needs no site packages; the code's own does.
                "python3", "-I", "-S", "-u", "-c", START_SCRIPT, marker,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=scrubbed_child_env(DOCKER_ENV_ALLOWLIST),
            )  # fmt: skip
        except OSError as exc:
            return self._unavailable(f"cannot run docker ({type(exc).__name__}).", start)

        code = request.code.encode("utf-8", errors="surrogatepass")
        io = asyncio.gather(
            _feed(process.stdin, code),
            out.drain(process.stdout),
            marked.drain(process.stderr),
            process.wait(),
        )
        completed = False
        try:
            done, _pending = await asyncio.wait({io}, timeout=request.timeout_sec + HOST_GRACE_SEC)
            if done:
                io.result()
                completed = True
            else:
                timed_out = True
        finally:
            # Also runs when the caller cancels; shield so cleanup finishes.
            if not completed:
                await asyncio.shield(_destroy(name, process, io, settings))
            else:
                try:
                    if (
                        not marked.started
                        or process.returncode < 0
                        or process.returncode == UNAVAILABLE_EXIT_CODE
                    ):
                        # A client that failed or was killed may have left the container.
                        await asyncio.shield(_remove(name, settings))
                finally:
                    # wait() returns at once for a client that had already ended, even
                    # with its input unwritten, so the pipes may still be connected.
                    await asyncio.shield(close_process(process, KILL_WAIT_SEC))

        if not marked.started:  # the code is not known to have run
            detail = marked.prefix.decode("utf-8", errors="replace").strip()
            return self._unavailable(detail or "the container did not start.", start)
        exit_code = process.returncode
        if exit_code is not None and exit_code < 0:
            exit_code = 128 - exit_code
        return SandboxResult(
            provider=self.provider_name,
            stdout=out.text(),
            stderr=err.text(),
            truncated=out.truncated or err.truncated,
            exit_code=TIMEOUT_EXIT_CODE if timed_out else exit_code,
            duration_ms=int((time.monotonic() - start) * 1000),
            timed_out=timed_out,
        )

    async def health_check(self) -> bool:
        """True when the daemon is acceptable and has the runtime and the sandbox image."""
        settings = await aget_settings()
        await _remove_stale_containers(settings)
        if problem := await _daemon_problem(settings):
            logger.warning("Docker sandbox unavailable: %s", problem)
            return False
        if settings.sandbox_docker_runtime:
            info = await _daemon_info(settings)
            runtimes = info.get("Runtimes") if info else None
            if not isinstance(runtimes, dict) or settings.sandbox_docker_runtime not in runtimes:
                return False
        code, _, _ = await _docker(settings, "image", "inspect", settings.sandbox_docker_image)
        return code == 0

    def _unavailable(self, detail: str, start: float) -> SandboxResult:
        return SandboxResult(
            provider=self.provider_name,
            stdout="",
            stderr=f"Docker sandbox unavailable: {detail}"[:MAX_OUTPUT_CHARS],
            truncated=False,
            exit_code=UNAVAILABLE_EXIT_CODE,
            duration_ms=int((time.monotonic() - start) * 1000),
            timed_out=False,
        )
