import functools
import inspect
import multiprocessing.util
import os
import re
import shutil
import subprocess
import sys
import pytest
from core import auth, secrets
from tests.settings_marker import (
    ENV_FILE_VARIABLE, MARKER_DIR, MARKER_ENV_FILE, MARKER_NAME, REAL_ENV_FILES,
)

# The default PRESET3_SESSION_CAP_GBP, without the ambient environment. The project
# .env is never read: ENV_FILE_PATH points at the marker, and every child inherits it.
os.environ.pop(MARKER_NAME, None)  # the environment would hide the marker's line
os.environ[ENV_FILE_VARIABLE] = str(MARKER_ENV_FILE)
os.environ.pop("PRESET3_SESSION_CAP_GBP", None)


# Guard 1: a test that reads the project settings file in this process fails. The path
# is checked before it is opened, so this holds whether or not the file exists.
_ORIGINAL_READ_ENV_FILE = secrets.read_env_file


@functools.wraps(_ORIGINAL_READ_ENV_FILE)
def _guarded_read_env_file(path):
    if os.path.abspath(path) in REAL_ENV_FILES or os.path.realpath(path) in REAL_ENV_FILES:
        raise AssertionError(f"a test read the project settings file {path}; tests read only the marker")
    return _ORIGINAL_READ_ENV_FILE(path)


secrets.read_env_file = _guarded_read_env_file


# Guard 2: a child that is Python or a shell (or any shell=True child) fails before it
# starts when the ENV_FILE_PATH it would see is missing, blank, not absolute or the
# project .env. A shell counts because it may start Python. The value is taken from env
# when given, else from os.environ, which the child inherits. The program is looked up as
# the child would: in the child's PATH and working directory.
# It covers subprocess and asyncio (2a), multiprocessing (2b), and os.exec*, os.spawn*,
# os.posix_spawn and os.system (2c).
# Known limit: another program that then starts Python or a shell itself is not seen: a
# script started by its own name, or env, timeout or docker. The product starts docker and
# gcloud so, with a scrubbed environment on purpose. Nor is a copy or hard link of Python
# or a shell under another name, or a shell not named in _GUARDED_PROGRAM (ash, mksh,
# rbash, fish).
_ORIGINAL_POPEN_INIT = subprocess.Popen.__init__
_POPEN_SIGNATURE = inspect.signature(_ORIGINAL_POPEN_INIT)
_ORIGINAL_SPAWNV = multiprocessing.util.spawnv_passfds
_GUARDED_PROGRAM = re.compile(r"python[0-9.]*|(ba|da|k|z)?sh")


def _child_program(arguments) -> str | None:
    executable = arguments.get("executable")
    if executable is not None:
        return os.fsdecode(os.fspath(executable))
    args = arguments.get("args")
    if isinstance(args, (str, bytes, os.PathLike)):
        return os.fsdecode(os.fspath(args))
    try:
        return os.fsdecode(os.fspath(args[0]))
    except (TypeError, IndexError):
        return None


def _environment(env) -> dict[str, str]:
    if env is None:
        return dict(os.environ)
    return {os.fsdecode(key): os.fsdecode(value) for key, value in env.items()}


def _resolve(program: str, effective: dict[str, str], cwd: str) -> str:
    """The file a child in `cwd` would run for `program`."""
    if os.sep in program:
        return os.path.join(cwd, program)
    for directory in os.get_exec_path(effective):
        candidate = os.path.join(cwd, directory, program)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return program


def _is_guarded(program: str, effective: dict[str, str], cwd: str) -> bool:
    resolved = _resolve(program, effective, cwd)
    real = os.path.realpath(resolved)
    return real == os.path.realpath(sys.executable) or any(
        _GUARDED_PROGRAM.fullmatch(os.path.basename(path)) for path in (program, resolved, real)
    )


def _check_redirect(effective: dict[str, str], command) -> None:
    value = effective.get(ENV_FILE_VARIABLE)
    if value is not None:
        value = value.strip()  # as core.config.env_file_path reads it
    if value is None:
        problem = "missing"
    elif not value:
        problem = "blank"
    elif not os.path.isabs(value):
        problem = "not absolute"
    elif os.path.abspath(value) in REAL_ENV_FILES or os.path.realpath(value) in REAL_ENV_FILES:
        problem = "the project .env"
    else:
        return
    raise AssertionError(
        f"child process would read the project settings file: {ENV_FILE_VARIABLE} is {problem};"
        f" command: {command!r}"
    )


def _check_child(arguments) -> None:
    effective = _environment(arguments.get("env"))
    if not arguments.get("shell", False):
        program = _child_program(arguments)
        cwd = os.fsdecode(os.fspath(arguments.get("cwd") or "."))
        if program is None or not _is_guarded(program, effective, cwd):
            return
    _check_redirect(effective, arguments.get("args"))


# 2a
@functools.wraps(_ORIGINAL_POPEN_INIT)
def _guarded_popen_init(self, *args, **kwargs):
    try:
        bound = _POPEN_SIGNATURE.bind(self, *args, **kwargs)
    except TypeError:
        return _ORIGINAL_POPEN_INIT(self, *args, **kwargs)  # let Popen raise its own error
    _check_child(bound.arguments)
    return _ORIGINAL_POPEN_INIT(self, *args, **kwargs)


subprocess.Popen.__init__ = _guarded_popen_init


# 2b: the spawn and forkserver methods start Python here, with os.environ.
@functools.wraps(_ORIGINAL_SPAWNV)
def _guarded_spawnv(path, args, passfds):
    _check_redirect(dict(os.environ), args)
    return _ORIGINAL_SPAWNV(path, args, passfds)


multiprocessing.util.spawnv_passfds = _guarded_spawnv


# Whether the audit hooks below act. A hook cannot be removed, so pytest_unconfigure
# switches them off.
_guarding = True


# 2c: os.spawn* forks and then calls os.exec* in the child, where the refusal shows only
# as exit status 127. The event does not tell os.posix_spawnp, which searches this
# process's PATH, from os.posix_spawn, so a program is looked up in both PATHs. os.execve
# also takes a file descriptor, which has no name to go by: it always needs the redirect.
# Known limit: os.posix_spawn and os.execv take a bare name from the working directory,
# not from PATH. One can so be refused without the redirect because a PATH entry of that
# name is Python or a recognized shell, although the file it would run is another program.
def _check_direct_start(event, arguments):
    if not _guarding or event not in ("os.exec", "os.posix_spawn", "os.system"):
        return
    if event == "os.system":
        _check_redirect(dict(os.environ), arguments[0])
        return
    program, command, env = arguments
    effective = _environment(env)
    if isinstance(program, int) or any(
        _is_guarded(os.fsdecode(program), search, ".") for search in (effective, dict(os.environ))
    ):
        _check_redirect(effective, command)


sys.addaudithook(_check_direct_start)


# Guard 3: nor may other Python code in this process, such as a library, open the
# project .env by its path. The open is refused before it happens, even where the
# error is then caught and the test does not fail.
# Known limit: Python does not tell the hook an open's dir_fd, so a relative path is
# taken from the working directory. In the project root, os.open(".env", dir_fd=other) is
# refused although it names another file. Elsewhere, an open of the project .env through
# a dir_fd of the project root is not seen. Only sandbox/worker.py opens by dir_fd, and
# only directories, as it removes the files of a run.
def _refuse_project_env_file(event, arguments):
    if event != "open" or not _guarding or not isinstance(arguments[0], (str, bytes)):
        return
    try:
        path = os.path.abspath(os.fsdecode(arguments[0]))
    except OSError:  # a relative path in a working directory that was deleted
        return
    if path in REAL_ENV_FILES:
        raise AssertionError(f"a test opened the project settings file {path}; tests read only the marker")


sys.addaudithook(_refuse_project_env_file)


def pytest_unconfigure(config):
    global _guarding
    _guarding = False
    subprocess.Popen.__init__ = _ORIGINAL_POPEN_INIT
    multiprocessing.util.spawnv_passfds = _ORIGINAL_SPAWNV
    secrets.read_env_file = _ORIGINAL_READ_ENV_FILE
    shutil.rmtree(MARKER_DIR, ignore_errors=True)

# Role settings from the shell would change which model and rates the tests use.
ROLE_SETTINGS = tuple(
    f"{role}_{name}"
    for role in ("CLASSIFIER", "AGENT")
    for name in (
        "PROVIDER", "BASE_URL", "MODEL", "API_KEY", "INPUT_COST_PER_1M_USD",
        "OUTPUT_COST_PER_1M_USD", "TIMEOUT_SEC", "MAX_OUTPUT_TOKENS", "STRUCTURED_OUTPUT",
        "OUTPUT_LIMIT_PARAM", "TEMPERATURE", "REASONING_EFFORT", "NO_API_KEY", "FREE_MODEL",
        "RESERVE_INPUT_TOKENS",
    )
)
# As would where keys come from.
SECRET_SETTINGS = (
    *(name + ending for name in secrets.KEY_NAMES for ending in secrets.SOURCES),
    "SECRET_CACHE_TTL_SEC", "SECRET_PERMISSIONS_MODE", "SECRET_ALLOW_SYMLINK_FILES",
)


# Sandbox settings from the shell would change what the sandbox tests prove. To run
# the suite against another daemon or runtime, set AGENTGUARD_TEST_SANDBOX_<name>.
for name in ("DOCKER_HOST", "DOCKER_RUNTIME", "REQUIRE_ROOTLESS", "RUNTIME_LIMITS_VERIFIED"):
    chosen = os.environ.get(f"AGENTGUARD_TEST_SANDBOX_{name}")
    if chosen is None:
        os.environ.pop(f"SANDBOX_{name}", None)
    else:
        os.environ[f"SANDBOX_{name}"] = chosen


TIMING_SCALE_VARIABLE = "AGENTGUARD_CI_TIMING_SCALE"
MAX_TIMING_SCALE = 3.0


def parse_timing_scale(value: str | None) -> float:
    """The factor in `value`: 1 when unset, never below 1 or above the maximum."""
    scale = 1.0 if value is None else float(value)
    if not 1.0 <= scale <= MAX_TIMING_SCALE:
        raise ValueError(f"{TIMING_SCALE_VARIABLE} must be from 1 to {MAX_TIMING_SCALE:g}, not {value!r}")
    return scale


@pytest.fixture
def timing_scale() -> float:
    """Multiplies a wall-clock speed bound, for shared CI runners that are slower.

    CI sets AGENTGUARD_CI_TIMING_SCALE=3; unset, the bounds are as written. Use it
    only for speed targets, never for a timeout, a size limit or a security bound.
    """
    return parse_timing_scale(os.environ.get(TIMING_SCALE_VARIABLE))


@pytest.fixture(autouse=True)
def pin_default_preset3_cap(monkeypatch):
    monkeypatch.delenv("PRESET3_SESSION_CAP_GBP", raising=False)
    for name in ROLE_SETTINGS:
        monkeypatch.delenv(name, raising=False)
        for role in ("CLASSIFIER_FALLBACK", "AGENT_FALLBACK"):
            monkeypatch.delenv(f"{role}_{name.split('_', 1)[1]}", raising=False)
    for name in SECRET_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    secrets.clear_cache()
    monkeypatch.setenv("MODEL_MAX_RETRIES", "0")
    monkeypatch.delenv("MODEL_RETRY_BACKOFF_SEC", raising=False)
    monkeypatch.setenv(ENV_FILE_VARIABLE, str(MARKER_ENV_FILE))
    monkeypatch.delenv(MARKER_NAME, raising=False)


@pytest.fixture(autouse=True)
def test_authentication(monkeypatch, tmp_path):
    """Tests that are not about authentication run with it disabled.

    No test uses data/auth.db, and none inherits stdio trust from another.
    """
    monkeypatch.delenv("CONSOLE_SESSION_HOURS", raising=False)
    monkeypatch.setenv("AUTH_MODE", "disabled")
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setattr(auth, "_stdio", False)


LIMIT_SETTINGS = (
    "RATE_LIMIT_RPM",
    "RATE_LIMIT_BURST",
    "MAX_CONCURRENT_RUNS_PER_CLIENT",
    "RUN_LEASE_TTL_SEC",
    "SANDBOX_MAX_CONTAINERS",
    "SANDBOX_SLOT_WAIT_SEC",
    "MAX_REQUEST_BODY_BYTES",
)


@pytest.fixture(autouse=True)
def test_limits(monkeypatch, tmp_path):
    """Isolate rate/concurrency DB and sandbox slot lockfiles per test."""
    for name in LIMIT_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RATE_LIMIT_BURST", "1000")
    monkeypatch.setenv("RATE_LIMIT_RPM", "6000")
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "100")
    monkeypatch.setenv("LIMITS_DB_PATH", str(tmp_path / "limits.db"))
    monkeypatch.setenv("MODEL_SETTINGS_PATH", str(tmp_path / "model_settings.json"))
