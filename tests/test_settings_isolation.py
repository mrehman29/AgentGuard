"""Tests and their child processes never read the project settings file (#65).

Every check is positive and unique to this run: the process reports the marker's
per-run value, or shows an effect that names a per-test path written only into a
temporary settings file. A lost redirect reads nothing (no .env) or a real .env,
and neither can hold that value.
"""

import asyncio
import multiprocessing
import os
import re
import shlex
import subprocess
import sys
import time
import types
import uuid
from pathlib import Path

import httpx
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from core import auth, config, secrets
from core.config import PROJECT_ROOT
from tests.settings_marker import (
    ENV_FILE_VARIABLE, MARKER_ENV_FILE, MARKER_NAME, MARKER_VALUE, REAL_PROJECT_ROOT,
)

# Prints the marker's value as the child reads it.
REPORT = f"import core.config as c; print(c.read_env()[0].get({MARKER_NAME!r}))"
# Reports it on stderr and writes nothing to stdout, then waits for stdin to close.
STDIO_REPORT = (
    "import sys, core.config as c;"
    f" sys.stderr.write(str(c.read_env()[0].get({MARKER_NAME!r})) + '\\n'); sys.stderr.flush();"
    " sys.stdin.read()"
)


def test_the_test_process_reads_only_the_marker():
    assert os.environ[ENV_FILE_VARIABLE] == str(MARKER_ENV_FILE)
    assert not MARKER_ENV_FILE.resolve().is_relative_to(REAL_PROJECT_ROOT.resolve())
    assert MARKER_ENV_FILE.stat().st_mode & 0o777 == 0o600
    assert config.read_env()[0][MARKER_NAME] == MARKER_VALUE


async def asyncio_output(command: list[str]) -> str:
    child = await asyncio.create_subprocess_exec(*command, cwd=PROJECT_ROOT, stdout=subprocess.PIPE)
    output, _ = await asyncio.wait_for(child.communicate(), 60)
    assert child.returncode == 0
    return output.decode()


async def stdio_output(errlog) -> str:
    """The first line the child writes to `errlog`, through the real MCP SDK."""
    parameters = StdioServerParameters(
        command=sys.executable, args=["-c", STDIO_REPORT], cwd=str(PROJECT_ROOT), env=dict(os.environ)
    )
    async with stdio_client(parameters, errlog=errlog):
        # The child shares this file's offset, so each poll reads from the start.
        text = ""
        try:
            async with asyncio.timeout(30):
                while "\n" not in text:
                    errlog.flush()
                    errlog.seek(0)
                    text = errlog.read()
                    if "\n" not in text:
                        await asyncio.sleep(0.05)
        except TimeoutError:
            errlog.seek(0)
            pytest.fail(f"the stdio child reported nothing; its stderr: {errlog.read()!r}")
        errlog.seek(0, os.SEEK_END)
    return text


def child_output(style: str, tmp_path: Path) -> str:
    command = [sys.executable, "-c", REPORT]
    if style == "run":
        return subprocess.run(
            command, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60, check=True
        ).stdout
    if style in ("popen_environ", "popen_copy"):
        env = os.environ if style == "popen_environ" else dict(os.environ, X="1")
        with subprocess.Popen(command, cwd=PROJECT_ROOT, env=env, stdout=subprocess.PIPE, text=True) as child:
            output, _ = child.communicate(timeout=60)
        assert child.returncode == 0
        return output
    if style == "asyncio":
        return asyncio.run(asyncio_output(command))
    assert style == "mcp_stdio"
    with open(tmp_path / "errlog", "w+") as errlog:
        return asyncio.run(stdio_output(errlog))


@pytest.mark.parametrize("style", ["run", "popen_environ", "popen_copy", "asyncio", "mcp_stdio"])
def test_a_child_reads_only_the_marker(style, tmp_path):
    output = child_output(style, tmp_path)
    assert output.splitlines()[0] == MARKER_VALUE


def redirected(monkeypatch, tmp_path: Path, line: str) -> None:
    """A settings file of this test's own, holding only `line`, for every child."""
    monkeypatch.delenv("SQLITE_DB_PATH", raising=False)
    monkeypatch.delenv("AUTH_DB_PATH", raising=False)
    path = tmp_path / "settings.env"
    path.write_text(line + "\n", encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv(ENV_FILE_VARIABLE, str(path))


async def stdio_check_action(parameters: StdioServerParameters) -> dict:
    async with asyncio.timeout(60), stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(
                "guard_check_action",
                {"tool_name": "execute_python", "args_json": '{"code": "rm -rf /"}', "session_id": "s"},
            )
            return result.structuredContent


def uvicorn_config(cwd: Path, log: Path) -> dict:
    """GET /api/config from the real web server, started in `cwd` as README.md says.

    The system picks the port, and the server logs it once it has started.
    """
    command = [
        sys.executable, "-m", "uvicorn", "app.main:app", "--app-dir", str(PROJECT_ROOT),
        "--host", "127.0.0.1", "--port", "0", "--no-use-colors",
    ]
    with log.open("w") as stream:
        server = subprocess.Popen(command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 60
        while not (found := re.search(r"running on (http://127\.0\.0\.1:[1-9]\d*) ", log.read_text())):
            assert server.poll() is None and time.monotonic() < deadline, log.read_text()[-2000:]
            time.sleep(0.05)
        return httpx.get(f"{found[1]}/api/config", trust_env=False, timeout=30).raise_for_status().json()
    finally:
        server.terminate()
        try:
            server.wait(20)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


@pytest.mark.parametrize("entry_point", ["storage", "auth", "mcp_stdio", "uvicorn"])
def test_entry_points_read_the_redirected_file(entry_point, monkeypatch, tmp_path):
    if entry_point == "storage":
        ledger = tmp_path / f"ledger-{uuid.uuid4().hex}.db"
        redirected(monkeypatch, tmp_path, f"SQLITE_DB_PATH={ledger}")
        done = subprocess.run(
            [sys.executable, "-m", "core.storage", "migrate"],
            cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60,
        )
        assert done.returncode != 0
        assert f"Database does not exist: {ledger}" in done.stderr
    elif entry_point == "auth":
        conftest_keys = Path(os.environ["AUTH_DB_PATH"])
        keys = tmp_path / f"keys-{uuid.uuid4().hex}.db"
        redirected(monkeypatch, tmp_path, f"AUTH_DB_PATH={keys}")
        done = subprocess.run(
            [sys.executable, "-m", "core.auth", "create", "carol"],
            cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60,
        )
        assert done.returncode == 0, done.stderr
        assert auth.KEY_PATTERN.fullmatch(done.stdout.strip())
        assert keys.is_file()
        assert not conftest_keys.exists()
    elif entry_point == "uvicorn":
        ledger = tmp_path / f"ledger-{uuid.uuid4().hex}.db"
        redirected(monkeypatch, tmp_path, f"SQLITE_DB_PATH={ledger}\nAUTH_DB_PATH={tmp_path / 'keys.db'}")
        # Started beside a hostile .env, which must not be read either (#93).
        assert uvicorn_config(directory_with_dotenv(tmp_path), tmp_path / "uvicorn.log")["presets"]
        assert ledger.is_file()
    else:
        ledger = tmp_path / f"ledger-{uuid.uuid4().hex}.db"
        redirected(monkeypatch, tmp_path, f"SQLITE_DB_PATH={ledger}")
        parameters = StdioServerParameters(
            command=sys.executable,
            args=[str(PROJECT_ROOT / "app" / "mcp_stdio.py")],
            cwd=str(PROJECT_ROOT),
            env=dict(os.environ),
        )
        assert asyncio.run(stdio_check_action(parameters))["decision"] == "BLOCK"
        assert ledger.is_file()


def test_reading_the_project_settings_file_fails_the_test():
    with pytest.raises(AssertionError, match="project settings file"):
        secrets.read_env_file(str(REAL_PROJECT_ROOT / ".env"))


def guarded(error: BaseException) -> bool:
    """Whether Guard 2's error is `error` or inside it."""
    if isinstance(error, AssertionError):
        return ENV_FILE_VARIABLE in str(error)
    if isinstance(error, BaseExceptionGroup):
        return any(guarded(inner) for inner in error.exceptions)
    return guarded(error.__cause__) if error.__cause__ is not None else False


async def stdio_without_env(parameters: StdioServerParameters) -> None:
    async with asyncio.timeout(30), stdio_client(parameters):
        pass


def test_a_python_child_without_the_redirect_fails_the_test(tmp_path):
    scrubbed = {"PATH": os.environ["PATH"]}
    started = tmp_path / "started"
    code = f"open({str(started)!r}, 'w').close()"
    shapes = {
        "positional list": lambda: subprocess.Popen([sys.executable, "-c", code], env=scrubbed),
        "keyword args": lambda: subprocess.Popen(args=[sys.executable, "-c", code], env=scrubbed),
        "tuple": lambda: subprocess.Popen((sys.executable, "-c", code), env=scrubbed),
        "PathLike first element": lambda: subprocess.Popen([Path(sys.executable), "-c", code], env=scrubbed),
        "bare str program": lambda: subprocess.Popen(sys.executable, env=scrubbed, stdin=subprocess.DEVNULL),
        "bare Path program": lambda: subprocess.Popen(Path(sys.executable), env=scrubbed, stdin=subprocess.DEVNULL),
        "executable": lambda: subprocess.Popen(["anything", "-c", code], executable=sys.executable, env=scrubbed),
        "shell=True": lambda: subprocess.Popen(f"{sys.executable} -c pass", shell=True, env=scrubbed),
        "subprocess.run": lambda: subprocess.run([sys.executable, "-c", code], env=scrubbed),
    }
    for shape, start in shapes.items():
        with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
            start()
        assert not started.exists(), shape

    with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
        asyncio.run(asyncio.create_subprocess_exec(sys.executable, "-c", code, env=scrubbed))

    # No env: the SDK's default environment drops ENV_FILE_PATH.
    parameters = StdioServerParameters(command=sys.executable, args=["-c", code])
    with pytest.raises(BaseException) as caught:
        asyncio.run(stdio_without_env(parameters))
    assert guarded(caught.value), f"stdio_client without env: {caught.value!r}"
    assert not started.exists()


def test_other_children_with_a_scrubbed_environment_are_allowed():
    scrubbed = {"PATH": os.environ["PATH"]}
    assert subprocess.run(["true"], env=scrubbed, timeout=60).returncode == 0


def test_a_shell_child_without_the_redirect_fails_the_test(tmp_path):
    scrubbed = {"PATH": os.environ["PATH"]}
    (tmp_path / "with space").mkdir()
    started = tmp_path / "with space" / "started"
    script = f": >{shlex.quote(str(started))}"
    link = tmp_path / "tool"
    link.symlink_to("/bin/sh")
    refused = [scrubbed, *(dict(scrubbed, ENV_FILE_PATH=x) for x in blank_or_project_redirects(tmp_path))]
    for program in ("sh", "bash", "/bin/sh", str(link)):
        for env in refused:
            with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
                subprocess.run([program, "-c", script], env=env, timeout=60)
        with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
            asyncio.run(asyncio.create_subprocess_exec(program, "-c", script, env=scrubbed))
        assert not started.exists(), program
    env = dict(scrubbed, ENV_FILE_PATH=str(MARKER_ENV_FILE))
    assert subprocess.run(["sh", "-c", script], env=env, timeout=60).returncode == 0
    assert started.exists()


def test_the_program_is_looked_up_as_the_child_would(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "tool").symlink_to(sys.executable)  # no name to go by
    for program, path, cwd in (
        ("./tool", os.environ["PATH"], tmp_path / "bin"),
        ("bin/tool", os.environ["PATH"], tmp_path),
        ("tool", "bin", tmp_path),
        ("tool", ":/usr/bin", str(tmp_path / "bin")),  # an empty entry is the working directory
        ("tool", ".", os.fsencode(tmp_path / "bin")),
    ):
        with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
            subprocess.run([program, "-c", "pass"], env={"PATH": path}, cwd=cwd, timeout=60)


@pytest.mark.parametrize("start", ["posix_spawn", "system", "spawnve"])
def test_a_direct_start_without_the_redirect_is_refused(start, monkeypatch, tmp_path):
    started = tmp_path / "started"
    command = [sys.executable, "-c", f"open({str(started)!r}, 'w').close()"]
    if start == "spawnve":  # os.execve, in a forked child: the refusal is its exit status
        # 127 is any failed start, so the same call must work with the redirect.
        allowed = {ENV_FILE_VARIABLE: str(MARKER_ENV_FILE)}
        assert os.spawnve(os.P_WAIT, sys.executable, command, allowed) == 0
        assert started.exists()
        started.unlink()
        assert os.spawnve(os.P_WAIT, sys.executable, command, {}) == 127
    elif start == "posix_spawn":
        with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
            os.waitpid(os.posix_spawn(sys.executable, command, {}), 0)
    else:
        monkeypatch.delenv(ENV_FILE_VARIABLE)
        with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
            os.system(f": >{started}")
    assert not started.exists()


def test_a_program_in_this_process_path_needs_the_redirect(monkeypatch, tmp_path):
    """os.posix_spawnp searches the parent's PATH, whatever PATH the child is given."""
    (tmp_path / "tool").symlink_to(sys.executable)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=os.pathsep)
    started = tmp_path / "started"
    command = [sys.executable, "-c", f"open({str(started)!r}, 'w').close()"]
    child = {"PATH": "/usr/bin:/bin"}
    with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
        os.waitpid(os.posix_spawnp("tool", command, child), 0)
    assert not started.exists()
    child[ENV_FILE_VARIABLE] = str(MARKER_ENV_FILE)
    _, status = os.waitpid(os.posix_spawnp("tool", command, child), 0)
    assert status == 0 and started.exists()


def test_a_program_given_as_a_descriptor_needs_the_redirect(tmp_path):
    started = tmp_path / "started"
    command = [sys.executable, "-c", f"open({str(started)!r}, 'w').close()"]
    program = os.open(sys.executable, os.O_RDONLY)
    try:
        # os.execve(program, ...) in a forked child, where any error is status 127.
        assert os.spawnve(os.P_WAIT, program, command, {}) == 127
        assert not started.exists()
        allowed = {ENV_FILE_VARIABLE: str(MARKER_ENV_FILE)}
        assert os.spawnve(os.P_WAIT, program, command, allowed) == 0
        assert started.exists()
    finally:
        os.close(program)


def spawned(monkeypatch, code: str) -> multiprocessing.process.BaseProcess:
    # The child imports the parent's main module again, which would be whatever started
    # pytest: an empty one stands in for it.
    monkeypatch.setitem(sys.modules, "__main__", types.ModuleType("__main__"))
    return multiprocessing.get_context("spawn").Process(target=exec, args=(code,))


def test_a_multiprocessing_child_reads_only_the_marker(monkeypatch, tmp_path):
    seen = tmp_path / "seen"
    child = spawned(
        monkeypatch,
        "import core.config as c, pathlib;"
        f" pathlib.Path({str(seen)!r}).write_text(str(c.read_env()[0].get({MARKER_NAME!r})))",
    )
    child.start()
    try:
        child.join(60)
        assert child.exitcode == 0
    finally:
        if child.is_alive():
            child.kill()
            child.join()
    assert seen.read_text() == MARKER_VALUE


def test_a_multiprocessing_child_without_the_redirect_fails_the_test(monkeypatch, tmp_path):
    started = tmp_path / "started"
    monkeypatch.delenv(ENV_FILE_VARIABLE)
    with pytest.raises(AssertionError, match=ENV_FILE_VARIABLE):
        spawned(monkeypatch, f"open({str(started)!r}, 'w').close()").start()
    assert not started.exists()


def blank_or_project_redirects(tmp_path: Path) -> list[str]:
    link = tmp_path / "link.env"
    link.symlink_to(REAL_PROJECT_ROOT / ".env")  # dangling where there is no .env: still that path
    return ["", "   ", "relative.env", str(REAL_PROJECT_ROOT / ".env"), str(link)]


def test_an_explicit_blank_or_project_redirect_fails_the_test(tmp_path):
    for value in blank_or_project_redirects(tmp_path):
        env = dict(os.environ, ENV_FILE_PATH=value)
        with pytest.raises(AssertionError, match=re.escape(ENV_FILE_VARIABLE)):
            subprocess.Popen([sys.executable, "-c", "pass"], env=env)
        with pytest.raises(AssertionError, match=re.escape(ENV_FILE_VARIABLE)):
            subprocess.Popen(f"{sys.executable} -c pass", shell=True, env=env)


def test_a_project_redirect_padded_with_whitespace_fails_the_test():
    # The product strips the value, so each of these selects the project .env.
    real = str(REAL_PROJECT_ROOT / ".env")
    for value in (real + " ", " " + real, "\t " + real + " \t"):
        env = dict(os.environ, ENV_FILE_PATH=value)
        with pytest.raises(AssertionError, match="is the project .env"):
            subprocess.Popen([sys.executable, "-c", "pass"], env=env)
        with pytest.raises(AssertionError, match="is the project .env"):
            subprocess.Popen(f"{sys.executable} -c pass", shell=True, env=env)


def test_an_inherited_blank_or_missing_redirect_fails_the_test(monkeypatch):
    for shell in (False, True):
        command = f"{sys.executable} -c pass" if shell else [sys.executable, "-c", "pass"]
        monkeypatch.setenv(ENV_FILE_VARIABLE, "  ")
        with pytest.raises(AssertionError, match="blank"):
            subprocess.run(command, shell=shell, timeout=60)
        monkeypatch.delenv(ENV_FILE_VARIABLE)
        with pytest.raises(AssertionError, match="missing"):
            subprocess.run(command, shell=shell, timeout=60)


# Logs each open of a file named .env, then runs the code in argv[2].
TRACED = (
    "import os, sys\n"
    "log = os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND)\n"
    "def hook(event, arguments):\n"
    "    if event == 'open' and isinstance(arguments[0], (str, bytes)):\n"
    "        path = os.fsdecode(arguments[0])\n"
    "        if os.path.basename(path) == '.env':\n"
    "            os.write(log, (path + '\\n').encode())\n"
    "sys.addaudithook(hook)\n"
    "exec(sys.argv[2])\n"
)
IMPORT_ROOT = f"import sys; sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
LIBRARY_READ = (
    "import mcp.server.fastmcp.server as s; s.Settings.model_config['env_file'] = '.env'; s.FastMCP('x')"
)
COLLECT = (
    "import pytest, sys; sys.exit(pytest.main(['--collect-only', '-q', '-p', 'no:cacheprovider',"
    f" '-c', {str(PROJECT_ROOT / 'pytest.ini')!r}, {str(PROJECT_ROOT / 'tests')!r}]))"
)


def directory_with_dotenv(tmp_path: Path) -> Path:
    """A working directory whose .env stops any FastMCP that parses it."""
    directory = tmp_path / "cwd"
    directory.mkdir()
    (directory / ".env").write_text(f"FASTMCP_DEPENDENCIES=canary-{uuid.uuid4().hex}\n", encoding="utf-8")
    return directory


def traced(code: str, tmp_path: Path) -> tuple[subprocess.CompletedProcess, str]:
    log = tmp_path / "opened"
    log.touch()
    done = subprocess.run(
        [sys.executable, "-c", TRACED, str(log), code],
        cwd=directory_with_dotenv(tmp_path), capture_output=True, text=True, timeout=120,
    )
    return done, log.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "code",
    [IMPORT_ROOT + "import app.mcp_server", IMPORT_ROOT + "import app.main", COLLECT],
    ids=["mcp_server", "main", "collection"],
)
def test_no_dotenv_in_the_working_directory_is_opened(code, tmp_path):
    done, opened = traced(code, tmp_path)
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    assert opened == ""


def test_the_trace_sees_the_library_open_a_dotenv(tmp_path):
    done, opened = traced(LIBRARY_READ, tmp_path)
    assert done.returncode != 0 and "SettingsError" in done.stderr
    assert opened == ".env\n"


def test_stdio_ignores_fastmcp_lines_in_any_settings_file(monkeypatch, tmp_path):
    ledger = tmp_path / f"ledger-{uuid.uuid4().hex}.db"
    redirected(monkeypatch, tmp_path, f"SQLITE_DB_PATH={ledger}\nFASTMCP_DEPENDENCIES=not-json")
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[str(PROJECT_ROOT / "app" / "mcp_stdio.py")],
        cwd=str(directory_with_dotenv(tmp_path)),
        env=dict(os.environ),
    )
    assert asyncio.run(stdio_check_action(parameters))["decision"] == "BLOCK"
    assert ledger.is_file()


@pytest.mark.parametrize("opener", [open, lambda path: os.open(path, os.O_RDONLY)], ids=["open", "os.open"])
def test_opening_the_project_settings_file_fails_the_test(opener):
    with pytest.raises(AssertionError, match="project settings file"):
        opener(str(REAL_PROJECT_ROOT / ".env"))


def test_a_relative_open_with_dir_fd_is_taken_from_the_working_directory(monkeypatch, tmp_path):
    """Guard 3's known limit: an audit hook is not told the dir_fd, so it refuses this."""
    (tmp_path / ".env").write_text("X=1\n", encoding="utf-8")
    directory = os.open(tmp_path, os.O_RDONLY)
    try:
        monkeypatch.chdir(REAL_PROJECT_ROOT)
        with pytest.raises(AssertionError, match="project settings file"):
            os.open(".env", os.O_RDONLY, dir_fd=directory)
    finally:
        os.close(directory)
