"""HTTP sandbox worker that runs inside the sandbox image (PLAN.md B.1).

Standalone: the image holds only this file, so it defines its own models and
limits. tests/test_sandboxes.py keeps them equal to the frozen contracts.
The container must hold no secret: the code run here is untrusted. It runs under
the worker's user id, so before it starts it loses the system calls that would let
it use the network, keep state for a later request or change the worker (see
build_filter). Requests from inside the instance are also refused (_RequestGate).
docs/sandbox_hardening.md describes what this covers and what it does not.
"""

import ctypes
import errno
import ipaddress
import json
import logging
import os
import platform
import resource
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import asynccontextmanager, suppress
from typing import NamedTuple

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.background import BackgroundTask

MAX_CODE_CHARS = 20_000
MAX_OUTPUT_CHARS = 16 * 1024
TIMEOUT_EXIT_CODE = 124
READ_CHUNK_BYTES = 64 * 1024
CLEANUP_DEADLINE_SEC = 2.0
# The largest valid request: every character of the code escaped as a JSON surrogate pair.
MAX_BODY_BYTES = 12 * MAX_CODE_CHARS + 1024
# Local testing only. The image and the deployment must never set these two.
ALLOW_LOCAL_ENV = "AGENTGUARD_WORKER_ALLOW_LOCAL"
ALLOW_EGRESS_ENV = "AGENTGUARD_WORKER_ALLOW_EGRESS"  # drops only the network rules
# Set by the Dockerfile: purge the scratch directories and limit the code.
IMAGE_ENV = "AGENTGUARD_WORKER_IMAGE"
IMAGE_UID = 65534
# Everywhere the image's user can leave a file. Only its own entries are removed.
PURGE_ROOTS = ("/tmp", "/var/tmp", "/run/lock", "/dev/shm", "/dev/mqueue")
PURGE_DEADLINE_SEC = CLEANUP_DEADLINE_SEC
LAUNCH_DEADLINE_SEC = 5.0
# Set on the code only. Per process, except NPROC which counts the user's processes.
CODE_LIMITS = {
    "RLIMIT_DATA": 512 * 1024 * 1024,  # not AS, which stops ordinary threaded code
    # Also the default size of a thread's stack, which counts as data. Some runtimes start
    # containers with 64 MB: eight threads would use up the data limit.
    "RLIMIT_STACK": 8 * 1024 * 1024,
    "RLIMIT_FSIZE": 32 * 1024 * 1024,
    "RLIMIT_NOFILE": 1024,
    "RLIMIT_NPROC": 128,
    "RLIMIT_CORE": 0,
}

PR_SET_DUMPABLE = 4
PR_SET_SECCOMP = 22
PR_SET_CHILD_SUBREAPER = 36
PR_SET_NO_NEW_PRIVS = 38

logger = logging.getLogger(__name__)

# One execution at a time: cleanup kills every descendant of this process.
# A second request is refused, not queued. This is not a defence against the code
# being run: _RequestGate is.
_run_lock = threading.Lock()


class ExecuteRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    code: str = Field(max_length=MAX_CODE_CHARS)
    timeout_sec: int = Field(default=5, ge=1, le=5)


class ExecuteResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    provider: str
    stdout: str = Field(max_length=MAX_OUTPUT_CHARS)
    stderr: str = Field(max_length=MAX_OUTPUT_CHARS)
    truncated: bool
    exit_code: int
    duration_ms: int = Field(ge=0)
    timed_out: bool
    secrets_redacted: int = Field(default=0, ge=0)


class _Capture:
    """Keeps the first bytes of a stream and discards the rest."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.truncated = False

    def drain(self, stream) -> None:
        while chunk := stream.read(READ_CHUNK_BYTES):
            room = MAX_OUTPUT_CHARS - len(self.data)
            self.data += chunk[:room]
            self.truncated = self.truncated or len(chunk) > room

    def text(self) -> str:
        return self.data.decode("utf-8", errors="replace")


def _harden() -> None:
    """Linux process settings. Untrusted code runs under the same user id."""
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    for option, value in (
        (PR_SET_DUMPABLE, 0),  # no ptrace or /proc/<pid>/mem access to the worker
        (PR_SET_NO_NEW_PRIVS, 1),  # set-uid binaries gain nothing
        (PR_SET_CHILD_SUBREAPER, 1),  # orphans stay our descendants, so we can kill them
    ):
        if prctl(option, value, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), f"prctl({option}) failed")


# --- the system call filter (x86_64) ---

_AUDIT_ARCH_X86_64 = 0xC000003E
_X32_SYSCALL_BIT = 0x40000000
_BPF_LOAD, _BPF_JEQ, _BPF_JGE, _BPF_RETURN = 0x20, 0x15, 0x35, 0x06
_SECCOMP_ALLOW = 0x7FFF0000
_SECCOMP_EPERM = 0x00050000 | errno.EPERM
_SECCOMP_KILL_PROCESS = 0x80000000


class _Rule(NamedTuple):
    number: int
    # The call is allowed only if each (argument index, value) matches; empty: never.
    allowed: tuple[tuple[int, int], ...] = ()
    network: bool = False  # dropped by ALLOW_EGRESS_ENV


_OWN_PROCESS = ((0, 0),)  # the pid argument is 0: the caller itself
_UNIX_ONLY = ((0, int(socket.AF_UNIX)),)

SYSCALL_RULES = {
    # Changing other processes of the same user, the worker above all.
    "prlimit64": _Rule(302, _OWN_PROCESS),
    "sched_setaffinity": _Rule(203, _OWN_PROCESS),
    "sched_setscheduler": _Rule(144, _OWN_PROCESS),
    "sched_setparam": _Rule(142, _OWN_PROCESS),
    "sched_setattr": _Rule(314, _OWN_PROCESS),
    "setpriority": _Rule(141, ((0, 0), (1, 0))),  # PRIO_PROCESS, self
    "ioprio_set": _Rule(251, ((0, 1), (1, 0))),  # IOPRIO_WHO_PROCESS, self
    # Network.
    "socket": _Rule(41, _UNIX_ONLY, network=True),
    "socketpair": _Rule(53, _UNIX_ONLY, network=True),
    "io_uring_setup": _Rule(425, network=True),  # can create sockets by itself
    # State that outlives a process, and kernel surface the code has no use for.
    "shmget": _Rule(29),
    "semget": _Rule(64),
    "msgget": _Rule(68),
    "mq_open": _Rule(240),
    "add_key": _Rule(248),
    "request_key": _Rule(249),
    "keyctl": _Rule(250),
    "bpf": _Rule(321),
}


def build_filter(rules: dict[str, _Rule]) -> bytes:
    """A classic BPF program: EPERM for refused calls, death for other call ABIs."""

    def op(code: int, value: int, if_true: int = 0, if_false: int = 0) -> bytes:
        return struct.pack("=HBBI", code, if_true, if_false, value)

    program = [
        op(_BPF_LOAD, 4),  # seccomp_data.arch
        op(_BPF_JEQ, _AUDIT_ARCH_X86_64, if_true=1),
        op(_BPF_RETURN, _SECCOMP_KILL_PROCESS),
        op(_BPF_LOAD, 0),  # seccomp_data.nr
        op(_BPF_JGE, _X32_SYSCALL_BIT, if_false=1),
        op(_BPF_RETURN, _SECCOMP_KILL_PROCESS),
    ]
    for rule in rules.values():
        body = []
        for position, (argument, value) in enumerate(rule.allowed):
            remaining = len(rule.allowed) - position - 1
            # The low half of the 64-bit argument: all the kernel reads for these.
            body.append(op(_BPF_LOAD, 16 + 8 * argument))
            body.append(op(_BPF_JEQ, value, if_false=2 * remaining + 1))
        if rule.allowed:
            body.append(op(_BPF_RETURN, _SECCOMP_ALLOW))
        body.append(op(_BPF_RETURN, _SECCOMP_EPERM))
        program.append(op(_BPF_LOAD, 0))
        program.append(op(_BPF_JEQ, rule.number, if_false=len(body)))
        program += body
    program.append(op(_BPF_RETURN, _SECCOMP_ALLOW))
    return b"".join(program)


# --- how the code is started ---

# Runs between the worker and the code. It reports b"R" on the status pipe only
# when everything is in place; the pipe closes when the code's interpreter starts.
LAUNCHER = r"""
import ctypes, json, os, resource, sys
status = int(sys.argv[1])
try:
    spec = json.loads(sys.argv[2])
    libc = ctypes.CDLL(None, use_errno=True)

    def prctl(option, first, second=None):
        zero = ctypes.c_ulong(0)
        second = zero if second is None else second
        if libc.prctl(option, ctypes.c_ulong(first), second, zero, zero) != 0:
            raise OSError(ctypes.get_errno(), "prctl failed")

    prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
    for name, value in spec["limits"].items():
        number = getattr(resource, name)
        hard = resource.getrlimit(number)[1]
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)  # a hard limit that is already lower stays
        resource.setrlimit(number, (value, value))
    if spec["filter"]:
        raw = bytes.fromhex(spec["filter"])

        class Program(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.c_void_p)]

        buffer = ctypes.create_string_buffer(raw, len(raw))
        program = Program(len(raw) // 8, ctypes.addressof(buffer))
        prctl(22, 2, ctypes.byref(program))  # PR_SET_SECCOMP, filter mode
    os.set_inheritable(status, False)
    os.write(status, b"R")
    os.execve(spec["argv"][0], spec["argv"], {})
except BaseException:
    try:
        os.write(status, b"F")
    finally:
        os._exit(70)
"""
CODE_ARGV = [sys.executable, "-I", "-u", "-"]  # the code arrives on stdin
PROBE_ARGV = list(CODE_ARGV)  # the self-test's own copy


class _LaunchFailed(Exception):
    """The code was not started with its restrictions in place."""


class _Mode(NamedTuple):
    image: bool  # purge the scratch directories and limit the code
    filtered: bool
    rules: dict[str, _Rule]


_mode: _Mode | None = None  # set at startup


def _architecture() -> str:
    machine = platform.machine()
    return "x86_64" if machine in ("x86_64", "AMD64") and sys.maxsize > 2**32 else machine


def _select_mode() -> _Mode:
    """Decide the protections from the environment; refuse an image that cannot have them."""
    image = os.environ.get(IMAGE_ENV) == "1"
    x86 = _architecture() == "x86_64"
    if image and os.getuid() != IMAGE_UID:
        raise RuntimeError(f"the worker image must run as user {IMAGE_UID}")
    if image and not x86:
        raise RuntimeError("the worker image needs x86_64 for its system call filter")
    if not image:
        logger.warning("%s is not set: no scratch purge and no limits on the code", IMAGE_ENV)
    if not x86:
        logger.error("no system call filter on %s: code is NOT restricted", _architecture())
    for name in (ALLOW_LOCAL_ENV, ALLOW_EGRESS_ENV):
        if name in os.environ:
            logger.error("%s is set: for local testing only, never in a deployment", name)
    rules = dict(SYSCALL_RULES)
    if os.environ.get(ALLOW_EGRESS_ENV) == "1":
        rules = {name: rule for name, rule in rules.items() if not rule.network}
    return _Mode(image, x86, rules)


def _launch(argv: list[str], limits: dict[str, int], program: bytes, **options):
    """Start argv through the launcher. Returns the process and the status pipe."""
    status, report = os.pipe()
    spec = {"argv": argv, "limits": limits, "filter": program.hex()}
    try:
        process = subprocess.Popen(
            [sys.executable, "-I", "-u", "-c", LAUNCHER, str(report), json.dumps(spec)],
            pass_fds=(report,),
            env={},
            start_new_session=True,
            **options,
        )
    except BaseException:
        os.close(status)
        raise
    finally:
        os.close(report)
    return process, status


def _wait_ready(status: int) -> bool:
    """True only for exactly b"R" followed by end of file, within the deadline."""
    deadline = time.monotonic() + LAUNCH_DEADLINE_SEC
    received = b""
    try:
        while len(received) <= 1:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([status], [], [], remaining)[0]:
                return False
            if not (chunk := os.read(status, 16)):
                return received == b"R"
            received += chunk
        return False
    finally:
        os.close(status)


# --- the startup self-test ---

# Harmless if unfiltered: apart from the two IP sockets, which are discarded with
# the probe process, each call would fail with some error other than EPERM, or
# only repeat a setting.
SELF_TEST_PROBE = r"""
import ctypes, json, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

def call(*args):
    values = [ctypes.c_long(a) if isinstance(a, int) else a for a in args]
    return 0 if libc.syscall(*values) >= 0 else ctypes.get_errno()

parent, nobody = os.getppid(), 0x7FFFFFFF
probes = {
    "prlimit64": [call(302, parent, 7, None, ctypes.create_string_buffer(16))],
    "sched_setaffinity": [call(203, parent, 0, None)],
    "sched_setscheduler": [call(144, parent, 0, None)],
    "sched_setparam": [call(142, parent, None)],
    "sched_setattr": [call(314, parent, None, 0)],
    "setpriority": [call(141, 99, 0, 0), call(141, 0, nobody, 0)],
    "ioprio_set": [call(251, 99, 0, 0), call(251, 1, nobody, 0)],
    "socket": [call(41, 2, 1, 0)],
    "socketpair": [call(53, 2, 1, 0, None)],
    "io_uring_setup": [call(425, 0, None)],
    "shmget": [call(29, 0, 0, 0)],
    "semget": [call(64, 0, -1, 0)],
    "msgget": [call(68, 0x41676B, 0)],
    "mq_open": [call(240, None, 0, 0, None)],
    "add_key": [call(248, None, None, None, 0, 0)],
    "request_key": [call(249, None, None, None, 0)],
    "keyctl": [call(250, -1, 0, 0, 0, 0)],
    "bpf": [call(321, -1, None, 0)],
}
status = dict(line.split(":", 1) for line in open("/proc/self/status"))
print(json.dumps({
    "probes": probes,
    "unix_socket": call(41, 1, 1, 0),
    "seccomp": status["Seccomp"].strip(),
    "filters": status.get("Seccomp_filters", "").strip(),
}))
"""
# Each must die before its call returns. "ready" shows the probe got that far.
X32_PROBE = r"""
import ctypes
print("ready", flush=True)
ctypes.CDLL(None).syscall(ctypes.c_long(0x40000000 | 39))
"""
INT80_PROBE = r"""
import ctypes, mmap
page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
page.write(bytes.fromhex("b814000000cd80c3"))  # mov eax, 20 (getpid); int 0x80; ret
function = ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(page)))
print("ready", flush=True)
function()
"""


def _probe(mode: _Mode, source: str) -> tuple[int, bytes]:
    """Run a probe exactly as code is run. Returns (exit code, stdout)."""
    process, status = _launch(
        PROBE_ARGV,
        {"RLIMIT_CORE": 0},
        build_filter(mode.rules),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_ready(status):
            raise RuntimeError("self-test: the launcher did not become ready")
        stdout, _ = process.communicate(source.encode(), timeout=LAUNCH_DEADLINE_SEC)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    return process.returncode, stdout


def _self_test(mode: _Mode) -> None:
    """Refuse to serve unless every active rule is seen to work."""
    with open("/proc/self/status") as own:
        status = dict(line.split(":", 1) for line in own)
    code, stdout = _probe(mode, SELF_TEST_PROBE)
    if code != 0:
        raise RuntimeError(f"self-test: the probe exited with {code}")
    report = json.loads(stdout)
    for name in mode.rules:
        results = report["probes"].get(name)
        if not results or any(result != errno.EPERM for result in results):
            raise RuntimeError(f"self-test: {name} is not refused (errno {results})")
    if report["unix_socket"] != 0:
        raise RuntimeError("self-test: AF_UNIX sockets do not work")
    before = status.get("Seccomp_filters", "").strip()
    if report["seccomp"] != "2" or (before and report["filters"] != str(int(before) + 1)):
        raise RuntimeError("self-test: the filter is not installed")
    code, stdout = _probe(mode, X32_PROBE)
    if (code, stdout) != (-signal.SIGSYS, b"ready\n"):
        raise RuntimeError(f"self-test: an x32 call was not killed (exit {code})")
    code, stdout = _probe(mode, INT80_PROBE)
    if (code, stdout) == (-signal.SIGSEGV, b"ready\n"):
        # No 32-bit entry on this kernel: the instruction faults before any call.
        logger.warning("self-test: int 0x80 faults here (no 32-bit system calls)")
    elif (code, stdout) != (-signal.SIGSYS, b"ready\n"):
        raise RuntimeError(f"self-test: a 32-bit call was not killed (exit {code})")


# --- the state of the worker itself ---

_LIMIT_NUMBERS = sorted(
    {getattr(resource, name) for name in dir(resource) if name.startswith("RLIMIT_")}
)
_SYS_IOPRIO_GET = 252  # x86_64
_baseline: tuple | None = None


def _thread_state(tid: int) -> tuple:
    """What another process of this user could change about one of our threads."""
    io_priority = None
    if _architecture() == "x86_64":
        syscall = ctypes.CDLL(None, use_errno=True).syscall
        io_priority = syscall(
            ctypes.c_long(_SYS_IOPRIO_GET), ctypes.c_long(1), ctypes.c_long(tid)
        )
        if io_priority < 0:
            raise OSError(ctypes.get_errno(), "ioprio_get failed")
    return (
        tuple(resource.prlimit(tid, number) for number in _LIMIT_NUMBERS),
        os.getpriority(os.PRIO_PROCESS, tid),
        io_priority,
        frozenset(os.sched_getaffinity(tid)),
        os.sched_getscheduler(tid),
        os.sched_getparam(tid).sched_priority,
    )


def _check_state() -> None:
    """Stop the worker if any thread differs from the state recorded at startup."""
    try:
        for name in os.listdir("/proc/self/task"):
            try:
                current = _thread_state(int(name))
            except ProcessLookupError:
                continue  # the thread has ended
            if current != _baseline:
                logger.error("the state of thread %s changed; stopping the worker", name)
                _stop()
    except BaseException:
        logger.exception("cannot check the worker's state; stopping the worker")
        _stop()


def _stop() -> None:
    """A dirty instance must not serve another request."""
    os._exit(1)


# --- removing what the code left ---


def _remove_entry(parent: int, name: str, deadline: float) -> None:
    """Remove one entry of the directory descriptor parent, whatever it holds.

    No recursion and few descriptors: subdirectories are moved to the top of the
    tree, so its depth never grows. Symbolic links are removed, never followed.
    Only safe once no process of the code is left to change the tree.
    """

    def is_directory(directory: int, entry: str) -> bool:
        return stat.S_ISDIR(os.stat(entry, dir_fd=directory, follow_symlinks=False).st_mode)

    def open_directory(directory: int, entry: str) -> int:
        os.chmod(entry, 0o700, dir_fd=directory)  # it is a directory, not a link
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        return os.open(entry, flags, dir_fd=directory)

    def check_deadline() -> None:
        if time.monotonic() > deadline:
            raise TimeoutError("removing files took too long")

    check_deadline()
    if not is_directory(parent, name):
        os.unlink(name, dir_fd=parent)
        return
    top = open_directory(parent, name)
    try:
        pending = os.listdir(top)
        while pending:
            check_deadline()
            entry = pending.pop()
            if not is_directory(top, entry):
                os.unlink(entry, dir_fd=top)
                continue
            directory = open_directory(top, entry)
            try:
                for child in os.listdir(directory):
                    check_deadline()
                    if not is_directory(directory, child):
                        os.unlink(child, dir_fd=directory)
                        continue
                    # Moving a directory needs write permission on it.
                    os.chmod(child, 0o700, dir_fd=directory)
                    moved = f"agentguard-moved-{secrets.token_hex(12)}"
                    os.rename(child, moved, src_dir_fd=directory, dst_dir_fd=top)
                    pending.append(moved)
            finally:
                os.close(directory)
            os.rmdir(entry, dir_fd=top)
    finally:
        os.close(top)
    os.rmdir(name, dir_fd=parent)


def _shown(path: str) -> str:
    """A path for a log or error message: quoted, and printable ASCII only.

    Code may have chosen the name. Raw, a line break in it would forge a log line.
    """
    return ascii(path)


def _refuse_writable(
    root: str, directory: int, names: list[str], uid: int, deadline: float
) -> None:
    """Raise if the code could leave something in an entry that the purge keeps.

    names are other users' entries of root. The purge does not look inside them,
    so nothing reachable there may be writable by this process or owned by uid.
    A directory that can be entered but not listed counts as such: it raises too.
    """
    pending = list(names)
    while pending:
        if time.monotonic() > deadline:
            raise TimeoutError("checking files took too long")
        path = pending.pop()
        try:
            info = os.stat(path, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            continue
        is_directory = stat.S_ISDIR(info.st_mode)
        needed = os.W_OK | os.X_OK if is_directory else os.W_OK
        if info.st_uid == uid or os.access(path, needed, dir_fd=directory):
            shown = _shown(f"{root}/{path}")
            raise OSError(f"{shown} survives the purge and the worker's user can change it")
        if is_directory and os.access(path, os.X_OK, dir_fd=directory):
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            inside = os.open(path, flags, dir_fd=directory)
            try:
                pending += [f"{path}/{name}" for name in os.listdir(inside)]
            finally:
                os.close(inside)


def _purge(
    roots: tuple[str, ...], uid: int, deadline: float
) -> dict[str, dict[str, os.stat_result]]:
    """Remove every entry owned by uid from each root.

    Raises if one remains, or if another user's entry there could carry something
    to a later run. Returns the entries kept in each root, by name.
    """
    kept = {}
    for root in roots:
        try:
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        try:

            def owned() -> list[str]:
                return [
                    name
                    for name in os.listdir(directory)
                    if os.stat(name, dir_fd=directory, follow_symlinks=False).st_uid == uid
                ]

            for name in owned():
                _remove_entry(directory, name, deadline)
            if owned():
                raise OSError(f"entries remain in {root}")
            _refuse_writable(root, directory, os.listdir(directory), uid, deadline)
            entries = kept[root] = {}
            for name in os.listdir(directory):
                with suppress(FileNotFoundError):
                    entries[name] = os.stat(name, dir_fd=directory, follow_symlinks=False)
        finally:
            os.close(directory)
    return kept


# Other users' entries of the purge roots at startup: (root, name, device, inode).
_kept: frozenset[tuple[str, str, int, int]] = frozenset()


def _identities(kept: dict[str, dict[str, os.stat_result]]) -> frozenset[tuple[str, str, int, int]]:
    return frozenset(
        (root, name, info.st_dev, info.st_ino)
        for root, entries in kept.items()
        for name, info in entries.items()
    )


def _can_rename_entries(root: str) -> bool:
    """Whether this process could rename or remove other users' entries of root.

    Only for a directory of another user: the sticky bit does not bind its owner.
    """
    sticky = os.stat(root, follow_symlinks=False).st_mode & stat.S_ISVTX
    return not sticky and os.access(root, os.W_OK | os.X_OK)


def _first_purge() -> None:
    """The image's purge at startup; records what it keeps.

    The code can give another user's file a new name by linking to it, where the
    kernel allows that. Later runs therefore may add no entry (_clean). A link
    that outlived an earlier worker process shows as a file with several names.
    Nor may the code be able to rename or remove a kept entry, or own a root, even
    an empty one: its owner can set its times and mode, whatever the sticky bit. A
    later request, or a later worker process, could notice.
    """
    global _kept
    uid = os.getuid()
    kept = _purge(PURGE_ROOTS, uid, time.monotonic() + PURGE_DEADLINE_SEC)
    for root, entries in kept.items():
        if os.stat(root, follow_symlinks=False).st_uid == uid:
            raise OSError(f"{_shown(root)} belongs to the worker's user, who can change it")
        if entries and _can_rename_entries(root):
            shown = _shown(f"{root}/{min(entries)}")
            raise OSError(f"{shown} survives the purge and the worker's user can rename or remove it")
        for name, info in entries.items():
            if not stat.S_ISDIR(info.st_mode) and info.st_nlink > 1:
                shown = _shown(f"{root}/{name}")
                raise OSError(f"{shown} has more than one name: it may be a link left by code")
    _kept = _identities(kept)


def _clean(workdir: str | None) -> None:
    """Remove the run's directory and, in the image, all else the code could leave."""
    deadline = time.monotonic() + PURGE_DEADLINE_SEC
    try:
        if workdir is not None:
            parent = os.open(os.path.dirname(workdir), os.O_RDONLY | os.O_DIRECTORY)
            try:
                with suppress(FileNotFoundError):  # the code removed it
                    _remove_entry(parent, os.path.basename(workdir), deadline)
            finally:
                os.close(parent)
        if _mode.image:
            added = _identities(_purge(PURGE_ROOTS, os.getuid(), deadline)) - _kept
            if added:
                root, name = min(added)[:2]
                raise OSError(f"{_shown(f'{root}/{name}')} appeared after startup")
    except BaseException as error:
        logger.exception("could not remove the files of a run")
        if _mode.image:
            _stop()
        elif not isinstance(error, Exception):
            raise


def _descendants() -> list[int]:
    children: dict[int, list[int]] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as stat:
                parent = int(stat.read().rpartition(b")")[2].split()[1])
        except OSError:
            continue
        children.setdefault(parent, []).append(int(name))
    found = list(children.get(os.getpid(), []))
    for pid in found:  # grows while iterating: breadth first
        found.extend(children.get(pid, []))
    return found


def _kill_leftovers() -> None:
    """Kill processes that left the process group, for example with setsid()."""
    deadline = time.monotonic() + CLEANUP_DEADLINE_SEC
    while pids := _descendants():
        if time.monotonic() > deadline:
            # A dirty instance must not serve another request.
            logger.error("could not kill sandbox processes; stopping the worker")
            os._exit(1)
        for pid in pids:
            with suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGKILL)
        for pid in pids:
            with suppress(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)
        time.sleep(0.01)


def _feed(stream, data: bytes) -> None:
    with suppress(BrokenPipeError):
        with stream:
            stream.write(data)


def _run(request: ExecuteRequest) -> ExecuteResponse:
    start = time.monotonic()
    workdir = None
    out, err = _Capture(), _Capture()
    timed_out = False
    try:
        workdir = tempfile.mkdtemp(prefix="agentguard-run-")
        process, status = _launch(
            CODE_ARGV,
            CODE_LIMITS if _mode.image else {},
            build_filter(_mode.rules) if _mode.filtered else b"",
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            cwd=workdir,
        )
        threads = [
            threading.Thread(target=out.drain, args=(process.stdout,), daemon=True),
            threading.Thread(target=err.drain, args=(process.stderr,), daemon=True),
            threading.Thread(
                target=_feed,
                args=(process.stdin, request.code.encode("utf-8", errors="surrogatepass")),
                daemon=True,
            ),
        ]
        try:
            if not _wait_ready(status):
                # Its output and exit code are not the code's result.
                raise _LaunchFailed
            for thread in threads:
                thread.start()
            process.wait(timeout=request.timeout_sec)  # counted from readiness
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            try:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                _kill_leftovers()
            except BaseException:
                # Processes of the code may be alive: serve nothing more.
                logger.exception("could not end the processes of a run; stopping the worker")
                _stop()
            for thread in threads:
                if thread.ident is not None:
                    thread.join(CLEANUP_DEADLINE_SEC)
            process.stdout.close()
            process.stderr.close()
    finally:
        # After the processes are gone, however the run ended.
        _clean(workdir)
        _check_state()

    exit_code = process.returncode
    if exit_code < 0:  # killed by a signal: report it as a shell would
        exit_code = 128 - exit_code
    return ExecuteResponse(
        provider="cloudrun",
        stdout=out.text(),
        stderr=err.text(),
        truncated=out.truncated or err.truncated,
        exit_code=TIMEOUT_EXIT_CODE if timed_out else exit_code,
        duration_ms=int((time.monotonic() - start) * 1000),
        timed_out=timed_out,
    )


def _is_external(client) -> bool:
    """True only if the peer address is certainly not one of this instance's own.

    Code run here has no privilege to send from an address that is not local, so
    all its connections fail this test. Anything unclear counts as local.
    """
    try:
        host, _port = client
        address = ipaddress.ip_address(host)
        address = getattr(address, "ipv4_mapped", None) or address
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            return False
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((str(address), 0))
    except OSError as exc:
        return exc.errno == errno.EADDRNOTAVAIL  # the kernel: not an address of ours
    except (TypeError, ValueError):  # no peer address, or not an IP address
        return False
    return False  # we could bind to it, so it is ours


def _refusal(scope) -> tuple[int, str] | None:
    """Decided from the connection and headers alone, before any body is read."""
    client = scope.get("client")
    if os.environ.get(ALLOW_LOCAL_ENV) != "1" and not _is_external(client):
        logger.warning("refused a request from inside the instance: peer %s", client)
        return 403, "requests from inside the instance are refused"
    headers = dict(scope["headers"])
    if b"transfer-encoding" in headers:
        return 411, "a Content-Length is required"
    try:
        length = int(headers.get(b"content-length", b"0"))
    except ValueError:
        return 400, "invalid Content-Length"
    if length > MAX_BODY_BYTES:
        return 413, "the request is too large"
    return None


class _RequestGate:
    """ASGI middleware in front of every route.

    The peer address is fixed when the connection is accepted, so this holds
    however late a request is handled. It needs uvicorn's proxy headers off:
    otherwise a header can replace the peer address.
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
        elif scope["type"] != "http":
            await send({"type": "websocket.close"})
        elif refusal := _refusal(scope):
            status, reason = refusal
            response = PlainTextResponse(reason, status, headers={"connection": "close"})
            await response(scope, receive, send)
        else:
            await self.app(scope, receive, send)


def _startup() -> None:
    global _mode, _baseline
    _harden()
    mode = _select_mode()
    _mode = mode
    if mode.image:
        _first_purge()
    if mode.filtered:
        _self_test(mode)
    _baseline = _thread_state(os.getpid())  # the main thread: its id is the pid


@asynccontextmanager
async def _lifespan(_: FastAPI):
    _startup()
    yield


app = FastAPI(lifespan=_lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(_RequestGate)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/execute")
def execute(request: ExecuteRequest) -> ExecuteResponse:
    if not _run_lock.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="the sandbox is busy")
    try:
        result = _run(request)
    except _LaunchFailed:
        logger.error("the code could not be started with its restrictions; stopping")
        # The lock stays held, so nothing else runs before the process ends.
        return PlainTextResponse(
            "the sandbox could not start",
            500,
            headers={"connection": "close"},
            background=BackgroundTask(_stop),
        )
    except BaseException:
        _run_lock.release()
        raise
    _run_lock.release()
    return result


def serve(host: str = "0.0.0.0") -> None:
    import uvicorn

    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(app, host=host, port=port, proxy_headers=False)


if __name__ == "__main__":
    serve()
