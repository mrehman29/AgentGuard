# Sandbox hardening

What protects the two sandboxes, how to run them with the least privilege, and what has not been verified.

| Topic | Status |
|---|---|
| Docker provider and worker under rootful Docker with `runc` | covered by `tests/test_sandboxes.py` |
| Rootless Docker | **unverified**: the settings are tested against a fake client only, the setup below has not been run |
| gVisor or another runtime | **unverified**: only selection and refusal are tested |
| Cloud Run | **unverified**: the worker is tested in local Docker only; see the [checklist](#cloud-run-checklist) |

Passing tests show that the configured restrictions hold. They do **not** show that no escape exists.

## Threat

Code from the model is hostile. The application drives the Docker daemon, and access to a **rootful** daemon's socket is equivalent to root on the host. Containers also share the host kernel.

## Rootless Docker

Rootless Docker runs the daemon without root, so an escape gets the daemon user's rights instead of root. The kernel is still shared.

**Trade-off:** rootless Docker does not support AppArmor ([Docker's known limitations](https://docs.docker.com/engine/security/rootless/troubleshoot/)). A rootful daemon that applies AppArmor to containers loses that layer when you move to rootless. An AppArmor profile for `rootlesskit` does not confine containers. Rootless is still recommended, because it takes root out of the escape path.

### Accounts

- Run the daemon as a dedicated user with no `sudo` rights and no secrets.
- Run the application as a **different** user that is not in the `docker` group and can reach only the rootless socket. Sharing that socket between two users (path, group, mode) is an **unverified** recipe.
- The simpler setup, one user for both, has a cost: an escape reaches that user's files, including `.env`.
- Whoever can use a daemon's socket controls that daemon user.

### Setup (needs sudo; for the owner; unverified)

Follow [Docker's rootless guide](https://docs.docker.com/engine/security/rootless/). In outline:

1. Install the prerequisites (`uidmap`, the rootless extras, `slirp4netns` or `pasta`).
2. Give the daemon user ranges in `/etc/subuid` and `/etc/subgid`.
3. Where unprivileged user namespaces are restricted by AppArmor (Ubuntu), make sure `rootlesskit` has a profile that allows them. A packaged profile covers `/usr/bin/rootlesskit` only.
4. Delegate the `cpu`, `memory` and `pids` cgroup controllers to user sessions. Without cgroup v2 delegation Docker **ignores** the resource flags.
5. `dockerd-rootless-setuptool.sh install`, then `loginctl enable-linger <daemon user>`.
6. Build the sandbox image **on that daemon**: it has its own image store.
7. Set the variables below.
8. Check: `docker --host unix:///... info` lists `name=rootless`, a cgroup driver other than `none`, and no warnings about limits.

### Settings

| Variable | Meaning |
|---|---|
| `SANDBOX_DOCKER_HOST` | `unix:///path` of the daemon. Passed to every `docker` command. Network addresses are refused. |
| `SANDBOX_REQUIRE_ROOTLESS` | `1`: nothing runs unless the daemon passes the check below. Default `0`. |
| `SANDBOX_DOCKER_RUNTIME` | Runtime for sandbox containers. Empty: the daemon's default. |
| `SANDBOX_RUNTIME_LIMITS_VERIFIED` | `1`: you have verified a runtime other than `runc` as described below. Default `0`. |

With `SANDBOX_REQUIRE_ROOTLESS=1`, every execution and health check requires: `docker info` succeeds; the daemon is rootless; it has a cgroup driver; it reports memory, swap, CPU quota and PID limits; and the effective runtime is `runc`, unless `SANDBOX_RUNTIME_LIMITS_VERIFIED=1`. Otherwise the result is exit code 125 and no container starts.

**The check does not show what a runtime enforces.** The reported limits describe the daemon and host; a runtime that drops them can leave them true. A binary registered under the name `runc` is trusted. A daemon swapped between the check and the run is not detected.

With the setting off and a rootful daemon, a warning is logged once per process.

## Other runtimes (gVisor)

1. Install `runsc` and register it in the daemon's `daemon.json` (needs root or, for rootless, the daemon user; see gVisor's documentation).
2. Set `SANDBOX_DOCKER_RUNTIME=runsc`. The name is your label from `daemon.json`; AgentGuard does not check which binary it points to, and never falls back to another runtime.

**gVisor with rootless Docker may need `runsc --ignore-cgroups` or other flags that drop the resource limits.** This is not confirmed either way ([gVisor rootless guide](https://gvisor.dev/docs/user_guide/rootless/), [issue 12575](https://github.com/google/gvisor/issues/12575)). The combination is unsupported until the verification below passes on it.

A runtime that takes longer than the code's timeout plus 2 seconds to start gives exit code 125. Measure start times before relying on it.

### Verifying a runtime or a rootless daemon

On that daemon and runtime, with the rootless requirement **off**. To verify a rootless daemon with `runc`, leave out the `AGENTGUARD_TEST_SANDBOX_DOCKER_RUNTIME` line; the gVisor test is then skipped.

```bash
DOCKER_HOST=unix:///path/docker.sock \
AGENTGUARD_TEST_SANDBOX_DOCKER_HOST=unix:///path/docker.sock \
AGENTGUARD_TEST_SANDBOX_DOCKER_RUNTIME=runsc \
SANDBOX_DOCKER_IMAGE=agentguard-sandbox:latest \
.venv/bin/pytest tests/test_sandboxes.py -rs
```

`DOCKER_HOST` is for the test helpers that call `docker` directly; `AGENTGUARD_TEST_SANDBOX_DOCKER_HOST` is for the provider under test. Give both. The tests do not read `.env`, and they ignore the `SANDBOX_*` daemon and runtime variables of your shell: `SANDBOX_DOCKER_HOST` and the like take effect only with the `AGENTGUARD_TEST_SANDBOX_` prefix.

Before setting `SANDBOX_RUNTIME_LIMITS_VERIFIED=1`, these **behaviour** tests must pass, not skip:

| Limit | Test |
|---|---|
| Memory | `test_docker_limits_processes_and_memory`, `test_docker_counts_tmp_files_against_memory` |
| Processes | `test_docker_limits_processes_and_memory` |
| CPU | `test_docker_limits_cpu` |

Cgroup files inside a guest are not evidence (`test_docker_is_unprivileged_and_limited` reads them and may not apply). Repeat after any change of runtime, runtime flags or daemon version.

## Base image

`sandbox/Dockerfile` pins `python:3.11-slim` by the digest of its multi-platform index. **A pin receives no security fixes** until someone updates it. Do so monthly, and on urgent Python or Debian advisories:

```bash
docker buildx imagetools inspect python:3.11-slim   # copy the top "Digest"
# edit the FROM line in sandbox/Dockerfile
docker build -t agentguard-sandbox:latest sandbox
.venv/bin/pytest -rs
```

Then commit and redeploy the worker. `test_image_starts_from_the_pinned_base` builds a one-line image from the pinned reference and may use the network; it skips only if the registry cannot be reached.

The build is still not reproducible: only direct Python dependencies are pinned. `SANDBOX_DOCKER_IMAGE` is a mutable local tag.

## The worker (Cloud Run)

The worker runs code in its own container, under its own user id. These are its protections.

### Modes

| Condition | Behaviour |
|---|---|
| `AGENTGUARD_WORKER_IMAGE=1` (set by the Dockerfile), user 65534, x86_64 | all protections |
| marker set, another user or architecture | **does not start** |
| marker not set, x86_64 (developer machine) | system call filter and state check; per-run directory removed; **no** purge of shared directories, **no** limits |
| marker not set, other architecture | as above **without** the filter; an error is logged |

`AGENTGUARD_WORKER_ALLOW_LOCAL` (accept requests from inside the instance) and `AGENTGUARD_WORKER_ALLOW_EGRESS=1` (drop the network rules) are for local tests. Each is logged as an error if set. Never set them on a deployment.

### System call filter

A small launcher installs a seccomp filter in the process that runs the code, reports readiness on a pipe the code never sees, then starts Python. If any step fails, the request gets HTTP 500 and the worker stops. At startup the worker tests the filter through the same launcher and **does not start** if any rule does not behave as expected.

Refused with `EPERM`:

| Group | Calls |
|---|---|
| Changing other processes | `prlimit64` and the `sched_set*` calls unless the pid argument is 0; `setpriority` and `ioprio_set` unless they target the caller |
| Network | `socket` and `socketpair` other than `AF_UNIX`; `io_uring_setup` |
| Persistent state and kernel surface | `shmget`, `semget`, `msgget`, `mq_open`, `add_key`, `request_key`, `keyctl`, `bpf` |

Calls through the x32 or 32-bit entry points kill the process. On a kernel without 32-bit support the `int 0x80` probe faults instead; this is accepted and logged.

What changes for the code: no IP networking, **including servers on loopback**; no System V IPC or POSIX message queue calls; to change its own limits or scheduling it must pass pid 0, so calls naming its own process or thread id (such as glibc's per-thread affinity) are refused.

### Egress

Blocked egress has two layers:

1. **The filter** above, tested locally with the container's network available (`test_image_worker_blocks_egress_with_the_network_available`).
2. **The platform** (unverified; for the owner): route all egress through a VPC with deny-all rules. Assume the metadata server is reachable from the instance whatever the firewall says; layer 1 keeps the code from it.

### Between requests

After each run, once every process of the code is dead:

- the run's directory is removed. In the image, also at startup, every entry of `/tmp`, `/var/tmp`, `/run/lock`, `/dev/shm` and `/dev/mqueue` that the worker's user owns is removed, with everything in it;
- in the image, also at startup, other users' entries there are kept and checked, at any depth that can be reached. The worker **does not start**, or stops, if one of them is a directory or file its user can write to, belongs to its user (inside another user's directory), or is a directory it can enter but not list. Symbolic links are not followed;
- in the image, the entries kept in those directories at startup are recorded by name and file. The worker stops if a later run leaves one that was not there, or a different file under a recorded name, even a read-only one: a hard link the code makes to another user's file looks just like that. At startup the worker **does not start** if a kept entry other than a directory has more than one name, which is how such a link from an earlier worker process on the same filesystem would show. It also **does not start** if its user owns one of the five directories, even an empty or sticky one: the owner can rename or remove what it keeps, and set its mode and times, which a later request could read. Nor does it start if it keeps an entry in one that its user can write to without the sticky bit; such a directory of another user is accepted while it keeps nothing;
- every thread of the worker is compared with the limits, nice value, I/O priority, CPU affinity and scheduling recorded at startup.

The purge covers these five directories only. A failed removal or check (image), any difference, or any error while ending the code's processes or comparing the state stops the worker. A legitimate outside change, for example of CPU affinity, also restarts it. Code can force a restart by making cleanup exceed its deadline; that costs its own request.

### Limits on the code (image only)

| Limit | Value |
|---|---|
| Data (`RLIMIT_DATA`) | 512 MB |
| Stack (`RLIMIT_STACK`) | 8 MB: the main thread's limit, and the default stack size of new threads unless the code sets another with `threading.stack_size()`. Thread stacks count as data, so `RLIMIT_DATA` (512 MB) still bounds them together |
| File size | 32 MB |
| Open files | 1024 |
| Processes | 128 |
| Core dumps | 0 |

A hard limit that is already lower is kept. They are per process and do **not** bound total memory, total file size or CPU: set instance limits for those. The process limit counts all processes of user 65534 in the same user namespace, so on a rootful local daemon other containers using that user count too. Rootless Docker separates them by namespace. How Cloud Run counts them is not verified.

**The data limit does not cover shared memory.** It counts the heap and private writable mappings (observed on Linux 7.0; Linux 4.7 and later document this). Code can map shared memory beyond it, and Python's `mmap.mmap(-1, size)` is shared by default. Only the instance's memory limit bounds that: in local Docker the kernel kills the code (`test_image_worker_shared_memory_is_bounded_only_by_the_instance`). No address-space limit is added: 50 ordinary threads reached about 3.7 GB of address space on an 8-CPU host, so a limit that spares them would exceed the instance's memory and bound nothing.

### Residual risks

- **Signals:** the code has the worker's user id and the filter does not block signals. With the worker as process 1 in local Docker, `SIGTERM` or `SIGINT` from the code let that request answer, then the container **exited with status 0** and the next request failed to connect. A restart policy that acts only on failures leaves such a worker down. `SIGSTOP`, `SIGKILL`, `SIGHUP`, `SIGUSR1`, `SIGUSR2` and `SIGQUIT` had no effect there. Where the worker is not process 1 (a developer machine, or a platform that adds an init process), `SIGKILL` or `SIGSTOP` may work, and a stopped worker hangs instead of restarting; not probed.
- Other ways for a process to alter another of the same user may exist. The tests cover the known calls, and the state check only the attributes it records.
- `AF_UNIX` stays available: a platform socket would be reachable, whether on disk or in the abstract namespace (no file; listed in `/proc/net/unix` with a name starting with `@`).
- Entries present at startup are trusted. A link the code made before an earlier worker process ended is accepted if its target has since lost its other names. The checks of the five directories' owner and sticky bit are made at startup only: they rely on nobody but root changing the mode or owner later.
- A purged directory's modification time advances when code adds an entry and when the purge removes it. A later request can read it, which gives a few bits about when an earlier one ran.
- A place the code can write to **outside** the five purged directories would carry files to the next request. The local image has none; the platform is unverified.
- The kernel is shared (under `runc`, rootless or not).

## Cloud Run checklist

For the owner, at deployment (#14). All unverified.

- [ ] The worker starts: the platform accepts the filter, the self-test passes and the purge accepts the platform's files. If it does not start (for example `... survives the purge and the worker's user can change it`), do not work around it; that needs a new decision. Note any `int 0x80` warning in the log. Names in these messages are quoted and escaped as in Python (`\n`, `\x1b`, `\udcff` for a byte that is not UTF-8).
- [ ] No refusal with `... survives the purge and the worker's user can rename or remove it` or `... belongs to the worker's user, who can change it`. The first means that one of the five directories holds a file at startup and lacks the sticky bit; the second, that user 65534 owns one of them. Make root its owner with mode `1777`. One that is not sticky may also start empty; one that user 65534 owns may not.
- [ ] No refusal with `... has more than one name: it may be a link left by code`. The named file, which another user owns, has a second hard link, and the worker cannot tell a link made by code from one made by the platform.
  - **Once, then the next instance starts:** code may have made the link before an earlier worker process ended. Keep the log, and check `/proc/sys/fs/protected_hardlinks`: with `0`, code can make such links.
  - **At every restart of the same container:** expected. The worker may not remove another user's file, so restarting cannot clear it. Replace the container: in local Docker, `docker rm` it and `docker run` a new one instead of `docker restart` or a restart policy. On Cloud Run, deploy a new revision to get new instances (unverified). Do not keep the five directories on a volume.
  - **On new instances that have run no code:** the image or the platform made the link. As root in a container of that image, `find / -xdev -samefile <the named file>` lists its other names. If the image has it, replace the link with a copy or remove it, and rebuild. If the platform adds it, do not work around it: that needs a new decision.
- [ ] No `AGENTGUARD_WORKER_ALLOW_*` variable on the service, and `AGENTGUARD_WORKER_IMAGE` not overridden.
- [ ] Is the worker process 1 in the instance? If not, see the signal risk above.
- [ ] After code sends the worker `SIGTERM` (`os.kill(os.getppid(), 15)`), which ends it with status 0, the service serves the next request from a new instance.
- [ ] The worker does not restart after ordinary requests (the state check is stable there, and the platform adds or replaces no entry in the purged directories after startup; the log then says `appeared after startup`).
- [ ] List the five purged directories on a fresh instance, before any request: every entry present from startup is trusted. Record where each comes from. For information, record `/proc/sys/fs/protected_hardlinks` (with `1` the kernel refuses code's links to other users' files; the worker does not depend on it).
- [ ] The egress probe (`EGRESS` in `tests/test_sandboxes.py`) gives only refusals on the service.
- [ ] The scan (`SCAN` in `tests/test_sandboxes.py`, part of `WORKER_ESCAPES`) run on the service finds no writable path outside the purged directories, none inside them that the purge would keep, and no socket file. Run it on a fresh instance, as that instance's first request. The service's filesystem may differ from the local image.
- [ ] `/proc/net/unix` on the service lists no name starting with `@` (the scan's `abstract-sockets` line).
- [ ] Record whether the platform lets the code create new user or network namespaces (`unshare`). The worker's filter does not refuse it; in local Docker the container profile does.
- [ ] All egress through a VPC with deny-all rules.
- [ ] Concurrency 1, request authentication on, memory and CPU limits set.
- [ ] A service account with no roles.
