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

On that daemon and runtime, with the rootless requirement **off**:

```bash
DOCKER_HOST=unix:///path/docker.sock \
AGENTGUARD_TEST_SANDBOX_DOCKER_HOST=unix:///path/docker.sock \
AGENTGUARD_TEST_SANDBOX_DOCKER_RUNTIME=runsc \
SANDBOX_DOCKER_IMAGE=agentguard-sandbox:latest \
.venv/bin/pytest tests/test_sandboxes.py -rs
```

`DOCKER_HOST` is for the test helpers that call `docker` directly. The tests ignore your `SANDBOX_*` daemon settings unless given with the `AGENTGUARD_TEST_SANDBOX_` prefix.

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

- the run's directory is removed; in the image also every file the worker's user owns in `/tmp`, `/var/tmp`, `/run/lock`, `/dev/shm` and `/dev/mqueue` (also at startup);
- every thread of the worker is compared with the limits, nice value, I/O priority, CPU affinity and scheduling recorded at startup.

A failed removal (image) or any difference stops the worker. A legitimate outside change, for example of CPU affinity, also restarts it. Code can force a restart by making cleanup exceed its deadline; that costs its own request.

### Limits on the code (image only)

| Limit | Value |
|---|---|
| Data (`RLIMIT_DATA`) | 512 MB |
| File size | 32 MB |
| Open files | 1024 |
| Processes | 128 |
| Core dumps | 0 |

They are per process and do **not** bound total memory, total file size or CPU: set instance limits for those. The process limit counts all processes of user 65534 in the same user namespace, so on a rootful local daemon other containers using that user count too. Rootless Docker separates them by namespace. How Cloud Run counts them is not verified.

### Residual risks

- **Signals:** the code has the worker's user id. It can probably stop the worker with `SIGTERM` or `SIGINT`. Where the worker is not process 1 (a developer machine, or a platform that adds an init process), it may also send `SIGKILL` or `SIGSTOP`; a stopped worker hangs instead of restarting. Not probed; the filter does not block signals.
- Other ways for a process to alter another of the same user may exist. The tests cover the known calls, and the state check only the attributes it records.
- `AF_UNIX` stays available: a platform socket on disk would be reachable.
- The kernel is shared (under `runc`, rootless or not).

## Cloud Run checklist

For the owner, at deployment (#14). All unverified.

- [ ] The worker starts: the platform accepts the filter and the self-test passes. If it does not start, do not work around it; that needs a new decision. Note any `int 0x80` warning in the log.
- [ ] No `AGENTGUARD_WORKER_ALLOW_*` variable on the service, and `AGENTGUARD_WORKER_IMAGE` not overridden.
- [ ] Is the worker process 1 in the instance? If not, see the signal risk above.
- [ ] The worker does not restart after ordinary requests (the state check is stable there).
- [ ] The egress probe (`EGRESS` in `tests/test_sandboxes.py`) gives only refusals on the service.
- [ ] A scan of writable paths and socket files on the service (`WORKER_ESCAPES`) finds nothing beyond the purged directories. The service's filesystem may differ from the local image.
- [ ] All egress through a VPC with deny-all rules.
- [ ] Concurrency 1, request authentication on, memory and CPU limits set.
- [ ] A service account with no roles.
