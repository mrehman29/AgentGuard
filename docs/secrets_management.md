# Secrets management

How AgentGuard is given its model provider keys, how to rotate them, and what it keeps them from.

## Where a key can come from

| Key | Used for |
|---|---|
| `GEMINI_API_KEY` | Both roles, unless a role sets its own |
| `CLASSIFIER_API_KEY`, `AGENT_API_KEY` | One role |
| `CLASSIFIER_FALLBACK_API_KEY`, `AGENT_FALLBACK_API_KEY` | A role's fallback model |

Each can be given in one of three ways. Setting more than one of them for the same key is an error, also when one is in `.env` and another in the environment. An empty value counts as not set, so `GEMINI_API_KEY=` in the environment clears the one in `.env`.

| Variable | Value |
|---|---|
| `<KEY>` | The key itself, in the process environment or `.env` |
| `<KEY>_FILE` | Path of a file that holds the key |
| `<KEY>_SECRET` | A secret manager reference |

Keys saved in the console's model settings are separate: they are kept in `MODEL_SETTINGS_PATH`, in plain text, in a file only its owner can read.

No key is written to the process environment, the ledger or a log. Errors name the variable, never its value.

### Key files

```bash
umask 077
printf '%s\n' "$KEY" > /etc/agentguard/gemini_key      # mode 0600
GEMINI_API_KEY_FILE=/etc/agentguard/gemini_key
```

- The file must be regular, at most 4096 bytes, and hold only the key. Line ends and spaces around it are removed.
- **It must not be accessible to its group or to others** (`mode & 077` must be 0: use `0600` or `0400`). Otherwise the server does not start, and a key file that becomes accessible later stops settings being read.
- It must not be a symbolic link, unless `SECRET_ALLOW_SYMLINK_FILES=1`.
- A relative path starts at the project root and must not contain `..`.
- It must be owned by, or otherwise readable to, the user AgentGuard runs as.
- This needs POSIX file permissions. On Windows a key file is always refused.

With systemd:

```ini
[Service]
LoadCredential=gemini_key:/etc/agentguard/gemini_key
Environment=GEMINI_API_KEY_FILE=%d/gemini_key
```

With Docker or Compose secrets, set `GEMINI_API_KEY_FILE=/run/secrets/gemini_key`, and the secret's `mode: 0400` and `uid`: the default mode, `0444`, is refused.

With Kubernetes or Cloud Run secret volumes, files are symbolic links into a `..data` directory. Set `SECRET_ALLOW_SYMLINK_FILES=1` in the container's environment, give an absolute path, and set the volume's `defaultMode: 0400`. A pod with `fsGroup` adds group access to the files, which is refused. If a platform does not let you set the mode, use `<KEY>_SECRET`.

### GCP Secret Manager

```bash
GEMINI_API_KEY_SECRET=gcp:projects/my-project/secrets/gemini-key/versions/latest
```

- Uses [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) of a **service account, workload identity, or the metadata service**. Credentials made by `gcloud auth application-default login` are refused, with service account impersonation too: a server should not act as a person, and Google's own loader runs `gcloud` for them with the whole environment.
- The credentials file is the one `GOOGLE_APPLICATION_CREDENTIALS` names, or else `application_default_credentials.json` in gcloud's directory (`~/.config/gcloud`, or `CLOUDSDK_CONFIG`). It is read once for each fetch, and what was checked is what is used. Without one, the metadata service is asked.
- That account needs `roles/secretmanager.secretAccessor` on the secret.
- Credentials are exchanged over **HTTPS only**: a `token_uri` or `token_url` that is not `https://` is refused, and redirects are not followed. The host is your choice. Plain HTTP is used only to read the machine's own metadata service: `metadata.google.internal`, `localhost`, loopback and link-local addresses, and `fd00:ec2::254`. A metadata service under another name (`GCE_METADATA_HOST`) is refused.
- A version number pins that version; `versions/latest` follows rotation.
- The value is kept in memory for `SECRET_CACHE_TTL_SEC`. When it expires, the next request fetches it again, in a worker thread; concurrent requests share the fetch.
- **If the fetch fails, requests that need a model are refused (503) and MCP guard calls blocked** until one succeeds: a key past its time is not used. So are `/api/config` and the model settings. Host, origin, size and rate checks, sign-in, `/health` and MCP connections need no model key, so they go on working; for an identified caller `/health` can show the sandbox providers as unavailable meanwhile. Work already under way can still settle its spend in the ledger and release its run slot, and the `core.auth` and `core.storage` commands work: they need no model key.
- Workload identity may take its token from a file, a URL, AWS or a certificate. **Credentials that run a command are refused**, whether or not `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES` is set: an executable credential source, and any credentials for a user with SecureConnect set up (`~/.secureConnect/context_aware_metadata.json`). Google's library would give that command AgentGuard's environment.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `SECRET_CACHE_TTL_SEC` | `300` | How long a secret manager value is kept, 0 to 86400 seconds. `0`: fetched for every settings read, which is several times for each request. |
| `SECRET_PERMISSIONS_MODE` | `warn` | What startup does about a `.env` that its group or others can access: `warn`, or `refuse` to start. Key files are always refused. |
| `SECRET_ALLOW_SYMLINK_FILES` | `0` | `1`: key files and `.env` may be symbolic links. The link is resolved, and the file it names must pass the same checks. |

## The .env file

```bash
chmod 600 .env
```

Copying `.env.example` usually makes a file that others can read, and startup then warns. With `SECRET_PERMISSIONS_MODE=refuse` it does not start.

A `.env` that exists but cannot be opened is an error, and so is one that is a symbolic link, unless `SECRET_ALLOW_SYMLINK_FILES=1` is set **in the process environment**: the file cannot allow itself to be a link.

On a system without POSIX permissions the mode of `.env` cannot be checked: startup warns, or refuses in `refuse` mode.

`ENV_FILE_PATH`, an absolute path, names another settings file that is read in place of the project `.env`. It is read only from the process environment: a line in a settings file cannot redirect it. The file it names gets the same checks as `.env` (a regular file, a symbolic link only with `SECRET_ALLOW_SYMLINK_FILES=1`, UTF-8 text, and the same permission warning or refusal at startup). If that file does not exist there is no settings file at all: the project `.env` is not read instead. A relative path is refused. The MCP library reads no settings file: `FASTMCP_*` lines in one are ignored. It does still parse `FASTMCP_*` variables in the process environment. AgentGuard's own values override them, but a malformed structured one, such as `FASTMCP_DEPENDENCIES=x`, stops the start.

**Trust the directory, not only the file.** Whoever can change the file that `ENV_FILE_PATH` names, or replace it, controls AgentGuard's settings: caps, sign-in, sandbox, and where keys come from. Outside the project directory that is easy to overlook. Keep the file in a directory that your account owns and that no other local account can write to, and the same for every directory above it. AgentGuard does not check this. It checks the file only:

| Check | When |
|---|---|
| `ENV_FILE_PATH` is absolute; the file can be opened, is a regular file, is not itself a symbolic link (unless `SECRET_ALLOW_SYMLINK_FILES=1`), and is UTF-8 | Every time settings are read, so for each request too |
| Group and others have no access (`SECRET_PERMISSIONS_MODE`: warn or refuse) | Only when the web or stdio server starts. The `core.auth` and `core.storage` commands do not check it |
| Who owns the file; who can write to its directories; symbolic links among those directories | Never |

## Rotating a key

No code change is needed. The order is always: make the new key, give it to AgentGuard, check that calls work, then revoke the old one. Calls already under way finish with the old key.

**A key file.** Read again for every request, so no restart. Replace it atomically, so that no reader sees half a key:

```bash
umask 077
printf '%s\n' "$NEW_KEY" > /etc/agentguard/gemini_key.new
mv /etc/agentguard/gemini_key.new /etc/agentguard/gemini_key      # os.replace, on one file system
```

Kubernetes replaces the files of a secret volume atomically by itself (not those mounted with `subPath`, which are never updated).

**A secret manager.** No restart with `versions/latest`:

```bash
printf '%s' "$NEW_KEY" | gcloud secrets versions add gemini-key --project=my-project --data-file=-
```

The project must be the one in `<KEY>_SECRET`. Without `--project`, gcloud uses its active project: if that has a secret of the same name, the command succeeds there and AgentGuard keeps reading the old key.

It is used once `SECRET_CACHE_TTL_SEC` has passed. If the old key is revoked sooner, the first call that the service answers with 401 or 403 fails, and the next request fetches the new key at once. That failed call is not repeated. A pinned version number must be changed in the configuration instead.

**`.env`.** Also read again for every request, so no restart: edit a copy with mode `0600`, then `mv` it over `.env`.

**The process environment.** Fixed when the process starts: change it and restart.

**A key saved in the console.** Enter the new one in the console's model settings.

## What never receives a key

- The `docker` and `gcloud` commands are started with named variables only (see `DOCKER_ENV_ALLOWLIST` and `GCLOUD_ENV_ALLOWLIST` in `core/secrets.py`), never with the rest of the environment. `gcloud` is given the variables that select its own credentials.
- Variables outside those lists no longer reach these commands. `DOCKER_HOST`, `DOCKER_CONTEXT` and `DOCKER_CONFIG` do; `DOCKER_TLS_VERIFY`, `DOCKER_CERT_PATH` and `SSH_AUTH_SOCK` do not, so put TLS settings in a Docker context.
- Sandboxed code runs with an empty environment on Cloud Run, and in a container with no host variables on Docker.
- Reading credentials for Secret Manager starts no program: credentials for which Google's library would start one are refused.

Code running as the same user as AgentGuard can read its files and memory. Keep the sandbox the only place where untrusted code runs.
