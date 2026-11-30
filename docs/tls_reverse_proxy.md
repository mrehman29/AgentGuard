# TLS Reverse-Proxy Deployment

AgentGuard binds to loopback (`127.0.0.1:8000`) and does not terminate TLS itself. To expose the web console, REST API, or HTTP MCP endpoint (`/mcp`) on a non-loopback hostname, place a TLS-terminating reverse proxy (such as Caddy or nginx) in front of Uvicorn and configure `ALLOWED_HOSTS` and `ALLOWED_ORIGINS`.

---

## 1. Architecture

```text
Client (HTTPS :443) ──▶ Reverse Proxy (Caddy / nginx, TLS) ──▶ Uvicorn (127.0.0.1:8000, HTTP)
```

1. The reverse proxy listens on `:443` with a valid TLS certificate and forwards requests to `127.0.0.1:8000`.
2. Uvicorn runs with `--proxy-headers --forwarded-allow-ips 127.0.0.1` so it trusts `X-Forwarded-Proto: https` and `X-Forwarded-For` **only** from the local reverse proxy.
3. With `scope["scheme"] == "https"`, AgentGuard:
   - Sets `__Host-agentguard_session` with the `Secure` and `HttpOnly` attributes.
   - Evaluates `OriginMiddleware` same-origin checks against `https://<domain>`.
   - Emits `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
   - Reports `https://<domain>/mcp` in `GET /api/config`.

---

## 2. Required `.env` Settings

```dotenv
AUTH_MODE=required
ALLOWED_HOSTS=guard.example.com
ALLOWED_ORIGINS=https://guard.example.com
```

Create at least one administrator API key before starting:

```bash
.venv/bin/python -m core.auth create admin --role admin
```

Notes:
- `ALLOWED_HOSTS` accepts a comma-separated list of explicit hostnames or IP literals (optionally with `:port`, e.g. `guard.example.com:8443`). Wildcards (`*`, `*.example.com`) are rejected.
- `ALLOWED_ORIGINS` accepts a comma-separated list of explicit `http://` or `https://` origins (optionally with `:port`). When omitted while `ALLOWED_HOSTS` is set, AgentGuard auto-derives `https://<host>` (and `https://<host>:*` when no port is given).
- Startup refuses to run (`ConfigError`) if `AUTH_MODE=disabled` is combined with any non-loopback `ALLOWED_HOSTS` or `ALLOWED_ORIGINS`.

---

## 3. Running Uvicorn

```bash
.venv/bin/uvicorn app.main:app \
  --host 127.0.0.1 \
  --port 8000 \
  --proxy-headers \
  --forwarded-allow-ips 127.0.0.1
```

---

## 4. Reverse-Proxy Examples

### Caddy (`Caddyfile`)

Caddy automatically obtains and renews TLS certificates, sets `X-Forwarded-Proto` / `X-Forwarded-For`, and streams responses without buffering:

```caddyfile
guard.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

### nginx (`server { ... }`)

Disable proxy buffering for NDJSON streaming (`/api/run`) and MCP streamable HTTP / SSE (`/mcp`):

```nginx
server {
    listen 443 ssl http2;
    server_name guard.example.com;

    ssl_certificate     /etc/letsencrypt/live/guard.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/guard.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;

        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Connection "";

        # Required for /api/run NDJSON streaming and /mcp SSE/streamable HTTP
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 300s;
    }
}
```

---

## 5. Security Notes

- **Never expose port `8000` directly to the network.** Bind Uvicorn to `127.0.0.1` so only the local reverse proxy can reach it.
- **Never run `AUTH_MODE=disabled` behind a reverse proxy.** Non-loopback host/origin settings with `AUTH_MODE=disabled` are refused at startup, and `AUTH_MODE=disabled` also refuses requests carrying `Forwarded`, `X-Forwarded-For`, or `X-Real-IP`.
- **Keep `--forwarded-allow-ips 127.0.0.1` narrow.** Do not set `--forwarded-allow-ips '*'` unless an upstream trusted-proxy boundary guarantees clients cannot spoof `X-Forwarded-Proto`.
