# Application image: the AgentGuard web service (README.md, "Deployment").
# Separate from sandbox/Dockerfile, the worker that runs untrusted code. Never add a
# secret, an .env file or data to this image: settings and keys come from the process
# environment and key files given at run time. x86_64 only, like the locks.
# No Docker CLI or gcloud: neither sandbox provider can run code from this image
# (README.md, "Known limits").
# Same pinned base as sandbox/Dockerfile: update both pins together, then rebuild
# (docs/sandbox_hardening.md). A pin gets no security fixes until it is updated.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

# The release, from scripts/deploy.sh, which checks it against VERSION and CHANGELOG.md.
ARG AGENTGUARD_VERSION=unreleased
LABEL org.opencontainers.image.title="AgentGuard" \
      org.opencontainers.image.version="${AGENTGUARD_VERSION}" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# The service account. It owns nothing in the image: the code stays read-only to it.
RUN groupadd --system --gid 10001 agentguard \
    && useradd --system --uid 10001 --gid agentguard --no-create-home \
       --home-dir /nonexistent --shell /usr/sbin/nologin agentguard

WORKDIR /app
# Dependencies first, so that a code change reuses this layer. The hashed lock of
# requirements-runtime.in: wheels only, every file checked, no test tools.
COPY requirements-runtime.lock ./
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r requirements-runtime.lock \
    && pip uninstall -y pip setuptools wheel

# The code the service imports, nothing else (.dockerignore keeps the rest out).
COPY --chmod=0444 VERSION LICENSE ./
COPY app/ ./app/
COPY core/ ./core/
COPY sandbox/ ./sandbox/
RUN chmod -R a-w,a+rX /app

# Every mutable file lives here, on the mounted volume (compose.yaml).
ENV SQLITE_DB_PATH=/var/lib/agentguard/guard_state.db \
    AUTH_DB_PATH=/var/lib/agentguard/auth.db \
    LIMITS_DB_PATH=/var/lib/agentguard/limits.db \
    MODEL_SETTINGS_PATH=/var/lib/agentguard/model_settings.json
RUN install -d -o agentguard -g agentguard -m 0700 /var/lib/agentguard

USER agentguard:agentguard
EXPOSE 8000
# Liveness only: anonymous /health checks no provider and needs no key.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python3", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status != 200)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
