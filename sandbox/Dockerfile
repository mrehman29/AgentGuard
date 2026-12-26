# Sandbox image: Docker provider (python3 -I -) and Cloud Run worker (default CMD).
# Never add a secret: the code run in this container is untrusted.
# Pinned to the multi-platform index. A pin gets no security fixes until it is
# updated: see docs/sandbox_hardening.md.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

WORKDIR /app
# The hashed lock of requirements.txt: wheels only, every file checked (README.md,
# "Change a dependency").
COPY requirements.lock ./
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r requirements.lock \
    && pip uninstall -y pip setuptools wheel
COPY --chmod=0444 worker.py ./

# Worker only: purge the scratch directories and limit the code it runs.
ENV AGENTGUARD_WORKER_IMAGE=1
USER 65534:65534
CMD ["python3", "worker.py"]
