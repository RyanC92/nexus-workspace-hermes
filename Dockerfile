FROM python:3.15-slim

# Build metadata is supplied by CI (or docker build --build-arg). Defaults keep
# a plain local build working without pretending to know the revision.
ARG VERSION=0.0.0
ARG GIT_SHA=unknown

LABEL org.opencontainers.image.title="nexus-workspace" \
      org.opencontainers.image.description="NEXUS workspace identity gate and device inventory" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.licenses="UNLICENSED"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_APP=app.main
WORKDIR /srv/nexus

# Pull Debian security updates for the slim base (Trivy flags a fixed libzstd
# HIGH in the stock 3.12-slim layer). wget is the compose healthcheck client:
# python:3.12-slim ships no HTTP client. No build tooling is added.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libzstd1 wget \
    && rm -rf /var/lib/apt/lists/*

# Deterministic, hash-verified install: requirements.lock is generated with
# pip-compile --generate-hashes and pins every transitive dependency.
COPY requirements.lock ./
# Least-privilege runtime account: no home, no login shell, and an explicit
# uid/gid of 10001 so the passwd entry, --chown files, compose user:
# "10001:10001" and Kubernetes runAsNonRoot all resolve to the same identity.
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
    && groupadd -g 10001 nexus \
    && useradd -r -u 10001 -g 10001 -M -d /nonexistent -s /usr/sbin/nologin nexus

COPY --chown=nexus:nexus alembic.ini ./
COPY --chown=nexus:nexus migrations ./migrations
COPY --chown=nexus:nexus VERSION ./
COPY --chown=nexus:nexus entrypoint.sh /usr/local/bin/nexus-entrypoint
COPY --chown=nexus:nexus docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --chown=nexus:nexus app ./app
RUN chmod 0755 /usr/local/bin/nexus-entrypoint /usr/local/bin/docker-entrypoint.sh \
    && chmod -R a+rX /srv/nexus
# Numeric uid keeps the non-root contract explicit (no passwd lookup needed).
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["/usr/local/bin/nexus-entrypoint"]
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--threads", "4", "--worker-class", "gthread", "--timeout", "60", "--keep-alive", "5", "--preload", "--access-logfile", "-", "app.main:app"]
