FROM python:3.12-slim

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

# Pick up Debian security updates for base-image packages (e.g. libzstd1).
RUN apt-get update \
    && apt-get install -y --no-install-recommends libzstd1 \
    && rm -rf /var/lib/apt/lists/*

# Hash-pinned runtime dependencies (regenerate with pip-compile).
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
    && useradd -r -u 10001 -s /usr/sbin/nologin nexus

COPY migrations ./migrations
COPY VERSION ./
COPY app ./app
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh \
    && chmod -R a+rX /srv/nexus

USER nexus
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--timeout", "60", "--graceful-timeout", "15", "--access-logfile", "-", "app.main:app"]
