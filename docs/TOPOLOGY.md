# NEXUS deployment topology

## Processes and networks

    client
      |  HTTPS
    TLS reverse proxy (host process, or a container on nexus_frontend)
      |  nexus:8080 / 127.0.0.1:8080
    +---------------- nexus_frontend (bridge) ----------------+
    |  nexus (gunicorn, uid 10001)                             |
    |    |                                                     |
    |    +---- outbound HTTPS for OIDC discovery/token --------|--> provider
    +----|-----------------------------------------------------+
         |
    +----|------------- nexus_backend (internal: true) --------+
    |  nexus                                                   |
    |    |-- db:5432     PostgreSQL 17, no host port            |
    |    |-- redis:6379  Redis 7, password required, no port    |
    |    +-- backup:5432 (optional pg_dump sidecar)             |
    +----------------------------------------------------------+

- `nexus_frontend` is the only network shared with a reverse proxy. It is a
  normal bridge because nexus needs outbound HTTPS for OIDC. If OIDC is not
  used, an operator may mark it internal as well.
- `nexus_backend` is an internal bridge. PostgreSQL and Redis have no route
  off the host and publish no ports.
- Nexus is the only dual-homed service: it joins both networks. db, redis and
  backup join only `nexus_backend`.
- Only `nexus` publishes a port, bound to `127.0.0.1:8080`. Nothing in this
  stack publishes on `0.0.0.0`.
- Guacamole/guacd is an independent compose project on `guacamole_internal`
  with its own volume and credentials. It shares no network or secret with
  NEXUS. Its loopback port is `127.0.0.1:8081` to avoid the NEXUS port.
  NEXUS does not create gateway sessions and never stores RDP passwords.

### Published ports

| Service | Host binding | Purpose |
| --- | --- | --- |
| nexus | 127.0.0.1:8080 | loopback only; the reverse proxy terminates TLS |
| guacamole (separate stack) | 127.0.0.1:8081 | loopback only |
| db, redis, backup | none | reachable only on nexus_backend |

## Container hardening

| Service | User | Root filesystem | Capabilities | Other |
| --- | --- | --- | --- | --- |
| nexus | 10001 (nexus) | read-only, tmpfs /tmp 64m noexec/nosuid | drop ALL | no-new-privileges, /healthz healthcheck |
| redis | 999:1000 (redis) | read-only, tmpfs /tmp 16m noexec/nosuid | drop ALL | no-new-privileges, `requirepass`, no persistence |
| db | 70:70 (postgres) | read-only, data volume rw, tmpfs /tmp and /var/run/postgresql | drop ALL | no-new-privileges |
| backup | root (named volume is root-owned) | read-only, tmpfs /tmp 32m | drop ALL | no-new-privileges, backend network only, opt-in profile |

The application already ran as the unprivileged `nexus` user; compose now
states the UID explicitly and asserts the rest of the policy. Redis keeps no
state (`--save "" --appendonly no`), so a read-only root filesystem loses
nothing. PostgreSQL writes only to its data volume and the two tmpfs mounts.

## Reverse proxy

Set `TRUSTED_PROXIES` to the exact number of proxies that overwrite
`X-Forwarded-For/Proto/Host`. With `TRUSTED_PROXIES=0` (default), Flask
ignores all forwarded headers, so a direct client cannot spoof its address or
scheme to evade per-IP limits or secure-cookie decisions.

If exactly one proxy fronts NEXUS, set `TRUSTED_PROXIES=1`. The proxy must
overwrite (not append to) headers it accepts from clients, and nexus must not be
reachable directly.

Host proxy: point it at `http://127.0.0.1:8080`; no compose change is needed.

Containerized proxy: add a `compose.proxy.yaml` override that clears the
nexus port publication and joins the proxy to the existing `frontend` network.
The proxy publishes 80/443 itself and terminates TLS.

    # compose.proxy.yaml
    services:
      nexus:
        ports: !reset []
      caddy:
        image: caddy:2.10-alpine
        restart: unless-stopped
        ports: ["80:80", "443:443"]
        volumes:
          - ./Caddyfile:/etc/caddy/Caddyfile:ro
          - caddy_data:/data
          - caddy_config:/config
        networks: [frontend]
    volumes:
      caddy_data:
      caddy_config:

    docker compose -f compose.yaml -f compose.proxy.yaml up -d

    # Caddyfile
    nexus.example.com {
      reverse_proxy nexus:8080
      header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        -Server
      }
    }

## Health and startup

- `/healthz` returns 200 without authentication.
- The Dockerfile defines `HEALTHCHECK` (python urllib, no curl dependency) and
  compose defines the same probe for `nexus`.
- `nexus` waits for `db` and `redis` to be healthy before starting; the
  entrypoint applies Alembic migrations first.
- Verify: `docker compose ps`, then
  `docker inspect --format '{{.State.Health.Status}}' <container>`.
- Production startup fails before serving if secrets are missing, too short,
  placeholders, SQLite, or an unauthenticated/memory rate-limit backend.

## Environment contract

See `docs/SECRETS.md` for generation, rotation and CI checks. Minimum values:

| Variable | Policy |
| --- | --- |
| NEXUS_ENV | compose defaults to `production`; enables strict checks. `development` is only for loopback HTTP. |
| NEXUS_SECRET_KEY | required in production, >= 32 chars, not a placeholder |
| NEXUS_TOTP_KEY | required in production, one or more valid Fernet keys |
| POSTGRES_PASSWORD | required, >= 24 chars, URL-safe |
| REDIS_PASSWORD | required, >= 24 chars, URL-safe; also embedded in the limiter URI |
| NEXUS_SECURE_COOKIES | must be 1 in production |
| DATABASE_URL | PostgreSQL with a password >= 24 chars; SQLite is rejected |
| RATELIMIT_STORAGE_URI (or REDIS_URL) | Redis with a password; an unset value defaults to `memory://` outside production, and production rejects `memory://` |
| TRUSTED_PROXIES | exact proxy hop count; 0 trusts no forwarded headers |
| NEXUS_ALLOWED_HOSTS | optional comma-separated exact names or CIDRs |

## Rate limiting

- Flask-Limiter uses Redis, so counters are shared across gunicorn workers and
  replicas. Redis is a disposable abuse-control store, not an audit store.
- Redis requires a password even though it is only on the internal bridge.
- Defaults: 120/minute per client; login 8/minute; MFA 10/minute; OIDC start/
  callback 10/minute; invite acceptance 10/minute.

## Sessions

- Signed Flask session cookie (HttpOnly, SameSite=Lax, Secure in production).
- Login age is stored server-side in the signed session and checked on every
  authenticated request alongside session_version. Default absolute lifetime
  is 12 hours; lower it for higher-assurance deployments.

## Device target validation (SSRF)

- Device create/update calls validate_device_host() before persisting.
- Blocked always: cloud metadata hostnames, 169.254.0.0/16, fe80::/10,
  0.0.0.0 and ::.
- Blocked in production: 127.0.0.0/8 and ::1 (loopback is a dev convenience).
- Fail closed: names that do not resolve are rejected.
- NEXUS_ALLOWED_HOSTS, when set, requires every target to match an exact name
  or fall inside a CIDR. It cannot re-enable link-local/metadata ranges.
  Example: NEXUS_ALLOWED_HOSTS=10.10.0.0/16,rd-gateway.example
- The future connection broker must re-run validation at connect time and pin
  the resolved IP to prevent DNS rebinding.

## Audit and logging

- One JSON object per line on stdout (and one audit row) for every event:
  timestamp, event, user_id, ip, correlation_id, redacted detail.
- Collection: ship container stdout to the log pipeline; protect it as
  security telemetry. The redactor masks password/secret/totp/otp/token
  key-value shapes but does not replace disciplined call sites.
- No secret is written to compose files, command lines or healthcheck output.
  Runtime environment values are visible to anyone with Docker API access;
  protect that socket as root-equivalent.

## Backups

See `docs/BACKUP.md`. The optional `backup` profile is a pg_dump sidecar on
`nexus_backend`; it is not started by default. Redis is not backed up because
it holds only disposable rate-limit counters.

## Rollback

The release procedure, including image-tag rollback and the sign-off table, is
in `docs/RELEASE.md`. For a local development rollback:

1. `git switch main` and restore the previous `compose.yaml` and
   `guacamole/compose.yaml`.
2. `docker compose down` (never `-v` unless deleting data is intended).
3. Start the previous stack. Data volume names are unchanged because the
   compose project name was not overridden.
4. Remove the new networks if no longer used:
   `docker network rm nexus_frontend nexus_backend`.
5. If rolling back the Redis password change, restart Redis and nexus with the
   old environment. Redis is stateless, so no data migration is required.
6. Database schema is unchanged by this task. Migration `0002` only changed an
   `UPDATE` literal from `0` to `FALSE` so PostgreSQL accepts it; no schema or
   data rollback is needed.
