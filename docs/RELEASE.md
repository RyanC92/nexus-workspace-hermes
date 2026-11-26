# Release 0.1.0 — Day 1 candidate

This release is the Day 1 identity-gated NEXUS prototype: local password + TOTP
(optional OIDC), PostgreSQL-backed device inventory, server-side authorization
for SSH/RDP/VNC/RustDesk launch gates, and an audit feed. SSH transport, full
Guacamole WebSocket tunneling, credential brokering, SFTP and automations are
P2 and are **not** part of this release.

The version of record is the `VERSION` file (currently `0.1.0`). CI tags the
image `ci`, `<git-sha>` and `<version>`; it does not push to a registry.

## Preconditions

- `main` is green: secret policy, Ruff, Bandit, pytest, pip-audit, Docker
  build, Trivy (blocking) and container smoke test.
- `VERSION` matches the intended release and `git rev-parse HEAD` is the
  commit being released.
- Every schema change is in `migrations/versions/`; `alembic_version` in the
  target database matches the newest revision shipped here (`0004`).
- Secrets are generated for this deployment (never reused from development)
  and stored in the operator's secret manager.
- A TLS-terminating reverse proxy is configured; NEXUS is not exposed directly.
- A recent backup exists and its checksum was verified (upgrades only).

## Build

```sh
version="$(tr -d '[:space:]' < VERSION)"
git_sha="$(git rev-parse HEAD)"
docker build \
  --build-arg VERSION="$version" \
  --build-arg GIT_SHA="$git_sha" \
  -t "nexus-workspace:$version" .
```

Verify the metadata before deploying:

```sh
docker image inspect "nexus-workspace:$version" \
  --format '{{json .Config.Labels}}' | python3 -m json.tool
```

Expect `org.opencontainers.image.version` and
`org.opencontainers.image.revision`. The image contains `/srv/nexus/VERSION`.
Signing and attestation are **not** implemented yet; see
`docs/PROVENANCE.md`.

## Deploy

1. Prepare `.env` from `.env.example`, `chmod 600 .env`, and validate:

       scripts/check-secrets.sh .env

2. Render both compose projects before starting anything:

       docker compose config --quiet
       docker compose -f guacamole/compose.yaml config --quiet

3. Start the stack (the entrypoint applies Alembic migrations before gunicorn):

       docker compose up -d --build

4. Wait for readiness. `/healthz` is liveness; `/readyz` is the dependency
   probe:

       curl -fsS http://127.0.0.1:8080/healthz
       curl -fsS http://127.0.0.1:8080/readyz

   On this release the expected body is:

       {"status":"ok","checks":{"db":"ok","redis":"ok"}}

   `redis` is `"disabled"` only when the deployment intentionally runs
   `RATELIMIT_STORAGE_URI=memory://` (single-process development). Production
   refuses that value at startup, so a production `/readyz` must report
   `"ok"`. Any failing check returns `503` with `"status":"unavailable"`.
   The probe never returns connection URIs.

5. Create the first owner account and enroll TOTP:

       docker compose exec -it nexus flask --app app.main create-user

6. Smoke test: sign in, enroll TOTP, create a device, open the audit feed, and
   confirm a new row is written. Verify the reverse proxy enforces HTTPS and
   that the NEXUS port is reachable only on loopback.

## Secrets

- `NEXUS_SECRET_KEY`: `python -c "import secrets; print(secrets.token_urlsafe(48))"`
  (>= 32 chars). Rotating it invalidates sessions and the TOTP envelope; plan
  re-enrollment before rotating.
- `NEXUS_TOTP_KEY`: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`.
  Rotation is additive: prepend the new key to the comma-separated value and
  keep old keys until all seeds are re-encrypted.
- `POSTGRES_PASSWORD`, `REDIS_PASSWORD`: `token_urlsafe(48)` (>= 24 chars,
  URL-safe because the Redis password is embedded in the limiter URI).
- `NEXUS_SECURE_COOKIES=1` is required with `NEXUS_ENV=production`; the app
  refuses to start otherwise.
- Never commit `.env`, pass secrets on command lines, or log them. Audit
  details are redacted as defence in depth, not as permission to log secrets.
- Compose passes database and Redis passwords through the environment, and the
  backup sidecar receives `PGPASSWORD` the same way.

## TLS

- Terminate TLS at a reverse proxy on the `nexus_frontend` network (or on the
  host in front of the loopback port). Do not publish NEXUS or Guacamole
  directly.
- Set `TRUSTED_PROXIES` to the exact hop count (usually `1`). `0` ignores all
  `X-Forwarded-*` headers and is the safe default when there is no proxy.
- Enable HSTS, modern TLS versions and a valid certificate at the proxy; renew
  certificates before expiry and record the renewal owner in operations.
- WebSocket upgrade is only needed once the P2 SSH/Guacamole tunnels ship.

## Backup drill

Follow `docs/BACKUP.md`. A drill is accepted only when:

- the dump checksum verifies;
- the dump restores into a scratch database with `ON_ERROR_STOP=1`;
- `SELECT count(*) FROM audit` and `SELECT count(*) FROM "user"` succeed;
- `alembic_version` matches the deployed revision;
- the scratch database is dropped.

Record the date, dump name, duration, and result below or in the operations
log. Run a drill before the first release and quarterly thereafter.

| Drill date | Dump | Duration | Result | Operator |
| --- | --- | --- | --- | --- |
|  |  |  |  |  |

## Log retention

Audit rows and container stdout are retained for 90 days. The pg_cron schedule
and the host-cron alternative are in `docs/LOG_RETENTION.md`.

## Rollback

1. Stop writes: `docker compose --profile backup stop nexus backup`.
2. Pin the previous image tag/digest. Do not rebuild a "previous" image from a
   moved branch; deploy the exact tag that was signed off.
3. `docker compose down` — **never** `down -v`; the volumes hold the database
   and backups.
4. Start the previous tag with the previous `.env` (secrets may need to match
   the release that wrote the data).
5. Database: migrations are forward-only. `0.1.0` adds no schema beyond
   revision `0004`; a later release that adds migrations must be rolled back
   by restoring a dump whose `alembic_version` matches the older code, not by
   an ad-hoc downgrade against live data.
6. Verify `/healthz`, `/readyz`, login + MFA, an audit row and a device list.
7. Restart the backup sidecar and take a fresh dump.

Redis is stateless (rate-limit counters only), so no Redis migration is needed.

## Sign-off

A release is approved only when every row is signed. Record the evidence
(CI run, `/readyz` output, drill record), not just a name.

| Area | Owner role | Name | Date | Evidence / result |
| --- | --- | --- | --- | --- |
| Release owner | owner |  |  | CI run URL, commit, VERSION |
| Backend and API | backend-developer |  |  | pytest, Ruff, Bandit, pip-audit |
| Security review | security-specialist |  |  | authz, secrets, TLS, Trivy |
| QA / acceptance | qa |  |  | smoke test, `/readyz` |
| Database and restore | database-specialist |  |  | backup drill record |
| Operations | devops |  |  | deploy, proxy, retention, rollback rehearsal |

## Known blockers carried into Day 2

- No image signing or attestation (cosign/SLSA); SBOM is informational and
  non-blocking.
- SSH transport and browser terminal are P2; Guacamole WebSocket tunneling,
  recording and credential brokering are P2.
- RustDesk is a native-client handoff, not browser embedding.
- No account administration UI, password reset or account recovery.
- CSP still permits inline script/styles; migrate to nonces/hashes.
