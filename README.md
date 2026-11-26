# Nexus Workspace

**Status: Day 1 release candidate (v0.1.0), NOT production ready for P2 remote transports.** See `docs/RELEASE.md` for the deploy, backup-drill, rollback and sign-off checklist; `/readyz` reports database and rate-limit backend readiness. This package adds a real Flask/SQLAlchemy authentication gate (local password + required TOTP; optional OIDC), PostgreSQL, and Docker to the previous interactive NEXUS mockup. Device inventory (tags, folders, favorites, sharing) is persisted and served by the API. RDP **and VNC** launches are **authorized by NEXUS before** any Guacamole gateway session is created; SSH has a real authorization/session stub but no transport yet, and RustDesk hands off to the native client without browser embedding. The workspace dashboard is bound to real server data: visible devices from `GET /api/devices`, authorized `RemoteSession` rows from `GET /api/sessions`, and a paginated audit feed from `GET /api/audit`. Terminal input and SFTP file browsing are explicitly **pending/unavailable** until the P2 transports land; no shell output or sample files are rendered. See `docs/UI_SECURITY.md` for the clipboard, keyboard and CSP notes.

## Local start

1. Copy `.env.example` to `.env` and `chmod 600 .env`; generate unique random values for `NEXUS_SECRET_KEY`, `NEXUS_TOTP_KEY` (Fernet key), `POSTGRES_PASSWORD` and `REDIS_PASSWORD`. See `docs/SECRETS.md` for the format and minimum lengths.
2. For loopback-only HTTP development set `NEXUS_ENV=development` and `NEXUS_SECURE_COOKIES=0`. **Never use this in production.** Compose defaults to `NEXUS_ENV=production` and secure cookies.
3. Validate the secret policy, then run `docker compose up --build -d`. The container entrypoint applies Alembic migrations before gunicorn starts.

       scripts/check-secrets.sh .env
       docker compose up --build -d
4. Run `docker compose exec -it nexus flask --app app.main create-user` and enter email, role and a strong password.
5. Open `http://127.0.0.1:8080`, sign in and enroll TOTP.
6. Shut down with `docker compose down` (do not use `-v` unless you intend to delete database data).

The Docker app is bound to localhost by default; put a properly configured TLS reverse proxy in front of it before any network deployment. **Do not expose this development build to the internet.** The compose stack uses a `frontend` bridge (proxy to nexus) and an internal `backend` bridge (nexus to PostgreSQL/Redis); only nexus publishes a loopback port. See `docs/TOPOLOGY.md` for the network and hardening contract, and `docs/BACKUP.md` for the optional pg_dump sidecar and restore drill.

## Migrations, dependency lock, and CI

- Schema changes are versioned with Alembic via Flask-Migrate. Apply with `docker compose exec nexus flask db upgrade`; the container entrypoint also runs `flask db upgrade` on start.
- A database created by the old `create_all()` scaffold has no `alembic_version` table. Mark the baseline once: `docker compose run --rm -e NEXUS_DB_STAMP_BASELINE=1 nexus flask db upgrade`. For a fresh database, just `docker compose up`.
- Runtime dependencies live in `requirements.in` and are hash-locked in `requirements.lock`. Rebuild the lock with `pip-compile --generate-hashes requirements.in` after installing pip-tools; `requirements-dev.in`/`requirements-dev.lock` cover CI tooling.
- The Docker build installs with `pip install --require-hashes -r requirements.lock`, runs as the unprivileged `nexus` user, and defines a `/healthz` HEALTHCHECK (also set in `compose.yaml`). The image carries OCI version/revision labels from the `VERSION` file and the CI commit; `/readyz` checks the database and shared rate-limit backend.
- `.github/workflows/ci.yml` runs the deployment secret policy, Ruff, Bandit, pytest, pip-audit, a Docker build tagged `ci`/`<sha>`/`<version>`, a container healthcheck smoke test, a blocking Trivy image scan, and a non-blocking informational SBOM. Provenance limits are documented in `docs/PROVENANCE.md`.

## OIDC (development integration)

Set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and configure the provider callback URL `https://YOUR_HOST/oidc/callback`. An admin must create the local user and bind the **verified issuer + subject pair** with `docker compose exec -it nexus flask --app app.main bind-oidc`. Login matches both values; the subject alone is never trusted. OIDC users also perform NEXUS TOTP. No JIT provisioning, group claims, SCIM or automatic account linking (including by email) is enabled.

## Device inventory API

All routes require an authenticated session with the matching RBAC permission and never trust browser-supplied ownership.

- `GET /api/devices` lists visible devices. Optional filters: `q` (name/host/notes/tag substring), `protocol` (`ssh`, `rdp`, `vnc`, `rustdesk`), `tag` (exact, case-insensitive), `folder` (integer id), `favorite=1|0` (current user).
- `POST /api/devices` and `PATCH|PUT /api/devices/<id>` accept `name`, `protocol`, `host`, `folder_id`, `tags` (array or comma-separated string), `notes` and `guac_connection_id` (server-managed RDP/VNC mapping). Server-dialled hosts are checked by `validate_device_host`; a `rustdesk` host is a peer ID validated as an ID (never resolved) because NEXUS does not dial it. Rejected targets are audited.
- `POST|DELETE /api/devices/<id>/favorite` toggles the current user's favorite. `GET /api/devices/<id>` includes `tags`, `notes`, `last_seen` and `favorite`.
- `GET|POST /api/devices/<id>/shares` and `DELETE /api/devices/<id>/shares/<user_id>` manage direct shares (`read`/`control`); only the owner, an admin or an owner-role account may manage them.
- `GET|POST /api/folders/<id>/shares` and `DELETE /api/folders/<id>/shares/<user_id>` share a folder; contained devices inherit `read`/`control` access.

Auditors can read and search the full inventory but cannot write devices, favorites or shares.

## Guacamole RDP and VNC

The `guacamole/` directory contains gateway setup notes and compose configuration. NEXUS authorizes each RDP or VNC launch server-side (device control permission, host validation, a short-lived `remote_session`) before minting a Guacamole token. Configure `GUAC_API_URL`, `GUAC_ADMIN_USER`, `GUAC_ADMIN_PASS` and optional `GUAC_TOKEN_TTL` on the NEXUS server, and set each device's `guac_connection_id` through the API. The browser no longer stores gateway URLs or ID mappings. **Admin credentials never reach the browser; a full WebSocket tunnel is P2.** See `docs/GUACAMOLE_NATIVE.md` and `docs/VNC_VIA_GUACAMOLE.md`.

- `POST /api/devices/<id>/rdp-launch` and `POST /api/devices/<id>/vnc-launch` create an active `remote_session` and return `{launch_url, session_id, expires_in, expires_at}`; they fail with 403 (no control access), 400 (bad host/wrong protocol), 409 (no mapping), 502 (gateway rejected auth) or 503 (gateway unconfigured).
- `GET /guac/<session_id>?t=...` is the authorization gate; it redirects to Guacamole only for a live NEXUS login, an active unexpired session, and a matching opaque launch token.
- `GET /api/sessions` lists own sessions (owner/admin see all); `DELETE /api/sessions/<id>/close` ends one and audits `session_end`.
- `GET /api/audit?limit=50&offset=0` returns the workspace audit feed newest-first with `{events, pagination}`. Operators and other non-audit roles see only their own rows; roles with `audit:read` (owner, admin, auditor) see all rows, matching `/admin/audit`. `limit` is 1–200 and invalid values return 400. The workspace UI uses this endpoint for its activity panel and Audit Logs page.

## SSH and RustDesk brokers

- `POST /api/devices/<id>/ssh-launch` runs the real authorization gate (control access, `protocol == 'ssh'`, netguard host validation, known-host policy), creates an active `remote_session` and returns `{session_id, websocket_url, expires_in, expires_at, known_hosts_mode}`. The attach URL `/ssh/<session_id>` enforces login, ownership, active-status and expiry, then returns `501 ssh_transport_pending`: the paramiko/asyncssh transport and browser terminal are P2. `SSH_KNOWN_HOSTS_STRICT` defaults to strict and rejects browser-supplied host keys; `SSH_LAUNCH_TTL` defaults to 3600 seconds. See `docs/SSH_BROKER.md`.
- `POST /api/devices/<id>/rustdesk-launch` returns `{client_url, protocol, instructions}` with a `rustdesk://<id>` deep link for the native client. NEXUS does not proxy the stream, store a RustDesk password or claim browser embedding, and creates no misleading session row; it audits `rustdesk_launch`. See `docs/RUSTDESK.md` for self-hosting, licensing and limitations.
- Device credentials are **not** stored in NEXUS. The P2 vault boundary is in `docs/CREDENTIAL_VAULT.md`.

## Release readiness

- `/healthz` is liveness only (no database or Redis dependency). `/readyz` returns `{status, checks:{db, redis}}`: `200` when the database is reachable and Redis is reachable or explicitly disabled (`memory://` in development), otherwise `503`. It never echoes connection URIs.
- The release gate, secret rotation, TLS termination, restore drill, rollback and sign-off table are in `docs/RELEASE.md`; audit/log retention is in `docs/LOG_RETENTION.md`.

## Backups

The optional `backup` profile runs a pg_dump sidecar on the backend network:

    docker compose --profile backup up -d backup   # daily loop
    docker compose --profile backup run --rm -e BACKUP_ONCE=1 backup

Dumps are compressed, checksummed and retained for `BACKUP_RETENTION_DAYS`
(default 7). Redis is stateless and is not backed up. Verify the checksum and
rehearse a restore into a scratch database before relying on a dump; the full
procedure, disaster recovery and volume-snapshot notes are in `docs/BACKUP.md`.

## Known limitations / production blockers

- Device inventory persistence, tagging, favorites and owner/folder sharing are implemented and authorized server-side. SSH is an authorization/session stub with no transport; RustDesk is a native-client handoff, not browser embedding. The workspace activity feed and Audit Logs page read the real `/api/audit` endpoint. Terminal input, SFTP file browsing and automations remain unavailable; credential brokering is still missing.
- No backup codes, password reset, account administration UI, account recovery, email verification, or session revocation dashboard.
- TOTP seeds are encrypted at rest with `NEXUS_TOTP_KEY` (Fernet envelope encryption). Rotate keys by prepending the new key to the comma-separated value; old keys remain valid for decryption. Recovery codes are hashed, single-use and shown once.
- Existing plaintext TOTP seeds are cleared by migration `0002_authz_lifecycle`, so affected users must re-enroll.
- In-memory rate-limit storage is per-process and unsuitable for multiple replicas; use Redis or an equivalent shared store.
- Session revocation uses a per-user version counter (sign out everywhere, admin revoke, password/MFA resets). Account lockout and rate limiting with shared storage remain P0 follow-ups.
- Authenticated OIDC users are matched only to pre-bound subjects under the single configured issuer. Validate provider MFA claims and account lifecycle requirements before enterprise use.
- RDP and VNC use a server-side Guacamole REST launch gate and `remote_session` lifecycle. Legacy localStorage gateway mappings are ignored; full WebSocket tunneling, recording and credential brokering are P2. SSH transport and browser terminal are also P2.
- CSP currently permits inline script/styles to preserve the original mockup; migrate to external assets and strict nonce/hash CSP.
- Alembic baseline migration is present; keep every future schema change in `migrations/versions/`.
- Security, integration, and deployment tests must pass before operational access.

See `docs/AGENT_HANDOFF.md` for acceptance criteria and Day 2 boundaries.
