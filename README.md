# Nexus Workspace

**Status: Day 1 release candidate (v0.1.0), NOT production ready for P2 remote transports.** See `docs/RELEASE.md` for the deploy, backup-drill, rollback and sign-off checklist; `/readyz` reports database and rate-limit backend readiness. This package adds a real Flask/SQLAlchemy authentication gate (local password + required TOTP; optional OIDC), PostgreSQL, and Docker to the previous interactive NEXUS mockup. Device inventory (tags, folders, favorites, sharing) is persisted and served by the API. RDP **and VNC** launches are **authorized by NEXUS before** any Guacamole gateway session is created; SSH has a real authorization/session stub but no transport yet, and RustDesk hands off to the native client without browser embedding. The workspace dashboard is bound to real server data: visible devices from `GET /api/devices`, authorized `RemoteSession` rows from `GET /api/sessions`, and a paginated audit feed from `GET /api/audit`. Terminal input and SFTP file browsing are explicitly **pending/unavailable** until the P2 transports land; no shell output or sample files are rendered. See `docs/UI_SECURITY.md` for the clipboard, keyboard and CSP notes.

## Local start

1. Copy `.env.example` to `.env` and `chmod 600 .env`; generate unique random values for `NEXUS_SECRET_KEY`, `NEXUS_TOTP_KEY` and `NEXUS_TOTP_KEK` (Fernet keys; the KEK wraps the per-user TOTP DEKs), `POSTGRES_PASSWORD` and `REDIS_PASSWORD`. See `docs/SECRETS.md` for the format and minimum lengths.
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

## Deployment hardening (P0.7)

- **Split networks.** `compose.yaml` uses `frontend` (proxy ingress)
  and `backend` (NEXUS, Redis, PostgreSQL, backup; `internal: true`, no route
  off the host). A TLS proxy attaches to `frontend` only and must never join
  `backend`. PostgreSQL and Redis publish no ports; NEXUS is still published
  only on `127.0.0.1:8080`. NEXUS keeps OIDC egress through the frontend
  bridge, so a compromised data-plane container cannot call out.
- **Least privilege.** The image runs as uid/gid 10001 (no home, no login
  shell); compose pins the same identity, makes the root filesystem read-only
  with a tmpfs `/tmp`, drops all capabilities and sets `no-new-privileges`.
  The backup runner drops from root to the postgres user after fixing volume
  ownership, and keeps only `CHOWN`, `SETUID` and `SETGID` (needed for the
  chown and the gosu drop) instead of a full capability set.
- **Healthcheck.** `nexus` probes `GET /healthz` over loopback
  (`wget -qO- http://127.0.0.1:8080/healthz`); the image installs `wget`
  because `python:3.12-slim` ships no HTTP client. `healthz` and the optional
  `/readyz` (database `SELECT 1`, 503 when unavailable) are exempt from the
  rate limiter: a throttled probe must never mark a healthy process dead.
  `start_period` covers the entrypoint's migrations, and
  `depends_on: service_healthy` keeps the app from starting before PostgreSQL
  and Redis are ready.
- **Backups and DR.** The `backup` service writes a daily custom-format
  `pg_dump` to the `pg_backups` volume, keeps 14 days
  (`BACKUP_RETENTION_DAYS`, `BACKUP_INTERVAL_SECONDS` on the host), never
  publishes a port, and logs a `[backup] wrote …` line per dump (or a
  `[backup] FAILED …` line on stderr). Restore and drill steps are in
  [`docs/backup-restore.md`](docs/backup-restore.md).
- **Secrets and KEK rotation.** [`docs/secrets.md`](docs/secrets.md) inventories
  every secret, records the env-vs-KMS decision, and gives the manual
  `NEXUS_TOTP_KEK` rewrap procedure (users keep their authenticators).
- **Threat model.** [`docs/threat-model.md`](docs/threat-model.md) covers RDP
  credentials, session hijacking, SSRF, lateral movement, tenant isolation,
  WebSocket origin and privilege escalation, with residual risks.

## Abuse controls, trusted proxy and cookies

- **Shared rate limiting.** Flask-Limiter counters live in Redis (`RATELIMIT_STORAGE_URI`, default `redis://redis:6379/0?socket_timeout=0.5&socket_connect_timeout=0.5` in `compose.yaml`) so both gunicorn workers enforce one budget. The short connect/read timeouts keep an unreachable Redis from stalling requests, and the Redis service caps memory at 64 MB with `volatile-lru` (counters are ephemeral; eviction under pressure may reset a window). `NEXUS_ENV=production` refuses to start on `memory://`, which would allow one full budget per worker. `RATELIMIT_SWALLOW_ERRORS=0` (default) fails **closed**: while Redis is unavailable, limited requests error instead of running unlimited; set `1` only to prefer availability over abuse control. `POST /api/devices` (the DNS-resolving create path) has its own 20-per-minute per-account limit in addition to the global 120-per-minute limit.
- **Trusted proxy.** `ProxyFix` trusts the rightmost `NEXUS_TRUSTED_PROXY_HOPS` entries of `X-Forwarded-For`/`X-Forwarded-Proto` (default 1). The TLS proxy must overwrite/append those headers; never expose the app directly with `X-Forwarded-For` trusted, or a client can choose its own rate-limit bucket.
- **TLS-only cookies and HSTS.** Production forces `SESSION_COOKIE_SECURE` even if `NEXUS_SECURE_COOKIES=0` leaks into the environment, and secure responses carry `Strict-Transport-Security: max-age=31536000; includeSubDomains`. Terminate TLS at the proxy and forward `X-Forwarded-Proto: https`; plain-HTTP login then fails closed.
- **Redacted structured logging.** audit events are written to the `Audit` row and as JSON lines on the `nexus.audit` logger, which owns a stderr `StreamHandler` and does not propagate to the root logger. `log_redacted()` drops keys naming emails, hosts/addresses, credentials, tokens, secrets, codes or sessions (snake_case and camelCase) and replaces email-shaped values, so metadata can be attached without leaking secrets. Audit identity fields (`event`, `user_id`, `correlation_id`) cannot be overridden through metadata.

## Egress policy (device hosts)

`POST /api/devices` validates the destination before storing it (`app/egress.py`). Private, loopback, link-local, CGNAT, unique-local and cloud-metadata addresses are refused. Hostnames must resolve, and every A/AAAA answer from two consecutive lookups must be globally routable, so a public→private flip is refused as a DNS-rebinding attempt (round-robin public answers are fine). Deliberately store an internal destination with `NEXUS_EGRESS_ALLOWLIST` (comma-separated IPs, CIDR networks or hostnames; CIDRs are parsed strictly, so a network with host bits set is a configuration error). `compose.yaml` forwards this variable from the host environment or `.env`; it defaults to empty, which denies the ranges above. A hostname entry allows an unresolvable name (split-horizon DNS), but does not authorise private addresses it may resolve to: add the address or CIDR as well. Malformed entries stop a production start (development ignores them). Device creation returns 400 for destinations that older builds accepted. Create-time validation cannot close rebinding after storage: the connection path must call `app.egress.resolve_validated_address()` at use time, pass the create-time validated answers as `stored=`, and dial the returned address instead of resolving the name again. Every current answer must still pass the address policy, and the dialed address must be one that was validated when the device was saved (public round-robin additions are tolerated, a name that newly answers private space is refused). Device creation now stores the create-time validated answers in `device.validated_addresses` (JSON) for that `stored=` comparison; an allowlisted split-horizon name that did not resolve stores SQL NULL, meaning nothing was validated to pin, so the connection path must pass `stored=None` and re-resolve (an empty set would refuse every answer). No connector exists in this revision, so the residual remains open until the connection path reads the column (see `docs/RELEASE-NOTES.md`, Task 5).

## OIDC (development integration)

Set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and configure the provider callback URL `https://YOUR_HOST/oidc/callback`. An admin must create the local user and bind the **issuer + verified provider `sub`** with `docker compose exec -it nexus flask --app app.main bind-oidc`. Login maps only on the exact `(issuer, subject)` pair: an unbound subject, a subject from another issuer, or a matching email is denied with 403 and audited. The IdP policy also requires the `email_verified` claim; set `OIDC_REQUIRE_VERIFIED_EMAIL=0` only for a provider that cannot assert it. OIDC users also perform NEXUS TOTP. No JIT provisioning, group claims, SCIM or automatic account linking is enabled. Bindings created before this change have no issuer; rebind them or they will be denied.

## Account lifecycle (admin APIs)

All lifecycle errors are JSON; authenticated mutations require the session's
CSRF token in `X-CSRFToken`. Admin-only routes consult the stored global role,
never a browser-supplied value.

- `POST /api/users/invite` `{email, role}` — creates a passwordless,
  unverified account (201) or re-issues a token for an existing email (200).
  The response carries `invite_token` once; only its SHA-256 digest is stored.
  Deliver it out of band. Re-inviting is also the admin password-reset path.
- `POST /api/users/<id>/disable` — sets `active=false`, bumps the revocation
  epoch and deletes every session row. Self-disable is refused (400).
- `POST /api/auth/change-password` `{current_password, new_password}` — signs
  out every session, including the caller. Passwordless (OIDC) accounts must
  supply a current authenticator `code` instead of a current password.
- `POST /api/auth/reset-password` `{token, new_password}` — redeems a single-use
  admin token, records admin-attested acceptance (`email_verified_at`; this
  build sends no verification email, so it does not prove mailbox control),
  revokes sessions and refuses disabled accounts. Tokens expire after 24 hours.
- `POST /api/credentials/rotate` — re-wraps the caller's TOTP envelope under a
  fresh DEK; requires a password + current code step-up. The enrolled seed is
  unchanged.

Audit rows: `user_invited`, `user_disabled`, `password_changed`,
`password_reset` and `credential_rotated` (plus failure events). Tokens and
addresses never enter audit metadata.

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

The gateway is published on `127.0.0.1:8081` while NEXUS owns `127.0.0.1:8080`; the Settings default is `http://127.0.0.1:8081/guacamole/`. Change it in **Settings → RDP gateway** for any other host/port. Never expose the gateway or RDP/3389 publicly.

## Known limitations / production blockers

- Device inventory persistence, tagging, favorites and owner/folder sharing are implemented and authorized server-side. SSH is an authorization/session stub with no transport; RustDesk is a native-client handoff, not browser embedding. The workspace activity feed and Audit Logs page read the real `/api/audit` endpoint. Terminal input, SFTP file browsing and automations remain unavailable; credential brokering is still missing.
- No backup codes, password reset, account administration UI, account recovery, email verification, or session revocation dashboard.
- TOTP seeds are encrypted at rest with `NEXUS_TOTP_KEY` (Fernet envelope encryption). Rotate keys by prepending the new key to the comma-separated value; old keys remain valid for decryption. Recovery codes are hashed, single-use and shown once.
- Existing plaintext TOTP seeds are cleared by migration `0002_authz_lifecycle`, so affected users must re-enroll.
- In-memory rate-limit storage is per-process and unsuitable for multiple replicas. Use Redis only, via a `redis://` or `rediss://` URI in `RATELIMIT_STORAGE_URI`/`REDIS_URL`: startup refuses `memory://` and every non-Redis backend in production, and the same store backs the per-user session-slot counter.
- Session revocation uses a per-user version counter (sign out everywhere, admin revoke, password/MFA resets). Account lockout and rate limiting with shared storage remain P0 follow-ups.
- Account lifecycle APIs exist (admin invite/create, disable, self-service password change, single-use token password reset, and TOTP credential rotation), but there is no administration UI and **no mail transport**: `POST /api/users/invite` returns the invite/reset token once for the admin to deliver out of band. Invited accounts have no password until the token is redeemed; `email_verified_at` records that admin-attested redemption, not proof of mailbox control. Disabling is not reversible through the API yet; an operator must re-enable the account directly. TOTP recovery codes and `POST /api/auth/revoke-sessions` exist; only an admin can recover a lost authenticator. Sessions are server-side and individually revocable (`sessions` table, hashed tokens); the table has no dashboard, and expired rows are pruned per user on login plus lazily on lookup (a dormant account waits for the Alembic-era maintenance sweep).
- TOTP seeds are envelope-encrypted (new enrollments also keep the legacy Fernet column in sync) with per-user DEKs wrapped by `NEXUS_TOTP_KEK`; the KEK must be supplied from outside the database. Automated KEK rotation is not implemented; the manual rewrap (maintenance window, one transaction) is in `docs/secrets.md`. Losing the KEK without a rewrap makes TOTP envelopes unrecoverable.
- PostgreSQL is backed up daily to the local `pg_backups` volume (14 days, no WAL archiving), so RPO is up to 24 hours. The volume is not encrypted by this build and no off-host copy is automatic: copy and encrypt dumps off-host, and run the restore drill in `docs/backup-restore.md` before relying on them.
- Rate-limit counters use Redis and are shared by both gunicorn workers; losing Redis resets the windows. Counter storage is ephemeral and not persisted. `NEXUS_TRUSTED_PROXY_HOPS` assumes the TLS proxy appends `X-Forwarded-For`; a direct client can otherwise spoof its bucket.
- `POST /api/auth/revoke-sessions` and `DELETE /api/auth/sessions` delete every server-side session for the caller, and logout deletes its own; there is still no per-device listing or revocation dashboard. Full account lockout policy is not implemented.
- Authenticated OIDC users are matched only to pre-bound subjects under the single configured issuer. Validate provider MFA claims and account lifecycle requirements before enterprise use.
- RDP and VNC use a server-side Guacamole REST launch gate and `remote_session` lifecycle. Legacy localStorage gateway mappings are ignored; full WebSocket tunneling, recording and credential brokering are P2. SSH transport and browser terminal are also P2.
- Legacy mockup uses localStorage for Guacamole URLs and ID mappings; these are not secrets, but production mappings must be server-managed and authorized.
- CSP is same-origin only (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`); scripts and styles are external bundles under `app/static`, so inline code is refused rather than permitted by a nonce/hash. `frame-ancestors 'none'`, `object-src 'none'` and `base-uri 'none'` close framing and injection paths.
- Security, integration, and deployment tests must pass before operational access.

See `docs/AGENT_HANDOFF.md` for acceptance criteria and Day 2 boundaries.
