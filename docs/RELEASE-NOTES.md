# Release notes and deployment gates

## 2026-11-28 — TLS lockdown slice: Caddy edge on ports 80/443

**Status: deployment change; no schema revision.** Compose now includes a
Caddy `tls-proxy` that terminates HTTPS on host loopback ports 80 and 443 and
forwards to `nexus:8080`. NEXUS itself stays on `127.0.0.1:8080`. The
supported production certificate topology and the `DOMAIN`-flip warning are in
`README.md`.

### Required before upgrading

- [ ] **Free host ports 80 and 443.** `docker compose up` fails on a port
      conflict if a host web server, tunnel or another compose project already
      binds them. Move or stop that listener first.
- [ ] **Keep the loopback bindings.** A host forwarder/DNAT or L4 tunnel must
      reach `127.0.0.1:80`/`443`; do not rebind the compose ports to `0.0.0.0`.
- [ ] **Set `DOMAIN`/`TLS_EMAIL` only after DNS and the forwarder work.**
      ACME failure leaves the `:2019` healthcheck green (5 failed validations
      per hostname per hour), so verify with an external
      `curl -I https://$DOMAIN/`.
- [ ] **Preserve the new volumes.** First start creates `caddy_data`
      (certificates and ACME account) and `caddy_config` (autosaved config).
      Losing `caddy_data` forces re-issuance, subject to ACME limits.

### Behaviour changes

- NEXUS behind the proxy now receives `X-Forwarded-Proto: https` and emits
  HSTS; production pins `PREFERRED_URL_SCHEME=https`. Session cookies remain
  `SameSite=Lax` for the OIDC round-trip.
- The edge does not compress responses (BREACH). The local CA is untrusted, so
  local smoke uses `curl -k`: `https://localhost/healthz` returns 200 and
  `https://localhost/` returns 302 to `/login`, both with HSTS.


## 2026-11-28 - Native RDP/VNC providers: hard release gate and migration gate

**Status: hard release gate for the flag-gated native viewers. No schema
change, no migration, and no change to the Guacamole redirect.**

### Required before enabling `NEXUS_NATIVE_REMOTE_ENABLED`

- [ ] **Provision the server-side credential stores.** `NEXUS_RDP_CREDENTIALS`
      and `NEXUS_VNC_CREDENTIALS` are JSON objects keyed by device id, with a
      mandatory `host` pin (and an optional `address` pin) per entry. A
      missing or mismatched pin fails closed as `provider_misconfigured`
      before any dial. The stores are **validated but not consumed** by this
      release: `build_target` pins and validates each entry and discards it,
      and the NLA/RFB bridge that `credentials_for()` feeds is
      **not yet wired**. An empty store therefore leaves the handshake path
      with no credential to use; it does not fall back to another credential.
      See [`docs/secrets.md`](secrets.md).
- [ ] **Wire the variables into the `nexus` service environment** (compose or
      deployment override) and keep the values in the host `.env` at mode
      0600. They are never stored in the database.
- [ ] **Record pins and hashes.** IronRDP `ironrdp-v0.17.0` and noVNC
      `v1.7.0` must match
      [`docs/upstream/remote-providers-inventory.md`](upstream/remote-providers-inventory.md),
      the lock manifest and the vendored artifact SHA-256.
- [ ] **Fix the TLS proxy.** Forward the public **Host header** and
      `X-Forwarded-Proto: https` (ProxyFix `x_proto=1`) and pass the WebSocket
      upgrade headers. Otherwise every handshake closes 4403.
- [ ] **Pass staging and obtain human approval.** Run
      [`docs/runbooks/remote-providers-staging.md`](runbooks/remote-providers-staging.md)
      and record the completed matrix; a green pipeline is not approval.
- [ ] **Record the rollback path:** flag off plus the previous approved image
      digest. There is no auto-deploy.

### Behaviour changes

- `NEXUS_NATIVE_REMOTE_ENABLED` defaults off. With it off, the workspace is
  unchanged and RDP/VNC actions keep using Guacamole. With it on, the
  workspace renders a native viewer for `/?device=<id>` and connects through
  the authenticated gateway; the gateway still enforces session and group
  authorization on every handshake.
- Credentials stay server-side and are **validated but not consumed** today.
  `build_target` reads each entry in process, checks its shape and pins, and
  discards it; the current byte proxy never receives credential material.
  `credentials_for()` is reserved for an NLA/RFB authentication bridge that
  is **not yet wired**. The store never appears in the database, audit rows,
  logs or a browser response.
- `SOCK_SERVER_OPTIONS` bounds WebSocket frames (`max_message_size` 1 MiB,
  `ping_interval` 25 s, `receive_bytes` 64 KiB). Tune only with a staging run.

### Known limitations

- **Live-session revocation (Task 4 F5):** revocation applies on the next
  handshake; an already-open stream continues until one side closes. Flag off
  and a container recreate drop all native streams.
- **Viewer decode (Task 6 N1/N2):** until the built IronRDP bundle replaces
  the stub, the viewer is a transport shell. Staging validates handshake,
  authZ, audit, CSP and byte flow, not rendered pixels; repeat the human
  DevTools pass after each bundle change.
- **Password-protected VNC** is not supported by the byte-proxy slice and
  fails closed (Task 7 finding 7).
- **Read grants connect:** the existing `read` group role can open a native
  session, matching the shared-device read rule. Treat group membership as
  remote-desktop access.

### Rollback

1. Set `NEXUS_NATIVE_REMOTE_ENABLED=0` and recreate the `nexus` container;
   the Guacamole path is unchanged and immediately available.
2. Redeploy the previous approved image digest; do not rebuild.
3. **Flag off is not an access control.** `NEXUS_NATIVE_REMOTE_ENABLED` gates
   rendering, not authorization: the gateway keeps authorising handshakes and
   already-open streams keep running. To actually block a user or host, revoke
   sessions/disable the accounts and remove the destination from
   `NEXUS_EGRESS_ALLOWLIST` (or stop the container).
4. Verify sign-in, the Guacamole redirect, audit reads and health.
5. Record the failing gate and the restored digest in the change ticket.

Provider-only updates ship no schema change, so rollback does not touch the
database. If a future update includes a migration, use the Alembic gate and a
tested restore rather than a downgrade.

### Guacamole migration gate

**Guacamole redirect remains until explicit migration decision.** This
release runs both paths side by side. Removing or replacing the redirect is a
separate change that requires the staging/rollback evidence and the written
decision described in the staging runbook; it is not implied by enabling the
native flag.

## 2026-11-27 — Final fix wave: adopted MFA rows, CI head, doc reconciliation

**Status: behaviour change for adopted authenticator rows; CI correction. No
new schema revision.**

### Required before upgrading

- [ ] **Recover adopted authenticators explicitly.** The Alembic baseline drops
      the plaintext `user.totp_secret` column but keeps `totp_enabled` on an
      adopted row. The login gate no longer mints a replacement seed for an
      enabled account whose envelope is missing: `GET/POST /mfa` returns 409
      (`admin_recovery`) and audits `totp_envelope_missing`. An administrator
      must run `POST /api/admin/users/<id>/totp-recovery` and the user enrolls
      again. Accounts with `totp_enabled = false` still auto-generate a
      pending seed on first enrollment, and a completed first enrollment keeps
      writing the `totp_enrolled` audit row.
- [ ] **No action for fresh deployments.** New installs enroll through the
      normal flow; the guard only applies to `totp_enabled = true` rows that
      lost their envelope (adoption, partial restore, or corruption).

### Behaviour changes

- **No silent MFA reset on upgrade.** Previously an adopted row
  (`totp_enabled = true`, no envelope) generated a fresh seed on `/mfa`, and
  because `totp_enabled` was already true the successful code was not audited
  as `totp_enrolled`. The account now refuses the re-enrollment and is
  recoverable only through the audited admin path, matching the README's
  documented "users without an envelope need admin recovery".
- **CI deploy-check pins the real head.** The workflow asserted
  `0001_baseline (head)` after `0002_lifecycle` became head, so the job failed
  on a correct database. It now asserts `0002_lifecycle`, and
  `test_ci_workflow_covers_required_checks` fails if the workflow drifts from
  the head revision again.
- **Documentation reconciled with delivered code.** README no longer claims
  that no API exposes audit rows (it names `GET /api/audit` and the missing
  viewer UI), the Alembic stamp guidance uses `0002_lifecycle`, and
  `docs/AGENT_HANDOFF.md` replaces its "deferred RBAC and migration seam"
  notes (stored-but-unconsulted roles, `create_all`, no migrations, no Redis)
  with the delivered state. `docs/secrets.md` records that the KEK fail-fast
  applies in production; development derives a key from `NEXUS_SECRET_KEY`
  when `NEXUS_TOTP_KEK` is unset.

## 2026-11-27 — Task 8: account lifecycle, rotation, OIDC issuer+subject

**Status: schema change (Alembic 0002) and OIDC login policy change.**

Alembic revision `0002_lifecycle` adds four nullable `user` columns:
`oidc_issuer`, `email_verified_at`, `lifecycle_token_hash` (indexed) and
`lifecycle_token_expires`. `email_verified_at` is **admin-attested**, not
email-proven: this build sends no verification email, so redeeming an
admin-delivered token records that the holder accepted the invitation, not
that they control the mailbox. No backfill is needed; the entrypoint applies
the revision automatically. An admin can invite/create passwordless accounts,
disable accounts and revoke every session immediately, change passwords,
redeem single-use 24-hour password-reset tokens, and rotate the TOTP envelope
DEK. Every action is audited.

### Required before upgrading an existing deployment

- [ ] **Back up the database**, then let the entrypoint run
      `flask db upgrade head` (revision 0002) before gunicorn starts.
- [ ] **Rebind OIDC accounts.** Login now matches only
      `(user.oidc_issuer, user.oidc_subject)`. Bindings created by the old
      `bind-oidc` command have a NULL issuer and are denied with 403 until an
      administrator runs the updated command (it asks for the issuer, defaulting
      to `OIDC_ISSUER`).
- [ ] **Review the IdP email policy.** `OIDC_REQUIRE_VERIFIED_EMAIL` defaults to
      `1`: a login without `email_verified: true` is refused. Set `0` only if
      the provider cannot assert it.
- [ ] **Deliver tokens out of band.** There is no mail transport.
      `POST /api/users/invite` returns `invite_token` once; only its SHA-256
      digest is stored. Treat it like a password. Re-inviting an existing email
      is the admin password-reset path.

### Behaviour changes

- Disabled accounts cannot authenticate and all their server-side sessions are
  deleted in the same transaction as the `active=false` change; the
  `session_version` bump also retires legacy epoch cookies. An admin cannot
  disable their own account.
- Password change and password reset sign out every session, including the
  caller. Password reset records admin-attested acceptance (not email proof)
  but does not touch the TOTP seed, so the authenticator keeps working. A
  password change also clears any outstanding invite/reset token.
- `POST /api/credentials/rotate` re-wraps the TOTP seed under a new DEK and
  requires a password + current authenticator step-up; the enrolled seed does
  not change.
- OIDC still has no JIT provisioning and no email linking. The issuer claim is
  checked against `OIDC_ISSUER` when present.


## 2026-11-27 — Task 7: Alembic baseline, deterministic lockfile, CI scans

**Status: schema ownership change and deployment gate.** Alembic now owns the
schema; the application no longer calls `db.create_all()`. The container
entrypoint runs `flask db upgrade head` before gunicorn, and the image installs
only from the hash-pinned `requirements.lock`.

### Required before upgrading an existing deployment

- [ ] **Back up the database.** The baseline adopts a pre-Alembic
      `create_all()` volume instead of refusing it, and that adoption changes
      columns.
- [ ] **Run the migration through the entrypoint.** `compose.yaml` starts the
      image normally; the entrypoint applies the baseline before serving. A
      failed migration aborts the container. Existing volumes are adopted:
      missing Task 2/3/5 columns are added (`user.totp_envelope`,
      `user.totp_dek_wrapped`, `user.session_version`, `user.oidc_subject`,
      `audit.correlation_id`, `audit.meta_json`, `device.validated_addresses`),
      NULL `audit.timestamp` rows are backfilled with the current UTC time,
      the column is normalized to timezone-aware and made NOT NULL. `audit.meta_json` stays nullable (no
      metadata is legitimate) and is not backfilled.
- [ ] **Plaintext TOTP seeds are removed.** If the volume still has the
      obsolete `user.totp_secret` column, the baseline drops it. Users whose
      authenticator was never migrated to an envelope cannot decrypt a seed and
      need the admin recovery flow; this is the Task 2 gate, now enforced.
      The baseline keeps `totp_enabled = true` on those rows, so the login gate
      refuses them with 409 and audits `totp_envelope_missing` instead of
      minting a replacement seed (a silent re-enrollment would also skip the
      `totp_enrolled` audit event). An administrator must run
      `POST /api/admin/users/<id>/totp-recovery` before the user can sign in.
- [ ] **Stamp only when the schema already matches.** If an operator already
      applied the columns and the NOT NULL change manually, run
      `flask db stamp 0002_lifecycle` — the current head, which includes the
      Task 8 columns — instead of upgrade (upgrade remains idempotent for
      table/column creation, but stamping records the correct revision).
- [ ] **Install deterministically.** The image runs
      `pip install --require-hashes -r requirements.lock`; regenerate the lock
      with `pip-compile --generate-hashes --output-file=requirements.lock
      requirements.txt` after changing `requirements.txt`. Do not edit the
      lock by hand.

### Behaviour changes

- `db.create_all()` is gone from `app/main.py`. Development and test fixtures
  still call it explicitly; production relies on Alembic only. Importing the
  app no longer inspects or alters the database, so a pre-Alembic volume stays
  importable and the entrypoint can adopt it.
- `device.validated_addresses` stores the create-time validated A/AAAA answer
  set as JSON for the Task 5 create-time pin. It is never returned by
  `device_json()`. An allowlisted split-horizon name that did not resolve at
  creation stores NULL (not `[]`): the connection path passes `stored=None` to
  re-resolve under the policy, while an empty set would refuse every answer.
- Direct dependencies moved to Flask 3.1.3, Authlib 1.9.10 and requests 2.34.2
  so the new dependency audit starts from a clean pinned set.

### Rollback

- **Production:** restore the database backup and redeploy the previous image.
  Do **not** use `flask db downgrade base` as a rollback: the baseline's
  downgrade drops every application table (it exists for disposable
  environments and CI only).
- **Disposable/dev:** `flask db downgrade base` followed by
  `flask db upgrade head` rebuilds the schema; all data is lost.

### CI gates added

- `test`: SQLite suite from the hash-pinned lock.
- `postgres`: full suite with PostgreSQL 17 parity plus the Alembic
  upgrade/inspect/downgrade roundtrip on a disposable database.
- `sast`: bandit over `app/` (medium and above).
- `dependencies`: pip-audit over the locked set.
- `image`: Trivy CRITICAL/HIGH scan of the built image (fixed findings only).
- `deploy-check`: `docker compose config`, image build, entrypoint migration
  against a fresh database, and a non-root UID assertion.

## 2026-11-27 — Task 5: shared rate limiter, trusted proxy, TLS-only cookies, redacted logs

**Status: deployment gate and schema change.** Rate-limit counters move from
per-worker memory to Redis, `X-Forwarded-*` is trusted only from the configured
number of proxy hops, production forces TLS-only cookies and HSTS, device
creation gets its own abuse budget, and audit metadata is redacted.

### Required before upgrading an existing deployment

- [ ] **Run a shared counter store.** `compose.yaml` now starts
      `redis:7-alpine` and sets `RATELIMIT_STORAGE_URI=redis://redis:6379/0?socket_timeout=0.5&socket_connect_timeout=0.5`.
      With `NEXUS_ENV=production`, an unset value or `memory://` stops startup:
      memory counters are per gunicorn worker, so two workers would each grant
      the full budget. Non-compose deployments must set the URI themselves. The
      0.5 s socket/connect timeouts keep an unreachable Redis from stalling
      requests; the service runs with `--maxmemory 64mb --maxmemory-policy
      volatile-lru`, so counters are bounded and may be evicted under memory
      pressure (an evicted counter resets its window; counters are ephemeral).
- [ ] **Choose the counter-store outage policy.** `RATELIMIT_SWALLOW_ERRORS=0`
      (default) fails **closed**: when Redis is unreachable, requests that hit
      a limited route return an error instead of running unlimited. Set it to
      `1` only when availability outranks abuse control; limits are then
      skipped for the duration of the outage and are not queued.
- [ ] **Set the trusted proxy hop count.** `NEXUS_TRUSTED_PROXY_HOPS`
      (default 1) is how many TLS proxies sit in front of NEXUS. Every proxy
      must append/overwrite `X-Forwarded-For`, because ProxyFix trusts only the
      rightmost hops. Never expose the app directly with these headers trusted.
- [ ] **Terminate TLS and forward the scheme.** Production always forces
      `SESSION_COOKIE_SECURE` (the `NEXUS_SECURE_COOKIES=0` escape hatch is
      ignored) and adds `Strict-Transport-Security` to secure responses. The
      proxy must send `X-Forwarded-Proto: https`; otherwise login cookies are
      not sent back and the app is unusable over plain HTTP by design.
- [ ] **Add the `audit.meta_json` column.** No backfill is needed (nullable),
      but `db.create_all()` does not alter existing tables. Recreate the volume
      (`docker compose down -v`, which deletes data) or run
      `ALTER TABLE audit ADD COLUMN meta_json TEXT;` before starting this build.
      (Task 7 supersedes this manual step: the Alembic baseline adds the column
      automatically.)
- [ ] **Install the `redis` Python package** (added to `requirements.txt`);
      the `redis://` limiter backend needs it.

### Behaviour changes

- Rate-limit counters are shared by both gunicorn workers. Restarting Redis
  resets the windows; counters are intentionally not persisted. With the
  default `RATELIMIT_SWALLOW_ERRORS=0`, a counter-store outage fails closed
  (limited requests error) instead of silently disabling limits.
- `POST /api/devices` has a 20-per-minute limit per authenticated account
  (anonymous callers are keyed by the proxy-provided client address) on top of
  the global 120-per-minute limit, bounding repeated DNS resolution.
- `X-Forwarded-For`/`X-Forwarded-Proto` are honoured for the configured hop
  count. Clients cannot open a fresh bucket by prepending their own addresses;
  only the proxy-appended value counts.
- Audit events now also emit one JSON line per event on the `nexus.audit`
  logger, which installs its own stderr `StreamHandler` and does not propagate
  to the root logger (no duplicate or root-level suppression). `log_redacted(
  event, user_id, meta)` writes redacted metadata to `audit.meta_json`; keys
  naming emails, hosts/addresses, credentials, tokens, secrets, codes or
  sessions are dropped (snake_case and camelCase are both normalised),
  email-shaped values are replaced, and metadata cannot override the canonical
  `event`/`user_id`/`correlation_id` fields. Existing `log()` calls keep
  their signature and emit no metadata.
- Secure responses carry HSTS (`max-age=31536000; includeSubDomains`).

### Open blocking prerequisite (carried from Task 4)

- **DNS rebinding is still open at connection time.** This revision adds
  `app.egress.resolve_validated_address()`, which re-resolves at use time,
  re-checks the allowlist/blocked ranges/protocol port, optionally compares
  with the create-time validated set (`stored=`), and returns the single
  address to dial. With `stored=` every current answer must still pass the
  address policy and the dialed address must be in the stored set: public
  round-robin additions are tolerated but not dialed, while a newly private
  answer or an answer set with no stored member is refused. Both validators
  share `app.egress._validate_destination()` so they cannot drift.
  No connector exists yet in this prototype, so nothing calls it in
  production: the future connection path **must** call it and dial the
  returned literal without resolving the name again. The Task 7 baseline adds
  the `Device.validated_addresses` column and device creation now persists the
  create-time answer set there, so the connection path can supply `stored=`.
  Until that broker lands (P1), the Task 4 residual remains open; Task 5 does
  not claim to close it.

## 2026-11-27 — Task 4: device egress validation (SSRF)

**Status: behaviour change and deployment note.** `POST /api/devices` now
validates the destination (`app/egress.py`) instead of only its syntax.

### Required before upgrading an existing deployment

- [ ] **Allowlist internal destinations.** A device whose host is a private,
      loopback, link-local, CGNAT, unique-local or cloud-metadata address — or
      a name that resolves to one — now returns HTTP 400 until the address,
      network or name is listed in `NEXUS_EGRESS_ALLOWLIST` (comma-separated
      IPs, strict CIDRs, hostnames). `compose.yaml` forwards the variable from
      the host environment or `.env`; it defaults to empty, which denies those
      ranges.
- [ ] **Provide DNS for hostname devices.** A hostname must resolve from the
      app container. An unresolvable name is refused unless the name itself is
      allowlisted (split-horizon DNS); allowlisting a name does not authorise
      private addresses it resolves to — add the address/CIDR too.
- [ ] **Fix malformed allowlist entries.** In production an entry that is not
      an IP, a CIDR without host bits, or a hostname stops startup, matching
      the `NEXUS_SECRET_KEY` / `NEXUS_TOTP_KEK` fail-fast gates.

### Behaviour changes

- `POST /api/devices` returns 400 `{'error': 'host is not a permitted destination'}`
  for refused hosts; the body never echoes the host or names the matched range.
- Legacy numeric IPv4 spellings (`2130706433`, `0x7f.0.0.1`, `127.1`, octal
  forms) are rejected by `valid_host`.
- A hostname device is resolved twice per validation and every address from
  either lookup must pass; a public answer followed by a private one is
  treated as DNS rebinding and refused.

### Residual risk (blocking prerequisite for Task 5)

- Create-time validation cannot close rebinding after the device is stored.
  The connection path must re-run `resolve_and_validate()`, compare the
  answer with the stored validation, and dial the validated address instead
  of re-resolving the name. Recorded in the plan's Task 5 notes.

## 2026-11-27 — Task 3: server-side session store

**Status: deployment note.** Authentication authority moves from the signed
cookie to the `sessions` table. Login stores an opaque token in the cookie and
only its SHA-256 hash in the database; logout and revocation delete the row.

### Required before upgrading an existing deployment

- [ ] **Database has the `sessions` table.** Until Alembic (Task 7) lands,
      recreate the volume (`docker compose down -v`, which deletes all data) or
      create the table manually. `db.create_all()` does not alter an existing
      database.
- [ ] **Operators accept the one-hour cookie transition.** Cookies issued
      before this deploy (uid/mfa_verified, or a Task-2 `sv` epoch) carry no
      server-side record. They remain valid for at most
      `PERMANENT_SESSION_LIFETIME` (1 hour), then expire, and
      `User.session_version` retires them immediately. There is no silent
      server-record upgrade: users should sign in again after deployment.

### Behaviour changes

- A real login sets `sid` (opaque token) instead of `sv`; `require_auth`
      validates the server record on every request and rejects missing,
      revoked, expired, or user-mismatched records.
- Legacy cookies (Task-2 `sv` or pre-Task-2 uid/mfa_verified only) have no
      server record; they are accepted only while the epoch matches, and a
      missing `sv` counts as 0. Reset, recovery, and revoke-all bump
      `session_version`, retiring them immediately rather than after the hour.
      Residual for the ≤1h transition: they also skip the forced-enrollment
      gate; they cannot be minted after this deploy.
- `POST /logout` deletes the current session row before clearing the cookie,
      so a replayed cookie redirects to `/login`.
- `POST /api/auth/revoke-sessions` (kept for compatibility) and the new
      `DELETE /api/auth/sessions` delete every row for the caller and return
      `{'ok': True, 'revoked': <count>}`.
- TOTP reset, admin recovery, and recovery-code login also delete the target
      user's session rows, not just the `session_version` epoch. The row
      deletion and epoch bump share one transaction, so a partial failure
      cannot leave live sessions behind.
- Expired rows are pruned per user on login and lazily on lookup. A globally
      dormant account's rows wait for the Alembic-era maintenance sweep
      (Task 7/8); there is no scheduled pruning or session-listing dashboard
      yet.

## 2026-11-27 — Task 2: TOTP envelope encryption, recovery codes, revocation

**Status: hard deployment gate.** Do not deploy this revision over an existing
installation until every item below is satisfied and recorded here.

### Required before upgrading an existing deployment

- [ ] **Database is fresh or manually migrated.** This revision removes
      `user.totp_secret` and adds `user.totp_envelope`,
      `user.totp_dek_wrapped`, `user.session_version`, `audit.correlation_id`,
      and the `recovery_code` table. `db.create_all()` does not alter existing
      tables. Until Alembic (Task 7) lands, recreate the volume
      (`docker compose down -v`, which deletes all data) or apply an equivalent
      manual ALTER on PostgreSQL. Do not leave a production database on the old
      schema.
- [ ] **`NEXUS_TOTP_KEK` is provisioned.** Generate with
      `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
      and store it outside the database (compose env / secret manager). Missing
      or malformed values now fail fast at import.
- [ ] **Recovery ownership is assigned.** Existing users cannot decrypt a seed
      encrypted under a different KEK. A key loss or unplanned rotation requires
      per-user admin recovery before those users can sign in.
- [ ] **Release note is published** to the operators of the target environment
      with the date, commit, and the two gates above.

### Behaviour changes

- TOTP seeds are encrypted (per-user DEK wrapped by the KEK) and are no longer
  rendered after enrollment.
- `POST /api/auth/recovery-codes` now requires step-up re-authentication
  (password when set, plus a current TOTP or unused recovery code) and returns
  the plaintext codes exactly once.
- `POST /api/auth/totp/reset`, `POST /api/admin/users/<id>/totp-recovery`, and
  `POST /api/auth/revoke-sessions` are new; failed reset/admin attempts are
  audited with a correlation id.
- PowerShell/API clients that minted recovery codes without a body now receive
  HTTP 400/403.

### Out of scope for this revision

- Alembic migrations, KEK rotation automation, server-side session store
  (Task 3), shared Redis rate limiting (Task 5), and deployment topology
  (Task 9).
