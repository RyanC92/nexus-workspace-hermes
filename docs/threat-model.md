# NEXUS threat model

Scope: the NEXUS web application, its PostgreSQL/Redis data plane, the container
and compose deployment, and its boundary with an independently deployed Apache
Guacamole gateway. Moonlight/streaming, a native RDP tunnel and multi-tenant
operation are **not** part of this revision; where they are relevant, the
residual risk is called out rather than assumed away.

This model records the P0.7 security decisions and the risks that remain after
them. It is not a claim of production readiness: there is no mail transport, no
connector that opens device sessions, and no multi-tenant isolation.

## 1. Assets

| Asset | Why it matters |
| --- | --- |
| User credentials (password hash, TOTP seed/recovery codes) | Account takeover; TOTP seeds are envelope-encrypted, recovery codes are argon2id hashes. |
| Session identifiers and the server-side session table | Live authenticated access; revocation must be authoritative. |
| Device inventory (hosts, protocols, validated addresses) | Reveals internal network topology; feeds future connections. |
| Group membership and roles | Authorization boundary for shared devices. |
| Audit trail | Detects abuse; contains user ids, event names and redacted metadata. |
| `NEXUS_SECRET_KEY`, `NEXUS_TOTP_KEK`, DB and OIDC secrets | Cookie forgery, seed decryption, full database or IdP access. |
| Database dumps (`pg_backups`) | Offline copy of all of the above. |
| RDP host credentials (held by Guacamole, not NEXUS) | Direct lateral access to Windows endpoints. |
| Guacamole gateway URL and connection ids (browser localStorage) | Not secrets, but map users to remote sessions. |

## 2. Actors and trust boundaries

Actors: unauthenticated internet client, authenticated operator, group
owner/admin, global admin, auditor, compromised container, malicious device
host, IdP, host operator, backup thief.

Trust boundaries:

1. **Browser ↔ TLS proxy ↔ NEXUS frontend network.** Untrusted input; TLS
   terminated by the bundled Caddy `tls-proxy` on host loopback 80/443, which
   joins only `frontend` and pins `X-Forwarded-Proto: https`;
   `NEXUS_TRUSTED_PROXY_HOPS` bounds ProxyFix.
2. **NEXUS ↔ backend network (PostgreSQL, Redis, backup).** `internal: true`,
   no published ports; only NEXUS and the backup runner may reach the data
   plane. NEXUS keeps outbound OIDC egress through the frontend bridge.
3. **NEXUS ↔ Guacamole gateway.** Separate deployment; NEXUS only redirects the
   browser. Guacamole credentials never transit NEXUS.
4. **NEXUS ↔ IdP.** OIDC redirect + back-channel token/userinfo calls.
5. **NEXUS ↔ device destinations.** No connector exists yet; device hosts are
   validated but never dialed by this revision.
6. **Host/root ↔ containers and secrets.** Host root can read `.env`,
   `docker inspect` and the backup volume; it is outside the application's
   enforcement boundary.

## 3. Threats and controls

### T1. RDP credential exposure

**Threat.** NEXUS stores or proxies RDP passwords, a browser extension or XSS
reads them, a Guacamole admin account is compromised, or the gateway is exposed
publicly on 8080/3389.

**Controls.**
- NEXUS never accepts, stores or forwards RDP credentials. The RDP action only
  opens a configured Guacamole URL in a new tab; Settings stores the gateway URL
  and optional connection ids in `localStorage`, never passwords
  (`app/static/app.js`, `launchRdp`).
- Guacamole is a separate compose project with its own database and credentials;
  `guacd` has no published port. The gateway publishes
  `127.0.0.1:8081:8080` only, so it no longer collides with NEXUS on 8080, and
  the Settings default matches the published port.
- Guacamole's initial `guacadmin/guacadmin` must be changed immediately and the
  gateway put behind an authenticated HTTPS proxy with per-user access control
  (`guacamole/README.md`).
- NEXUS CSP is `'self'`-only for scripts (external bundle), with
  `object-src 'none'`, `base-uri 'none'` and `frame-ancestors 'none'`, so
  injected script cannot read the page's localStorage mapping.
- Device-host credentials are out of scope for NEXUS today; when a credential
  vault lands it must use the same envelope pattern, server-side only.

**Residual.** A user with local browser access can read the gateway URL and
mappings; a compromised Guacamole admin can reach every connection it manages;
the gateway operator must enforce MFA/SSO and network restrictions. The RDP
launch is not authorized through NEXUS RBAC (documented limitation). The
gateway still speaks plain HTTP on loopback `127.0.0.1:8081` and is not behind
the NEXUS TLS edge; put it behind its own authenticated HTTPS proxy before
remote use.

### T2. Session hijacking and replay

**Threat.** Cookie theft via XSS/network, session fixation, CSRF, a copied
cookie replayed after logout, or a disabled user continuing to browse.

**Controls.**
- Session cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` in production
  regardless of `NEXUS_SECURE_COOKIES`; HSTS is sent on secure responses.
- `SameSite=Lax` is deliberate: `Strict` drops the cookie on the top-level
  return from the OIDC provider and breaks login. CSRF tokens and origin
  checks cover the cross-site mutation surface instead.
- The cookie carries only an opaque `sid`; the server-side `sessions` row is
  authoritative. Login rotates the session (`session.clear()` + new sid), so a
  pre-login cookie is useless.
- Logout, password change/reset, disable and explicit revoke delete server-side
  rows; a replayed cookie fails `lookup_session`. Expiry is one hour.
- CSRF: Flask-WTF protects every mutating route (including body-less DELETEs);
  the workspace bundle attaches `X-CSRFToken` to all non-GET calls.
- The TLS edge does not compress responses (no `encode` directive). CSRF
  tokens share responses with reflected login/flash input, and
  `Cache-Control: no-store` does not opt out of compression, so compressing at
  the edge would create the BREACH precondition.
- Forced TOTP enrollment: a signed-in user without an authenticator is routed to
  `/mfa` and cannot reach authenticated routes.
- `NEXUS_SECRET_KEY` rotation invalidates every signed cookie; audit events
  record login, logout, revocation and failed step-ups.

**Residual.** A stolen cookie *and* a live server-side session can be used by
the thief until logout/expiry/revocation (the server cannot bind a bearer cookie
to a device). `SameSite=Lax` does not stop same-site XSS. Legacy cookies minted
before the server-side session rollout have no row and are honored for at most
one hour (no new ones can be minted). There is no per-device session dashboard.

### T3. SSRF through device destinations

**Threat.** A user stores a hostname that resolves to loopback, RFC1918, CGNAT,
link-local or a cloud metadata endpoint, then a future connector reaches
internal services or steals instance credentials.

**Controls.**
- `app/egress.py` validates every device destination at creation: literal
  addresses are classified directly; hostnames are resolved twice and every
  answer must be globally routable; ambiguous numeric forms are refused;
  per-protocol ports are enforced.
- Deny-by-default: private, loopback, link-local, CGNAT, ULA and metadata
  ranges are blocked even if the OS reports them global. `NEXUS_EGRESS_ALLOWLIST`
  is the only escape hatch and production fails fast on malformed entries.
- Create-time answers are stored in `device.validated_addresses`; the
  connection path must call `resolve_validated_address()` at use time and dial
  the validated address, refusing a public→private rebind.
- Tests: `tests/test_ssrf.py` covers create-time literals, rebinding,
  allowlist parsing and persisted answers; `tests/test_abuse.py`
  (`test_use_time_resolution_*`) covers use-time re-resolution, stored-answer
  pinning and protocol-port enforcement.

**Residual.** No connector exists in this revision, so the use-time check is
implemented and tested but not yet wired to a dialer. Until it is, a stored
address is a policy decision, not an enforced network boundary. A deliberate
allowlist entry (for example an internal jump host) is trusted by design; the
allowlist must never contain broad private ranges.

### T4. Lateral movement from a compromised container

**Threat.** An attacker who gains code execution in NEXUS, Redis or PostgreSQL
pivots to the other services, the host, or the internet.

**Controls.**
- Compose network split: `frontend` (ingress; a TLS proxy attaches here only
  and never to backend) and `backend` (data plane, `internal: true`).
  PostgreSQL and Redis publish no host ports; the app is published only on
  `127.0.0.1:8080`.
- The NEXUS container runs as uid 10001 (image `USER` and compose `user` agree),
  with a read-only root filesystem, tmpfs `/tmp`, `cap_drop: ALL` and
  `no-new-privileges`. Gunicorn binds inside the container; no shell tooling is
  added beyond `wget` for the health probe.
- The edge is a separate Caddy container: read-only rootfs,
  `no-new-privileges`, `cap_drop: ALL` with only `NET_BIND_SERVICE`, and
  `frontend` as its only network, so a compromised edge cannot reach the data
  plane. It runs as root because the upstream image expects root-owned
  `/data`/`/config`; the capability drop and read-only rootfs are the
  compensation. The `Caddyfile` must be mode 0644 (container root has no
  `DAC_OVERRIDE`), and the admin API is bound to container loopback `:2019`
  with no published port.
- The backup runner drops from root to PostgreSQL's uid 70 after fixing volume
  ownership, keeps only `CHOWN`/`SETUID`/`SETGID` (the capabilities the chown
  and the privilege drop need), and shares only the backend network.
- Backend containers have no route off the host, so a compromised Redis cannot
  call out; NEXUS keeps OIDC egress only through the frontend bridge.
- PostgreSQL is not exposed; the application role is used over TCP with a
  password from the environment.

**Residual.** The NEXUS database role owns its database (the official
`POSTGRES_USER` is a superuser), so a SQL-injection compromise could drop or
rewrite tables; there is no SQL built from user input today (SQLAlchemy ORM) and
network isolation limits blast radius. Splitting a migration owner from a
restricted DML role is a follow-up. Host root remains equivalent to full
compromise. Guacamole's compose project is separate and must not be attached to
the NEXUS backend network.

### T5. Tenant isolation

**Threat.** One customer, group or user reads or mutates another's devices,
sessions, audit rows or credentials.

**Controls.**
- NEXUS is **single-tenant**: one deployment serves one organization. Within it,
  device access is owner-scoped; group sharing is explicit, and non-members get
  404 (not 403) so group existence is not disclosed. Device ownership gates
  sharing and revocation, including the stale-share regression path.
- Global roles are stored server-side and never read from a request body;
  group roles are derived from `Group.owner_id`/`GroupMember.role` and checked
  for every action (`app/authz.py`).
- Audit reads are restricted to auditor/admin/owner and are bounded/paged.
- Session and recovery-code rows are keyed by user id; resets and disables
  revoke only that user's sessions.

**Residual.** There is no tenant id, per-tenant schema, row-level security or
separate KEK: two organizations must not share a database, a deployment or an
admin account. Group roles are authorization, not tenancy. A global admin can
see and manage every account by design. Multi-tenant support requires a schema
and key-hierarchy change and is explicitly out of scope.

### T6. WebSocket origin and tunnel abuse

**Threat.** A malicious site opens a cross-origin WebSocket to the Guacamole
tunnel or a future NEXUS tunnel, rides the user's cookie, or points a tunnel at
an internal host.

**Controls.**
- This revision contains **no WebSocket endpoint**. Guacamole's tunnel lives in
  the separately deployed gateway; `guacd` is not published and browsers never
  reach it directly. The gateway must be behind an authenticated TLS proxy that
  enforces `Origin`/`Host` allowlists and denies cross-site upgrade requests.
- NEXUS responses set `frame-ancestors 'none'`, so the workspace cannot be
  framed by an attacker to drive the gateway.
- Any future native tunnel must: authenticate before upgrade, validate
  `Origin` against an explicit allowlist (not the `Host` header alone), bind
  the socket to the authenticated session and a short-lived server-minted
  token, re-check the device destination at dial time (T3), and never expose
  `guacd` or a raw RDP socket to the browser.
- The gateway URL is user-configured in Settings and validated as HTTP(S)
  before use; it is not fetched server-side, so it cannot be used as an SSRF
  primitive.

**Residual.** Origin checking for the Guacamole tunnel is delegated to the
gateway/proxy and is only as strong as that deployment. A user who pastes a
malicious gateway URL into Settings will open that site (with no NEXUS secret
attached) until they correct it; a server-managed, authorized mapping is
required before production (documented limitation).

### T7. Privilege escalation and admin abuse

**Threat.** An operator becomes a global admin, a group member manages
membership it should not, an admin escalates through the last-admin path, or
CSRF/IDOR performs an admin action.

**Controls.**
- Global admin (`User.role == 'admin'`) is required for invite, disable and TOTP
  recovery; the role comes from the database only. Group roles cannot grant it.
- Group permissions are an explicit matrix (`manage_members`,
  `share_device`, `share_any_device`, `revoke_any_device`, `read`); the group
  owner is derived from `owner_id`, never from a membership row, and a stored
  `owner` role is ignored.
- Self-disable is refused; disable refuses to leave zero active admins and
  audits `remaining_active_admins`. Disabling bumps the revocation epoch.
- Lifecycle mutations require CSRF and rate limits; invite/reset tokens are
  single-use, 24 h, digest-only, and reset revokes every session for the user.
- Step-up (password or current TOTP) is required for credential rotation;
  TOTP recovery is admin-only and audited.
- Sensitive actions write audit rows with redacted metadata; the audit reader
  role excludes write-capable operators.

**Residual.** A compromised global admin is game over for the deployment: there
is no dual control or just-in-time elevation. The last-admin guard is
defense-in-depth around a flow (self-disable blocked) that cannot currently
reach the zero-admin state. There is no API to re-enable a disabled account, so
an operator with database access can bypass disable semantics.

### T8. Secret and backup compromise

**Threat.** `.env` or the backup volume is read, a dump is stolen, or a
pre-rotation backup retains a burned key.

**Controls.** Secrets are supplied from `.env` (mode 0600), never baked into the
image; compose fails closed on missing values. TOTP seeds are encrypted with
per-user DEKs wrapped by the KEK; a database dump alone yields ciphertext.
Dumps are custom-format, written with `umask 077`, retained 14 days and kept on
the internal backend network. `log_redacted()` strips secrets and emails from
logs. See `docs/secrets.md`.

**Residual.** Environment variables are readable by host root and `docker
inspect`; the backup volume is unencrypted at rest and contains password
hashes, encrypted seeds and audit data. Encrypt off-host copies and protect the
host. KEK rotation is manual and has no dual-key read path, so it needs a
maintenance window (`docs/secrets.md`).

### T9. Availability and abuse

**Threat.** Credential stuffing, DNS-heavy device creation, Redis exhaustion,
or a backup job filling the disk.

**Controls.** Shared Redis rate limits (global 120/min, login 8/min, OIDC
10/min, invite 20/min, device create 20/min per account), Redis 64 MB
`volatile-lru`, short Redis timeouts, fail-closed outage policy, one-hour
sessions, backup retention, and bounded audit paging. Liveness/readiness probes
(`/healthz`, `/readyz`) are exempt from the limiter so probe traffic can never
consume the budget or turn a healthy container unhealthy.

**Residual.** Redis is a single ephemeral instance; an outage fails limited
requests closed. A determined unauthenticated flood still consumes proxy/app
capacity. Backup retention counts files, not bytes; a very large database needs
a size cap or external retention.

## 4. Out of scope / assumptions

- Termination is shipped as the bundled Caddy `tls-proxy`; the host
  forwarder, DNS and public reachability remain outside the application's
  responsibility. The supported production topology keeps the compose ports on
  host loopback and forwards public TCP 80/443 to them (DNAT, HAProxy, or a
  raw-TCP tunnel); `DOMAIN`/`TLS_EMAIL` drive automatic Let's Encrypt
  issuance and renewal. Not supported without a separate change: binding Caddy
  to `0.0.0.0`, running it on 443 beneath a TLS-terminating tunnel, or DNS-01
  (needs a custom Caddy build with a provider module).
- **Residual at the TLS edge.** Caddy runs as root inside its container
  (upstream image, root-owned state volumes), compensated by `cap_drop: ALL`
  with only `NET_BIND_SERVICE`, `no-new-privileges` and a read-only rootfs. Its
  `:2019` healthcheck proves only that the config parsed, so flipping
  `DOMAIN` before DNS and the forwarder work can fail ACME (5 failed
  validations per hostname per hour) while the container reports healthy. The
  edge does not compress (BREACH), and `SameSite=Lax` is kept for OIDC login.
  Certificate/ACME state lives in `caddy_data` (autosaved config in
  `caddy_config`); losing it re-issues on the next start, subject to the same
  ACME limits.
- The host, Docker daemon and PostgreSQL superuser are trusted. Host root can
  read every secret and modify every container.
- No device connector, credential vault, native RDP/WebSocket tunnel, SCIM,
  multi-tenant layer or mail transport exists in this revision.
- Guacamole is a separate product with its own threat model; NEXUS only links to
  it.

## 5. Verification map

| Control | Evidence |
| --- | --- |
| TLS edge / proxy contract | `tests/test_tls_termination.py`, `tests/test_abuse.py` |
| Session revocation/replay | `tests/test_sessions.py`, `tests/test_lifecycle.py` |
| TOTP envelope, recovery, rotation | `tests/test_totp_envelope.py`, `tests/test_lifecycle.py` |
| SSRF/rebinding/allowlist | `tests/test_ssrf.py` (create time), `tests/test_abuse.py` (use time) |
| RBAC/IDOR/CSRF | `tests/test_rbac.py`, `tests/test_inventory.py` |
| Security headers/CSP/audit reader | `tests/test_csp_audit.py` |
| Migrations and deploy config | `tests/test_migrations.py` |
| Network split, health, backup, non-root | `compose.yaml`, `Dockerfile`, `docs/backup-restore.md` |
