# NEXUS threat model (Day 1, P0)

Scope: the NEXUS web application, its PostgreSQL/Redis dependencies and the
future remote-connection broker. Guacamole/guacd is a separately deployed
stack and is only referenced where trust crosses the boundary.

## Assets

- Identity material: Argon2id password hashes, Fernet-encrypted TOTP seeds,
  recovery-code hashes, OIDC issuer+subject bindings, session cookies.
- Authorization state: roles, device ownership, folder ownership, shares,
  session_version (revocation epoch).
- Remote-access credentials and session tickets (future broker; never in the
  browser).
- Audit trail: login, MFA, lifecycle, device and (future) session events.
- Infrastructure reachability: the container network and whatever the broker
  can dial.
- Backup material: full logical dumps containing password hashes, encrypted
  TOTP seeds, recovery-code hashes and audit rows.

## Actors and trust boundaries

| Actor | Trust |
| --- | --- |
| Anonymous internet client | untrusted; only /login, /mfa, /oidc/*, /accept-invite/*, /healthz reachable, except in non-production no-auth mode (§5) |
| Authenticated operator/auditor | low privilege, server-side RBAC only |
| Admin/owner | privileged; may manage users and devices |
| Reverse proxy / load balancer | trusted only up to TRUSTED_PROXIES hops |
| Redis / PostgreSQL | internal network only, no host port |
| Guacamole gateway | separate trust domain; NEXUS must authorize before launch |

## Threats and controls

### 1. RDP/SSH credential theft

- Today the demo never receives RDP credentials; Guacamole credentials stay in
  the gateway. The browser stores only the gateway URL and connection IDs.
- Passwords are Argon2id hashes; TOTP seeds are Fernet ciphertext with a key
  supplied outside the database. Recovery codes are hashed and single-use.
- Audit details are redacted for password/secret/totp/otp/token shapes before
  storage and stdout, so an accidental log call cannot persist a credential.
- Residual: a future credential vault needs envelope encryption, per-tenant
  keys and audited retrieval. Not implemented in Day 1.

### 2. Session hijacking and fixation

- Cookies are HttpOnly, SameSite=Lax; production requires Secure cookies
  (NEXUS_SECURE_COOKIES=1 is enforced at startup).
- Sessions are server-authoritative: every authenticated route checks
  mfa_verified, session_version and the absolute login age.
- Session ID is rotated by session.clear() at login/MFA completion; password
  change, MFA reset, role change and admin revocation increment
  session_version, invalidating every existing session.
- Absolute timeout defaults to 43200 s and is enforced independently of the
  rolling PERMANENT_SESSION_LIFETIME.
- Residual: cookie theft before the absolute timeout is not detectable without
  device binding or re-authentication on sensitive actions.

### 3. SSRF via device hostnames

- validate_device_host() runs on device create and update and fails closed:
  - cloud metadata hostnames (metadata.google.internal, instance-data, ...)
    are rejected by name;
  - 169.254.0.0/16 and fe80::/10 are always rejected after DNS resolution;
  - loopback (127.0.0.0/8, ::1) is allowed only outside production;
  - unresolvable names are rejected;
  - the optional NEXUS_ALLOWED_HOSTS exact-name/CIDR allowlist can only
    narrow the target set, never widen the always-blocked ranges;
  - IPv4-mapped IPv6 is unwrapped before range checks.
  Rejections are audited as device_host_rejected without repeating the host.
- Residual: DNS rebinding between validation and connect. The broker must call
  validate_device_host() again immediately before connecting and pin the
  resolved address. The broker is out of scope for Day 1.

### 4. Lateral movement from the web tier

- Two networks split the stack: `nexus_frontend` (proxy <-> nexus) and
  `nexus_backend` (`internal: true`, nexus <-> PostgreSQL/Redis/backup).
  Only nexus is dual-homed; db and redis publish no ports and have no route off
  the host.
- Every service runs with `cap_drop: ALL`, `no-new-privileges` and a
  read-only root filesystem. PostgreSQL writes only its data volume and two
  tmpfs mounts; Redis is stateless and requires a password even on the internal
  bridge.
- The container runs as a non-root user and does not mount the Docker socket.
- The optional backup sidecar joins only the backend network and holds full
  database dumps; the backups volume needs the same protection as the database.
- Residual: a compromised app can reach PostgreSQL/Redis. Use per-service
  credentials, network policy and least-privilege DB roles before exposing
  this beyond a single host.

### 5. Single-admin no-auth mode (non-production only)

- Controlled by app_setting key `auth_noauth_enabled` (default off); the
  `NEXUS_TEST_NO_AUTH=1` environment override enables it without a row. Both
  are ignored when `NEXUS_ENV=production`, and the admin API refuses the write
  with 403 there, so production cannot be put into no-auth mode.
- While enabled, an anonymous request is auto-authenticated as the main
  administrator (an active owner, else the oldest active admin) with a real
  server-side session; /login, /mfa and /oidc/* redirect to the workspace. The
  normal require_permission checks still apply to every route.
- Scope: testing and demos only. Any client that can reach the app receives
  the administrator's full permissions, so the mode must be off before the
  app is exposed.
- Recovery: set `app_setting.auth_noauth_enabled = '0'` (or delete the row)
  and restart, or wait up to 5 s for the per-worker cache to expire.

### 6. Tenant / object boundary violation

- Roles are resolved server-side from the database; the browser cannot supply
  a role or owner_id.
- Device ownership comes from the session, folder access is checked, shares
  are explicit rows, and auditors are read-only. Admin/owner separation
  prevents admins from managing owner accounts or minting owners.
- Audit endpoints require audit:read.
- Residual: Day 1 is single-tenant. A multi-tenant deployment needs a tenant
  key on every row plus query-level enforcement, not just route checks.

### 7. WebSocket / cross-origin session abuse

- CSP is strict (script-src 'self'; style-src 'self'; no unsafe-inline),
  removing inline script injection paths.
- SameSite=Lax cookies and CSRF tokens protect state-changing form/JSON routes.
- RDP launch is gated by NEXUS RBAC and a short-lived, user-bound
  `remote_session` before any Guacamole token is minted; the browser opens the
  authorized launch URL with noopener,noreferrer and does not embed a frame.
- Launch and proxy responses never contain Guacamole admin credentials, and
  `guac_token_ref` stores only a SHA-256 reference.
- Residual: the future terminal/desktop WebSocket must validate the Origin
  header against an allowlist, require the authenticated session, and reject
  cross-site handshakes at the gateway as well as in Flask.

### 8. Admin privilege escalation

- Only owners assign owner/admin roles; only owners manage owner/admin
  accounts; the last active owner cannot be disabled or demoted.
- Admins cannot change their own role or disable themselves; all role changes
  bump session_version and are audited.
- Login and MFA endpoints are rate-limited (8/min and 10/min).
- Residual: a compromised owner account is game over by design. Require a
  second owner approval or break-glass process for production.

## Abuse controls

- Shared Redis limiter: 120/min default, 8/min login, 10/min MFA, OIDC and
  invite acceptance. Production startup fails if RATELIMIT_STORAGE_URI is
  memory://.
- Proxy headers are ignored unless TRUSTED_PROXIES declares the hop count, so
  a direct client cannot spoof its address to dodge per-IP limits.
- Structured JSON audit records (timestamp, event, user_id, ip,
  correlation_id, redacted detail) go to stdout for collection; the same
  record is stored in the audit table.

## Out of scope for Day 1

- Real protocol adapters, credential vault, WebSocket terminals, full
  Guacamole WebSocket tunneling (P2), multi-tenancy, SIEM shipping and
  automated key rotation.
- Production deployment approval: this branch is not pushed or deployed.

## Verification

- tests/test_appsec.py covers limiter resolution, 429 enforcement, CSP,
  template externalization, SSRF blocking, allowlist behaviour, loopback
  policy, redaction, audit record shape, absolute timeout and proxy defaults.
- tests/test_secret_checks.py covers the production secret policy, placeholder
  rejection, URL-safe password rules, the shell checker, and that errors do not
  echo values.
- Run: pytest -q, ruff check app tests, bandit -r app -ll -q,
  scripts/check-secrets.sh (with throwaway values in CI).
