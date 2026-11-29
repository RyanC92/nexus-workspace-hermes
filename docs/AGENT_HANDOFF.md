# NEXUS — Agent implementation handoff

## Goal and boundaries

Build a **self-hosted Docker, multi-user remote-access workspace** with one unified UX for SSH, RDP, VNC, RustDesk, and later Moonlight. Preserve the supplied dark/cyan/violet UI direction. This package is a **developer scaffold**, not a finished Day 1 production release. Do not treat synthetic UI actions as real remote sessions.

## Delivered in this ZIP

- `app/main.py`: server-side login, Argon2id password hashes, required TOTP enrollment/verification, optional pre-bound OIDC, role column, minimal audit events, CSRF and basic request limiting.
- `app/templates/workspace.html`: original interactive NEXUS UI, behind authentication, with a demo warning and logout. Device and group inventory is live (per-user and shared via groups); fleet health, sessions and terminal remain illustrative, and the activity/audit panel shows only actions taken in the current page session.
- `tests/test_inventory.py`: 26 tests for device/group APIs, ownership scoping, CSRF, input validation and the template's no-demo-data contract. Recent hardening is covered by `test_mutations_reject_non_object_json_body`, `test_workspace_api_sends_csrf_for_bodyless_mutations`, and the extended `test_delete_requires_csrf`.
- `Dockerfile`, `compose.yaml`, `.env.example`: app + PostgreSQL containers with loopback-only web port.
- `guacamole/`: prior Guacamole/guacd gateway deployment notes and compose. **Independent stack**; NEXUS does not automatically configure or authorize it.
- `README.md`: exact start instructions and known gaps.

## Merged implementation status (2026-11-28)

Status lines only. The architecture and task background below are the original brief
and are unchanged.

- **P0 security hardening — complete, merged** at `40c39fb` (squash of
  `feat/p0-risk-first`): server-side RBAC, TOTP envelope encryption with an
  external KEK, server-side sessions with revocation, egress allowlist/netguard,
  shared rate limiter and strict CSP, Alembic `0001_baseline` → `0002_lifecycle`,
  account lifecycle and OIDC match by issuer+subject, separated app/gateway/db
  networks, and backup/restore.
- **Native RDP/VNC — complete, merged** at `e239746` (merge of
  `feat/native-rdp-vnc`): native providers, authenticated gateway/WebSocket
  proxy, browser viewers, CI pipeline, staging/update runbooks and regression
  suites.
- **Suites green at merge:** SQLite `430 passed, 3 skipped`; PostgreSQL
  `432 passed, 1 skipped`; `ruff` and `bandit` clean.
- **Native flag is off by default** (`NEXUS_NATIVE_REMOTE_ENABLED=0`). The
  Guacamole redirect remains the default RDP/VNC path and is **still interim**:
  it stays until the staging matrix is validated against real hosts and an
  explicit migration decision is recorded (`docs/runbooks/remote-providers-staging.md`,
  `docs/RELEASE-NOTES.md`).
- Remaining P1/P2 gaps (SSH transport, credential brokering, lockout policy,
  per-device session dashboard, production hardening) are unchanged and listed
  in `README.md` and below.

## Prioritized agent tasks

### P0 — Security and release blockers

1. Add database migrations, reproducible dependency lock, CI, SAST/dependency scanning, container image scanning and deployment checks.
2. Build real server-side RBAC: owner/admin/operator/auditor/custom permissions, shared and private device folders, authorization on **every** device/credential/session operation. Never trust browser-provided role/device ownership.
3. Replace plaintext TOTP seed storage with envelope encryption using an externally managed key; add recovery codes, verified reset, admin recovery, forced enrollment, login event correlation and session revocation.
4. Add account lifecycle: invite/create/disable, password change/reset, verified email, credential rotation, OIDC account mapping by issuer+subject, identity-provider policy and audit trails.
5. Use shared rate limiting, login abuse controls, trusted proxy configuration, TLS-only cookies, strict CSP (externalize inline JS/CSS), anti-CSRF, secure session storage and redacted structured logging.
6. Document threat model (RDP credentials, session hijack, SSRF via target hostnames, lateral movement, tenant boundary, websocket origin checks, admin escalation). Block outbound access to arbitrary targets except authorized allowlists.
7. Separate app, gateway and database networks. Add least-privilege runtime, health checks, backups, disaster recovery and secrets management.

### P1 — Functional Day 1

1. **[PARTIAL] Done for devices, ownership/sharing and search (2026-11-27)** — persisted per-user inventory plus group sharing, wired end to end (`039f2b6` models/APIs, `e17a495` hardening, `a7ec3f6` workspace UI); hard-coded sample fleet data is removed. **Not yet done:** tags, folders and server-side favorites (favorites are client-side `localStorage` only). See [P1.1 implementation notes](#p11-implementation-notes).
2. Implement real remote connection broker with explicit protocol adapters (`ssh`, `rdp`, `vnc`, `rustdesk`) and session records, lifecycle, limits and audit events.
3. RDP: integrate Guacamole via its supported server-side integration/API or authenticated reverse-proxy pattern; enforce NEXUS authorization BEFORE gateway session creation. Support clipboard and keyboard controls after security review. Never expose Guacamole admin credentials to browser.
4. SSH: use a maintained server-side SSH library, known-host verification and credential vault; render terminal in browser with controlled websocket and permission checks.
5. VNC: browser transport via noVNC/WebSocket gateway or Guacamole; never expose raw VNC publicly.
6. RustDesk: validate actual server/client integration feasibility and licensing, and define an authenticated session launch strategy; don't claim browser embedding without a proven transport.
7. Replace synthetic metrics, events, terminal and file browser with real authorized backend data. Explicitly label unavailable features.
8. Provide integration and end-to-end tests with isolated disposable endpoints. No real infrastructure data in fixtures.

### P1.1 implementation notes

**Status: PARTIAL** — DONE for inventory, ownership/sharing and search; tags, folders and server-side favorites remain. Verified 2026-11-27: `pytest tests/test_inventory.py -v` -> **26 passed**.

| Area | What shipped |
| --- | --- |
| Models | `Device` (`name`, `host`, `protocol`, indexed `owner_id`), `Group` (`name`, `owner_id`, unique per owner), `GroupMember` (`group_id`, `user_id`, `role`), `GroupDevice` (`group_id`, `device_id`). The schema is created by Alembic (`0001_baseline`; `0002_lifecycle` for later columns); only tests call `create_all`. |
| APIs | `GET/POST /api/devices`, `GET /api/devices/<id>`, `GET/POST /api/groups`, `POST /api/groups/<id>/members`, `POST /api/groups/<id>/devices`, `DELETE /api/groups/<id>/members/<uid>`, `DELETE /api/groups/<id>/devices/<did>`. All authenticated; POST/DELETE require `X-CSRFToken`. |
| Scoping | `/api/devices` returns the caller's devices plus devices shared through groups the caller belongs to (deduped, sorted). Group lookups return **404** (not 403) to non-members so group existence does not leak; another user's private device is also 404. Only a device's owner can share it; only the group/device owner can revoke it. |
| UI | The workspace bundle (`app/static/app.js`, loaded by `workspace.html`) loads both endpoints on start, and supports Add host, New group, add member by email + role, share device, device search, "Owned by you" vs "Shared by <email>", empty/loading/error states and a CSRF token read from the logout form. |
| Audit | Server-side `Audit` rows are written by `log()`: `device_created`, `group_created`, `group_member_added`, `group_device_added`, `group_member_removed`, `group_device_removed`, and `group_devices_revoked` when a departing member's devices are unshared (`app/main.py:444`). No credentials or secrets are recorded. **`GET /api/audit?since=<iso>&limit=<n>`** (Task 6) returns `event`, `user_id` and `timestamp` to auditors/admins/owners, oldest first, paged with `X-Audit-Next-Since`; `meta_json`/`correlation_id` are never exposed — see the activity-feed note below. |
| Tests | `tests/test_inventory.py`: 26 tests — visibility/scoping, 404 non-members, auth redirects, CSRF on POST/DELETE, host and length validation, protocol canonicalisation, duplicate handling, audit rows, ordering, rejection of non-object JSON bodies (`test_mutations_reject_non_object_json_body`), CSRF on body-less DELETEs (`test_delete_requires_csrf` extended), the workspace `api()` non-GET token contract (`test_workspace_api_sends_csrf_for_bodyless_mutations`), and a template test asserting no demo fleet data. Run in an isolated venv; pytest is **not** in `requirements.txt`. |

#### Delivered RBAC and schema state (supersedes the historical seam)

The earlier "deferred RBAC and migration seam" notes described the Task 1
starting point and are **obsolete**. Current state (verified 2026-11-27):

- **Roles are consulted.** `app/authz.py` is the single authorization source.
  `actor_group_role()` derives `owner` from `Group.owner_id` and never honours
  an `owner` value from a membership row; `role_allows()` /
  `GROUP_PERMISSIONS` gate member management and device share/revoke;
  `require_group_perm()` returns 404 to non-members (no group-existence leak)
  and 403 to under-privileged members. Global `User.role` gates account
  lifecycle (`ADMIN_ROLES`), TOTP admin recovery and audit reads
  (`AUDIT_READER_ROLES`); a global auditor is read-only on mutations
  (`is_read_only_actor`). `tests/test_rbac.py` covers the permission matrix;
  no `TODO(rbac+migrations)` markers remain.
- **Alembic owns the schema.** Revisions `0001_baseline` and
  `0002_lifecycle` are applied by the container entrypoint
  (`flask db upgrade head`) before gunicorn. The app no longer calls
  `db.create_all()`. The baseline adopts a pre-Alembic volume (adds the
  Task 2/3/5 columns, backfills `audit.timestamp`, drops the obsolete
  plaintext `user.totp_secret`); `tests/test_migrations.py` pins fresh,
  idempotent, legacy-adoption, downgrade and PostgreSQL roundtrips.
- **Shared state exists.** Flask-Limiter counters use Redis in the deployed
  composition (`RATELIMIT_STORAGE_URI`; `memory://` is refused when
  `NEXUS_ENV=production`), and sessions are server-side rows with hashed
  tokens, logout deletion and individual/all-session revocation. Browser
  favorites remain client-side `localStorage` only.
- **SQLite foreign keys** are still not enforced in the test fixtures;
  PostgreSQL is the integrity reference, and the migration parity tests check
  constraints there.

#### Known follow-ups (not blockers for Day 1)

- **RESOLVED in Task 9 — Guacamole default port mismatch.** `guacamole/compose.yaml` now publishes `127.0.0.1:8081:8080`, `guacBase()` defaults to `http://127.0.0.1:8081/guacamole/`, and `README.md` documents the override. NEXUS keeps `127.0.0.1:8080`; the gateway Settings value is still user-editable in `localStorage` for other hosts, and a server-managed mapping remains a production follow-up.
- **Activity feed is client-side and ephemeral.** `let events=[]` in `app/static/app.js`; `addEvent()` unshifts into that array and re-renders. The feed shows only user-triggered actions from the current page session (device added, group created, member added, device shared, and session started — the last from `connect()` and a **local preview only**) and **resets on reload**; the server trail is readable via `GET /api/audit` (auditor/admin/owner, bounded and paged), but this panel does not consume it. Do not present the panel as a durable audit log until it is wired to that endpoint.
- **Title and banner copy.** The page `<title>` is still "NEXUS | Remote Workspace Demo", and the banner calls the audit panel "illustrative" while it actually renders current-session actions; sessions are local previews, not real streams. Reword both to distinguish live inventory from preview-only sessions/terminal and in-memory activity.
- **RESOLVED in 7458528 — README stale claims.** Both stale spots are corrected: `README.md` now states that device inventory and group sharing are real and persisted, and the known-gaps list names the inventory APIs and persistence. The Guacamole URL setting remains documented in the README "Guacamole RDP" section. No action left.

### P2 — Production readiness

- Versioned immutable images, SBOM, dependency provenance, release checklist, monitoring, structured audit retention, connection timeouts, backup/restore verification, security review, performance tests and rollback runbook.
- UX: accessible keyboard navigation, responsive layouts, multi-session tabs, connection errors, credential prompting, fullscreen and clipboard permissions.

## Day 2 (explicitly excluded from Day 1)

- Enterprise SSO expansion: Entra ID/Okta/Keycloak, IdP group mapping, JIT provisioning, SCIM and centralized policies. Basic OIDC login is already scaffolded in Day 1.
- Research and verify the exact **Moonlight web streaming GitHub** repository, its license and maintenance status; fork only after validation. Integrate the backend as a modular Moonlight/GameStream connection adapter to Sunshine-compatible hosts, with secure pairing, streaming, input handling and browser compatibility testing.

## Acceptance criteria for a future *real* Day 1 release

- New admin can deploy on an isolated Docker host using documented secrets and TLS; non-admin cannot access privileged routes.
- Local users enroll MFA; failed MFA never opens workspace; disabled users and revoked sessions cannot connect.
- OIDC tokens validated against issuer and audience; unprovisioned identities denied; no silent linking by email.
- Device CRUD, permissions and all session operations are persisted, audited and authorization-tested.
- RDP and SSH sessions successfully connect to controlled test machines from the NEXUS UI with server-side credential handling; VNC and RustDesk have documented verified integration outcomes or are explicitly deferred.
- No publicly reachable RDP/VNC/guacd ports, no browser secrets, no synthetic stats misrepresented as live.
- Automated tests, independent security review, restore drill and release approval complete.

## Suggested first agent instruction

> Inspect the NEXUS Day 1 ZIP and README. Do not assume the demo workspace is connected to real infrastructure. First run the Docker stack locally, reproduce login + TOTP + logout, and report all failing tests and security gaps. Then implement P0 controls and persisted RBAC/device models before touching remote desktop integrations. Keep Moonlight and enterprise SSO expansion out of Day 1. Make each change testable and document all tradeoffs. Do not deploy to the internet or use production credentials.

## TLS lockdown slice (landed 2026-11-28, worktree `tls-lockdown`)

- LANDED: Caddy terminates TLS in the `tls-proxy` compose service. It joins
  `frontend` only, publishes `127.0.0.1:80` and `127.0.0.1:443`, forwards to
  `nexus:8080`, and pins `X-Forwarded-Proto: https`. Response compression is
  deliberately absent at the edge (BREACH precondition). Certificate/ACME
  state persists in `caddy_data`; Caddy's autosaved config lives in
  `caddy_config`.
- LANDED: the app keeps one trusted proxy hop (`ProxyFix` `x_for`/`x_proto`),
  forces `Secure` cookies in production, emits
  `Strict-Transport-Security: max-age=31536000; includeSubDomains` on secure
  responses, and pins `PREFERRED_URL_SCHEME=https` in production for absolute
  URLs built with no request to borrow a scheme from. `SameSite=Lax` is kept
  deliberately: `Strict` breaks the OIDC login round-trip.
- NEXUS itself is still published only on `127.0.0.1:8080` (no `0.0.0.0`
  bind), so a remote client cannot bypass the edge; the host can still reach
  the loopback port for debugging. Local smoke (`-k` because the local CA is
  untrusted): `curl -kI https://localhost/healthz` returns 200 with HSTS, and
  `curl -kI https://localhost/` returns 302 to `/login` with HSTS on the
  redirect (`/` is `@require_auth`).
- Production topology is the host port-forward/NAT case documented in
  `README.md` and `docs/threat-model.md`: forward public TCP 80/443 to host
  loopback 80/443, set `DOMAIN`/`TLS_EMAIL`, and let Caddy issue/renew via
  ACME. Do not flip `DOMAIN` before DNS and the forwarder resolve: ACME then
  fails (5 failed validations per hostname per hour) while the `:2019`
  healthcheck still reports `tls-proxy` healthy.
- REMAINING: Guacamole on `127.0.0.1:8081` still speaks plain HTTP and is not
  behind the NEXUS TLS edge. Put it behind its own authenticated HTTPS proxy
  before any remote use.
- NEXT PIVOT: native RDP — fork Guacamole and integrate as embedded UI sessions, not new-tab redirection. Open question carried over: fork-for-custom-client vs upstream-API-first (server-minted tunnel tokens via NEXUS-proxied WebSocket). Decide before designing.
- Live state at pause: NEXUS on 127.0.0.1:8080 + 100.99.117.2:8080 (tight bind, no 0.0.0.0), Guacamole on 127.0.0.1:8081, 26 inventory tests green.

## Native remote viewers and upstream maintenance (approved direction; implementation pending)

Read `docs/NATIVE_VIEWERS_UPSTREAM.md` before changing RDP/VNC architecture.

- **IronRDP + WASM** is the intended native in-page RDP viewer: https://github.com/Devolutions/IronRDP
- **noVNC** is the intended native in-page VNC viewer: https://github.com/novnc/noVNC
- Both must be modular protocol providers inside the NEXUS workspace, with NEXUS retaining authentication, MFA, authorization, target validation, session lifecycle, and audit authority.
- Verify current upstream packages, APIs, licensing, browser support, maintenance state, and transport requirements before implementation; do not assume a package/API is stable or feature-complete.
- Preserve the existing Guacamole RDP/VNC launch gate and fallback until each native provider has passed security, protocol, browser, and operational acceptance tests. Do not confuse the current Guacamole redirect with a native embedded viewer.
- Build the upstream lifecycle pipeline as part of the integration: pinned versions and immutable provenance, dependency inventory, daily release/advisory monitoring, automated update PRs, reproducible WASM/browser asset builds, security/license/SBOM checks, provider regression tests, staging validation, human approval, and rollback.
- Do not auto-deploy upstream updates to production. Keep local patches isolated and documented; avoid long-lived forks unless technically necessary.
- The detailed architecture, security invariants, update workflow, testing gates, phased plan, and definition of done are in `docs/NATIVE_VIEWERS_UPSTREAM.md`.
