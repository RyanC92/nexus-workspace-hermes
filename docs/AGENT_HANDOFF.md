# NEXUS — Agent implementation handoff

## Goal and boundaries

Build a **self-hosted Docker, multi-user remote-access workspace** with one unified UX for SSH, RDP, VNC, RustDesk, and later Moonlight. Preserve the supplied dark/cyan/violet UI direction. This package is a **developer scaffold**, not a finished Day 1 production release. Do not treat synthetic UI actions as real remote sessions.

## Delivered in this ZIP

- `app/main.py`: server-side login, Argon2id password hashes, required TOTP enrollment/verification, optional pre-bound OIDC, role column, minimal audit events, CSRF and basic request limiting.
- `app/templates/workspace.html`: original interactive NEXUS UI, behind authentication, with a demo warning and logout.
- `Dockerfile`, `compose.yaml`, `.env.example`: app + PostgreSQL containers with loopback-only web port.
- `guacamole/`: prior Guacamole/guacd gateway deployment notes and compose. **Independent stack**; NEXUS does not automatically configure or authorize it.
- `README.md`: exact start instructions and known gaps.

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

1. Implement persisted device inventory, tags, folders, favorites, ownership/sharing and search; replace hard-coded sample fleet data.
2. Implement real remote connection broker with explicit protocol adapters (`ssh`, `rdp`, `vnc`, `rustdesk`) and session records, lifecycle, limits and audit events.
3. RDP: integrate Guacamole via its supported server-side integration/API or authenticated reverse-proxy pattern; enforce NEXUS authorization BEFORE gateway session creation. Support clipboard and keyboard controls after security review. Never expose Guacamole admin credentials to browser.
4. SSH: use a maintained server-side SSH library, known-host verification and credential vault; render terminal in browser with controlled websocket and permission checks.
5. VNC: browser transport via noVNC/WebSocket gateway or Guacamole; never expose raw VNC publicly.
6. RustDesk: validate actual server/client integration feasibility and licensing, and define an authenticated session launch strategy; don't claim browser embedding without a proven transport.
7. Replace synthetic metrics, events, terminal and file browser with real authorized backend data. Explicitly label unavailable features.
8. Provide integration and end-to-end tests with isolated disposable endpoints. No real infrastructure data in fixtures.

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
