# Inventory + Groups Short Design

Intent: replace hardcoded demo fleet with real per-user inventory and shared groups.
Why: every login sees same 6 devices / 8 sessions today; new users see test data.

Goals: Device(owner_id), Group(owner_id), GroupMember(user_id, role), GroupDevice; /api/devices + /api/groups scoped to session user; workspace loads those; empty state + Add host + New group + Add user/device to group; docs/AGENT_HANDOFF.md updated.
Non-goals: no per-device permission checks yet; no Alembic; no Redis; no real SSH/RDP broker changes.
Anti-goal: splitting truth between localStorage and server.
Constraints: Flask + SQLAlchemy + create_all; keep NEXUS 8080 + Guac 8081; CSRF + require_auth on all APIs; no secrets in logs.
Approaches: 1) Lean server truth - picked. 2) Full RBAC+migrations - deferred. 3) Split localStorage - rejected (breaks real-data rule).
Decided: owner scoping via session uid; GroupMember.role column added now but unenforced (seam for RBAC); TODO(rb ac+migrations) comments in models + RATELIMIT_STORAGE_URI note kept.
Left to builder: exact JSON shapes, modal wiring, file split if workspace.html too large.

Future RBAC+migrations note: migrate create_all -> Alembic; enforce owner/admin/operator/auditor on every device/group/session op; move limiter to redis; encrypt totp_secret; add audit viewer; see P0/P1 in AGENT_HANDOFF.md.
