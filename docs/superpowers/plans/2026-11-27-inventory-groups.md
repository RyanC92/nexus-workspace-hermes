# Inventory + Groups Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace demo fleet with real per-user devices and shared groups.

**Architecture:** Add 4 SQLAlchemy models with owner scoping, add 2 scoped JSON APIs + CRUD, switch workspace.html from hardcoded arrays to fetch, keep auth/CSRF/limiter patterns.

**Tech Stack:** Flask 3.1, Flask-SQLAlchemy, Postgres 17 / sqlite fallback, vanilla JS in workspace.html.

**Spec:** docs/superpowers/specs/2026-11-27-inventory-groups-design.md

## Global Constraints
- NEXUS stays on 127.0.0.1:8080 + 100.99.117.2:8080 via compose.yaml + /tmp/opencode/nexus-tailscale.override.yaml; Guac stays on 8081.
- All APIs require @require_auth + CSRF; never trust browser role/owner.
- No plaintext secrets in logs; TOTP handling unchanged.
- create_all only; no new infra services.
- Update docs/AGENT_HANDOFF.md when done.

## Review Focus
- Empty new user sees zero devices, not demo fleet.
- User A cannot fetch User B private device via guessed id.
- Group member sees group devices; non-member gets 403/404, never data.
- Invalid host/protocol rejected server-side, not just modal JS.
- Audit row written for device/group add/remove.

---

### Task 1: Models + scoped APIs

**Files:**
- Modify: `app/main.py`
- Test: `tests/test_inventory.py`

**Interfaces:**
- Consumes: User.id, require_auth, log(event,user_id), db
- Produces: GET /api/devices -> [{id,name,host,protocol,owner}], POST /api/devices, GET /api/groups, POST /api/groups, POST /api/groups/:id/members, POST /api/groups/:id/devices

- [ ] **Step 1: Write failing test for private scoping**
```python
def test_other_user_device_not_visible(client):
    assert get_as_user_b("/api/devices/1") in (403, 404)
```
- [ ] **Step 2: Run test to verify it fails**
Run: `pytest tests/test_inventory.py::test_other_user_device_not_visible -v`
Expected: FAIL with "table Device has no column" / 500
- [ ] **Step 3: Implement Device, Group, GroupMember, GroupDevice in `app/main.py` with owner scoping + TODO(rbac+migrations)**
- [ ] **Step 4: Run tests to verify they pass**
Run: `pytest tests/test_inventory.py -v`
Expected: PASS
- [ ] **Step 5: Commit**
```bash
git add app/main.py tests/test_inventory.py
git commit -m "feat: per-user devices and groups with scoped APIs"
```

### Task 2: Workspace real-data wiring

**Files:**
- Modify: `app/templates/workspace.html`
- Test: manual + `pytest tests/test_inventory.py`

**Interfaces:**
- Consumes: /api/devices, /api/groups from Task 1
- Produces: rendered lists, empty states, Add host / New group modals posting to APIs

- [ ] **Step 1: Write failing browser check (no hardcoded devices render for fresh user)**
- [ ] **Step 2: Replace hardcoded devices[6]/sessions[8] with fetch + empty state**
- [ ] **Step 3: Wire Add host / New group / Add member / Add device-to-group to APIs**
- [ ] **Step 4: Verify fresh user sees 0, add works, curl both bindings 200**
Run: `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/ && curl -s -o /dev/null -w '%{http_code}' http://100.99.117.2:8080/login`
Expected: 302 / 200, workspace shows real data
- [ ] **Step 5: Commit**

### Task 3: Handoff + verify

**Files:**
- Modify: `docs/AGENT_HANDOFF.md`

- [ ] **Step 1: Update AGENT_HANDOFF P1.1 as done + note future RBAC/migrations**
- [ ] **Step 2: Re-run sweep harness + curl regression**
- [ ] **Step 3: Commit**
