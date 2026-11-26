# Native Guacamole RDP and VNC (P1: authorized launch)

NEXUS authorizes every RDP **and VNC** launch **before** a Guacamole session
exists. The browser never receives Guacamole admin credentials and never owns
the endpoint-to-connection mapping. VNC uses the same broker; see
`docs/VNC_VIA_GUACAMOLE.md` for the VNC-specific contract and checks.

> **Scope.** This is the P1 authorization gate and launch proxy. A full
> bidirectional Guacamole WebSocket tunnel remains **P2** (see below). The
> current proxy mints a short-lived gateway token and redirects the authorized
> browser to Guacamole; it does not stream pixels itself.

## Flow

1. The browser calls `POST /api/devices/<id>/rdp-launch` with the NEXUS
   session cookie and CSRF token.
2. NEXUS checks, in order:
   - `device:control` role permission and a live MFA-verified session;
   - `can_access_device(user, device, 'control')` (owner/admin, or a control
     share; a read-only share is rejected);
   - `device.protocol == 'rdp'`;
   - `validate_device_host(host)` again at launch time, including
     `NEXUS_ALLOWED_HOSTS` (DNS rebinding defence);
   - the gateway is configured and the device has a server-managed
     `guac_connection_id`.
3. NEXUS creates an active `remote_session` row with a short expiry and stores
   only a SHA-256 reference to an opaque launch token in `guac_token_ref`.
   Audit: `session_start`.
4. NEXUS authenticates to Guacamole server-side (`POST /api/tokens`) and
   validates the connection (`GET /api/session/data/default/connections/<id>`).
5. NEXUS returns `{ launch_url, session_id, expires_in, expires_at }`.
   `launch_url` is `/guac/<session_id>?t=<opaque token>`; no admin credential
   and no gateway token is included.
6. Opening `launch_url` passes another gate: live NEXUS login, session owner
   (or admin), `status == 'active'`, not expired, and a matching opaque token.
   Only then does NEXUS mint a gateway token and 302 to
   `GUAC_API_URL/#/?token=...`.
7. `DELETE /api/sessions/<id>/close` marks the session closed, clears the
   token reference, and audits `session_end`. Expired sessions fail closed at
   the proxy and are closed with `session_expired`.

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `GUAC_API_URL` | yes (for RDP) | Base URL of the Guacamole web app, e.g. `http://guacamole:8080/guacamole`. No trailing slash required. |
| `GUAC_ADMIN_USER` | yes | Dedicated server-side Guacamole account. Do **not** use `guacadmin`. |
| `GUAC_ADMIN_PASS` | yes | Password for that account. Never sent to the browser. |
| `GUAC_TOKEN_TTL` | no | Seconds a NEXUS launch stays valid. Default 60, minimum 15. |

If any required value is missing, `rdp-launch` returns:

```json
{"error": "guac_unconfigured", "detail": "RDP gateway is not configured. Set GUAC_API_URL, GUAC_ADMIN_USER and GUAC_ADMIN_PASS on the NEXUS server."}
```

with HTTP 503. The UI shows this message instead of opening a tab.

## API contract

VNC has an identical contract at `POST /api/devices/<id>/vnc-launch` (it
requires `protocol == 'vnc'`). The shared `GET /guac/<session_id>` gate accepts
both RDP and VNC sessions and verifies the device protocol still matches.

### `POST /api/devices/<id>/rdp-launch`

Success `200`:

```json
{
  "launch_url": "/guac/7?t=opaque-launch-token",
  "session_id": 7,
  "expires_in": 60,
  "expires_at": "2026-11-26T12:00:00+00:00"
}
```

Failures: `403` no control access, `400` not RDP / missing or unvalidated
host, `409` no `guac_connection_id`, `503` gateway unconfigured, `502`
gateway rejected authentication or the connection.

### `GET /guac/<session_id>?t=...`

302 to the Guacamole client when every gate passes. JSON `403`,
`409`, `410` (closed/expired) or `503` otherwise. This endpoint is the
authorization gate; P2 replaces the redirect target with a proxied WebSocket
tunnel.

### `GET /api/sessions`

Own sessions; `owner`/`admin` see all (latest 200).

### `DELETE /api/sessions/<id>/close`

Session owner or `owner`/`admin`. Idempotent. Audits `session_end`.

## Server-managed connection mapping

The old browser Settings panel and its `localStorage` keys are gone. Set the
mapping on the device record as a manager:

```bash
curl -X PATCH https://nexus.example/api/devices/12 \
  -H 'Content-Type: application/json' \
  -H "X-CSRFToken: $CSRF" \
  --cookie "$SESSION_COOKIE" \
  -d '{"guac_connection_id":"win-office-01"}'
```

Accepted values match `^[A-Za-z0-9_-]{1,128}$`. The response field is
`guac_connection_id`. Existing localStorage mappings are intentionally ignored,
not imported implicitly; an administrator must set them per device.

## Database

Migration `0004_guac_native` adds:

- `device.guac_connection_id` (`VARCHAR(128)`, nullable);
- `remote_session` (user, device, protocol, status, timestamps, expiry and the
  non-secret `guac_token_ref`).

Run it with the normal deploy path: `flask db upgrade` (the container entrypoint
does this).

## Network wiring (compose)

The default NEXUS and Guacamole compose projects remain isolated. For a native
launch, either use a host-reachable HTTPS URL for `GUAC_API_URL`, or attach both
stacks to a shared external network:

```bash
docker network create nexus_guac
docker network connect nexus_guac nexus
docker network connect nexus_guac guacamole-guacamole-1
```

In `guacamole/compose.yaml`, add `nexus_guac` to the `guacamole` service
networks, then set `GUAC_API_URL=http://guacamole:8080/guacamole` in NEXUS
`.env`. Do not publish Guacamole or guacd ports to the internet. NEXUS still
requires an authenticated user before contacting the gateway.

## Security invariants

- Guacamole admin credentials exist only in the NEXUS process environment.
- No API response or redirect contains the admin password or username.
- `remote_session.guac_token_ref` is a SHA-256 reference, never the token.
- Launch links are bound to the NEXUS user, expire, and are invalidated on
  close.
- RDP targets are re-validated at launch, including the allowlist.
- Guacamole tokens are minted per authorized request and are short-lived by
  policy; the NEXUS session expires independently.

## Not implemented (P2)

- WebSocket tunnel (`guacd` protocol) proxied through NEXUS.
- Clipboard/file transfer policy, recording and live session limits.
- Credential vault for RDP logins (Guacamole connections currently own them).
- Per-session connection parameter overrides and reconnect.

## Tests

```bash
pytest -q tests/test_guac.py
```

Covered: 403 without control access, 400 bad host, 503 unconfigured, launch
creates `remote_session` + `session_start` audit, close ends + audits
`session_end`, launch response never contains the admin password or gateway
token, proxy rejects wrong/expired/closed sessions.
