# VNC through Guacamole (P1 authorized launch)

VNC reuses the native Guacamole broker introduced for RDP. NEXUS authorizes the
launch and mints the gateway token; the browser never receives a Guacamole
credential and never owns the VNC endpoint mapping. A full WebSocket tunnel is
still P2, exactly as for RDP.

## Why Guacamole instead of a second stack

- One gateway, one credential boundary and one set of network rules for RDP and
  VNC.
- Guacamole's VNC connection type already handles authentication, TLS/VeNCrypt
  negotiation and reconnects; noVNC would add a second proxy and a second
  origin/CSP surface.
- NEXUS keeps a single `remote_session` lifecycle and audit vocabulary.

Raw VNC ports must never be published. `guacd` reaches the VNC target over the
private network, and only the Guacamole web app is reachable by NEXUS.

## Flow

1. `POST /api/devices/<id>/vnc-launch` runs the same ordered checks as
   `rdp-launch`: `device:control`, control access, `protocol == 'vnc'`,
   non-empty host, `validate_device_host` (DNS rebinding defence), gateway
   configuration and a server-managed `guac_connection_id`.
2. NEXUS creates an active `remote_session` with `protocol='vnc'` and a
   short expiry (`GUAC_TOKEN_TTL`, default 60 seconds), storing only the
   SHA-256 reference of the opaque launch token. Audit: `session_start`.
3. NEXUS authenticates to Guacamole server-side, validates the connection and
   returns `{launch_url, session_id, expires_in, expires_at}`.
4. `GET /guac/<session_id>?t=...` accepts an RDP **or** VNC session, requires
   a live NEXUS login, the session owner (or admin), an active unexpired row and
   a matching token, and verifies that the device protocol still matches the
   session. Only then does it mint a gateway token and 302 to Guacamole.

## Configuration

The same `GUAC_API_URL`, `GUAC_ADMIN_USER`, `GUAC_ADMIN_PASS` and
`GUAC_TOKEN_TTL` variables as RDP. Create the VNC connection in Guacamole as a
**VNC** connection and put its identifier in the device's
`guac_connection_id`:

```bash
curl -X PATCH https://nexus.example/api/devices/21 \
  -H 'Content-Type: application/json' \
  -H "X-CSRFToken: $CSRF" \
  --cookie "$SESSION_COOKIE" \
  -d '{"guac_connection_id":"vnc-lab-01"}'
```

Accepted identifiers match `^[A-Za-z0-9_-]{1,128}$`.

## API contract

### `POST /api/devices/<id>/vnc-launch`

Success `200`:

```json
{
  "launch_url": "/guac/8?t=opaque-launch-token",
  "session_id": 8,
  "expires_in": 60,
  "expires_at": "2026-11-26T18:00:00+00:00"
}
```

Failures: `403` no control access, `400` not VNC / missing or unvalidated
host, `409` no `guac_connection_id`, `503` gateway unconfigured, `502`
gateway rejected authentication or the connection.

### `GET /guac/<session_id>?t=...`

The shared authorization gate. VNC sessions follow the same closed, expired,
wrong-token and unconfigured responses as RDP.

## Security invariants

- VNC credentials live in the Guacamole connection, not in NEXUS or the browser.
- The VNC device remains private: only `guacd` dials it.
- A read-only share cannot launch VNC control.
- Host validation is repeated at launch time.
- The launch token is stored only as a SHA-256 reference and is cleared on close.

## Tests

`pytest -q tests/test_remote_protocols.py` covers the VNC happy path through
the shared Guacamole gate, 403 (stranger and read-only), 400 (wrong protocol and
blocked host), 503 (gateway unconfigured), the session row and the 302 proxy
redirect. Existing RDP coverage remains in `tests/test_guac.py`.
