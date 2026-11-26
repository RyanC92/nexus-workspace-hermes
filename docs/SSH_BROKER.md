# SSH broker (P1 authorization stub, P2 transport)

NEXUS authorizes every SSH launch before any shell exists. The P1 deliverable is
the **authorization gate and session lifecycle**; the actual SSH transport and
browser terminal are P2. The stub never pretends to stream a shell.

> **Scope.** P1 verifies identity, RBAC, control access, the device protocol,
> the target host and the host-key policy, then persists a real
> `remote_session` and audit event. It returns a WebSocket attach URL that
> currently answers `501 ssh_transport_pending` after the same authorization
> checks. No TCP connection is opened and no credential is used yet.

## Flow

1. The browser calls `POST /api/devices/<id>/ssh-launch` with the NEXUS
   session cookie and CSRF token.
2. NEXUS checks, in order:
   - `device:control` role permission and a live MFA-verified session;
   - `can_access_device(user, device, 'control')` (owner/admin or a control
     share; read-only shares are rejected);
   - `device.protocol == 'ssh'` and a non-empty host;
   - `validate_device_host(host)` again at launch time, including
     `NEXUS_ALLOWED_HOSTS` (DNS rebinding defence);
   - the known-host policy: strict mode rejects any browser-supplied
     `host_key`, `host_fingerprint`, `fingerprint` or
     `known_hosts_entry`.
3. NEXUS creates an active `remote_session` with `protocol='ssh'`, the
   configured TTL and no token reference, and audits `session_start` with
   `protocol=ssh known_hosts=<mode>`.
4. NEXUS returns:

   ```json
   {
     "session_id": 12,
     "websocket_url": "/ssh/12",
     "protocol": "ssh",
     "transport": "pending",
     "known_hosts_mode": "strict",
     "expires_in": 3600,
     "expires_at": "2026-11-26T18:00:00+00:00"
   }
   ```

5. `GET /ssh/<session_id>` applies the same gates as the Guacamole proxy:
   live NEXUS login, session owner (or `owner`/`admin`), `status='active'`
   and not expired. Closed or expired sessions return `410`; a valid session
   returns `501 ssh_transport_pending` until P2.
6. `DELETE /api/sessions/<id>/close` ends the session and audits
   `session_end`. `GET /api/sessions` includes SSH rows alongside RDP and VNC.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `SSH_KNOWN_HOSTS_STRICT` | strict | `1/true/yes/on/strict` enforces strict host-key policy. `0/false/no/off/accept-new/permissive` selects explicit TOFU. Any unrecognised value falls back to strict. |
| `SSH_LAUNCH_TTL` | 3600 | Seconds the launch authorization stays valid. Minimum 60. |
| `NEXUS_ALLOWED_HOSTS` | unset | Optional exact-name/CIDR allowlist shared with the other brokers. |
| `SSH_KNOWN_HOSTS_FILE` | P2 | Reserved for the P2 transport. Not read by the P1 stub. |

Strict mode is the default because a browser-supplied host key would let the
client choose the identity of the server. In P2, the transport must compare the
presented host key against a **server-managed** known_hosts store (mounted file
or vault-backed pin) and fail closed on mismatch, unknown host or changed key.
`accept-new` is an explicit operator opt-out with first-use trust; it still
never accepts a browser-supplied key.

## Failure responses

| Status | Error | Cause |
| --- | --- | --- |
| 400 | `host is not permitted` | netguard rejected the host (metadata, link-local, production loopback, allowlist miss). |
| 400 | `browser-supplied host keys are not accepted in strict known-host mode` | strict mode and a host-key field in the body. |
| 400 | `device has no host configured` / `ssh-launch requires an ssh device` | wrong target record. |
| 403 | `forbidden` | no control access or missing `device:control`. |
| 404 | `device not found` | unknown or invisible device. |
| 410 | `session_closed` / `session_expired` | attach after close/expiry. |
| 501 | `ssh_transport_pending` | authorized, but the P2 transport is absent. |

## P2 transport design

1. **Library.** Prefer `asyncssh` (asyncio-native, maintained, host-key
   verification hooks) or `paramiko` if a synchronous worker model is chosen.
   Pin and scan the dependency like any other runtime package.
2. **WebSocket bridge.** Only an authenticated, CSRF-checked attach request may
   upgrade `/ssh/<session_id>`. Verify the `Origin` header, bind the socket to
   the NEXUS user and session, enforce one active socket per session, and close
   on NEXUS logout, session revocation, idle timeout or absolute TTL.
3. **Host-key verification.** Read the server-managed known_hosts store; reject
   unknown hosts in strict mode, reject mismatches always, and audit
   `ssh_host_key_rejected` without logging key material. Never accept a key
   from the browser.
4. **Credentials.** Fetch SSH credentials server-side from the external vault
   (see `docs/CREDENTIAL_VAULT.md`), hold them only in memory for the
   connection, and never place them in the session row, API response, URL or
   browser storage.
5. **Terminal.** Render with a vetted terminal component; no shell injection
   through resize/control messages. Rate-limit input and output, cap buffer
   size, and record session metadata (not keystrokes by default).
6. **Limits and audit.** Per-user and per-device concurrency caps, idle and
   absolute timeouts, `session_start`/`session_end`/`session_failed` events,
   and a clear close path on disconnect.

## Security invariants

- No password, private key or passphrase is stored in the NEXUS database or
  returned to the browser.
- The launch authorization is bound to the NEXUS user and expires.
- Read-only device shares cannot start SSH sessions.
- Host validation runs again at launch, not only when the device was saved.
- Unknown or changed host keys fail closed by default.
- The stub cannot be mistaken for a live shell: the attach endpoint returns
  `501` until the transport exists.

## Tests

```bash
pytest -q tests/test_remote_protocols.py
```

Covered: control-access 403s, host rejection, protocol/missing-host errors,
default-strict policy, browser key rejection, session row + audit creation,
attach login gate, closed/expired lifecycle, and `/api/sessions` inclusion.
