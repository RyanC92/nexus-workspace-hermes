# Operator Runbook — Remote Access (P3)

## Remote MFA requirement

Remote sessions (RDP/VNC/SSH/RustDesk) require the user to have **TOTP
enrolled and verified** in the current session. A user without MFA
enrolled is denied at the gateway handshake with close code `4403` and
reason `mfa_required`; the viewer shows "Enrol MFA before opening a remote
session."

Operators: ensure users enrol MFA before granting remote-access permissions.
Admin recovery (recovery codes, forced re-enrollment) is handled via the
account-lifecycle endpoints.

## Protocol-scoped grants

A device owner may share a device with a protocol allow-list:

```
POST /api/devices/<id>/shares
{"user_id": <uid>, "permission": "read", "protocols": ["rdp", "vnc"]}
```

- `protocols` is optional. Omit or `null` → recipient may launch any
  protocol the device supports (legacy behaviour).
- `[]` and unknown protocols are rejected (`400`).
- Recipients whose share has a non-null `protocols` list may only launch
  protocols in that list; otherwise the gateway closes `4403` /
  `protocol_not_allowed`.
- Owners and group members (without an explicit share row) are unrestricted.

## Error codes and retry

The gateway surfaces failures as WebSocket close codes + reasons:

| Code | Reason | Meaning | Retry? |
|---|---|---|---|
| 4403 | `forbidden` | RBAC denied | No |
| 4403 | `mfa_required` | MFA not enrolled/verified | After enrolment |
| 4403 | `protocol_not_allowed` | Share scope excludes protocol | No (contact owner) |
| 4403 | `egress_refused` | Destination refused by egress policy | No |
| 4403 | `provider_misconfigured` | Credential store invalid | After operator fix |
| 4404 | `not found` | Unknown device/protocol | No |
| 4429 | — | Rate limited / session cap | After backoff |

Viewers map these to human-readable messages and, where applicable, a
retry affordance ("Retry when the target is reachable.").
