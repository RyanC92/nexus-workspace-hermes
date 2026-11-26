# RustDesk feasibility (native client only, no browser embedding)

**Verdict for Day 1:** NEXUS can authorise and hand off a RustDesk session with
a native client deep link. It **does not embed RustDesk in the browser** and
does not proxy the stream. No browser-embedding claim is made because no
supported, validated transport exists in this build.

## What was verified

- RustDesk publishes an AGPL-3.0 client and an AGPL-3.0 **RustDesk Server OSS**
  with two services: `hbbs` (ID/rendezvous/signaling) and `hbbr` (relay).
  Self-hosting keeps the ID and relay infrastructure under the operator's
  control.
- The client contacts `hbbs`, attempts direct NAT hole punching, and falls
  back to `hbbr` when direct connectivity fails. Core self-hosted ports are
  TCP `21114-21119` (some wss/http variants are Pro-only) and UDP `21116`.
- **RustDesk Server Pro** is a separate commercial product with a web console,
  API, OIDC/LDAP, 2FA, device management, access control and multi-relay
  management. It is optional; the OSS server is enough for a native-client
  launch.
- The RustDesk client accepts a `rustdesk://<id>` deep link. A browser can hand
  that URI to the installed native client, but the browser cannot drive the
  session, inspect its frames or enforce session end.
- Sources (checked 2026-11-26): `rustdesk.com/docs/en/self-host`,
  `rustdesk.com/docs/en/self-host/rustdesk-server-oss`,
  `github.com/rustdesk/rustdesk-server` (AGPL-3.0),
  `rustdesk.com/llms.txt`.

## Licensing

| Component | License | Implication for NEXUS |
| --- | --- | --- |
| RustDesk client | AGPL-3.0 | Internal installation and use is normally fine. Redistribution or a modified client offered over a network brings AGPL source-offer obligations. |
| RustDesk Server OSS (`hbbs`/`hbbr`) | AGPL-3.0 | Self-hosting unmodified binaries for internal use is normally fine. Modifying the server and offering it to network users triggers AGPL §13 source obligations. |
| RustDesk Server Pro | Commercial | Required only for the Pro console/API/enterprise features; licensed per login user and managed device (plan-dependent). Hosting costs are separate. |

Do not bundle RustDesk binaries or assets into the NEXUS image without a
license review. NEXUS links to the client; it does not distribute it. Legal
review is an explicit release gate.

## NEXUS Day 1 implementation

`POST /api/devices/<id>/rustdesk-launch` requires `device:control` and
control access, the `rustdesk` protocol and a stored RustDesk peer ID. It
returns:

```json
{
  "client_url": "rustdesk://903188",
  "protocol": "rustdesk",
  "instructions": "Open this link on a workstation with the RustDesk client installed. ..."
}
```

The UI can render `client_url` as a button/link. The native client opens, the
user authenticates in the client, and the stream goes directly between peers or
through the operator's relay. NEXUS is not in the data path.

The device `host` field stores the RustDesk peer ID. RustDesk targets are
validated as IDs (alphanumeric, dot, underscore, hyphen; 1-128 characters) and
are **not** sent through netguard, because the NEXUS server never dials them.
Every server-dialled protocol still uses `validate_device_host`.

NEXUS audits `rustdesk_launch` with the device id. It deliberately creates no
`remote_session` row: NEXUS cannot observe or end a native RustDesk session, so
recording one as active would be false.

## Deployment guidance

1. Self-host `hbbs`/`hbbr` on a private/controlled network; do not rely on
   public relays for managed devices.
2. Publish only the required RustDesk ports to the intended client population,
   never to the open internet without ACLs. Keep `hbbs`/`hbbr` off the NEXUS
   frontend network.
3. Configure clients (MDM/GPO) with the self-hosted server address and public
   key. Do not put the relay key or a RustDesk password in NEXUS.
4. Require the RustDesk client's own access controls: permanent-password policy,
   OS account binding, 2FA where supported, and unattended-access approval.
5. Treat the deep link as a convenience, not an authorization boundary. NEXUS
   authorizes who may receive the link; the native client and the RustDesk
   server enforce the session.

## Not claimed / not implemented

- Browser-embedded RustDesk video or input. No supported path was validated.
- NEXUS-proxied RustDesk traffic, session recording, or forced session end.
- RustDesk Server Pro API integration, address-book sync and central audit.
- Password injection from a NEXUS credential vault. The RustDesk password stays
  in the native client (see `docs/CREDENTIAL_VAULT.md` for the P2 boundary).

## P2 options if deeper integration is required

- **Server Pro API** for address-book provisioning, device grouping and audit
  export, subject to a commercial licence.
- **Relay-level network policy** to restrict which peers may connect and to
  log connection metadata without inspecting content.
- **No browser embedding** unless a maintained, licensed web client with
  documented WebSocket support is independently validated and security-reviewed.

## Tests

`pytest -q tests/test_remote_protocols.py` covers the client URL, control
access 403s, protocol mismatch, invalid ID rejection, the no-session invariant
and the launch audit event.
