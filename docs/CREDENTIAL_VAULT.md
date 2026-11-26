# Credential vault (P2 stub — no device secrets in NEXUS)

**Invariant:** NEXUS never stores device passwords, SSH private keys,
passphrases, VNC passwords or RustDesk passwords in its database, API
responses, URLs, logs or browser storage. The P1 brokers deliberately have no
credential column and no credential prompt. Nothing in this document is
implemented yet; it records the boundary for P2.

## Current state (P1)

- SSH launch opens no connection, so it uses no credential.
- RDP and VNC credentials belong to the **Guacamole connection**, managed by the
  Guacamole administrator; NEXUS stores only `guac_connection_id`.
- RustDesk authentication happens in the native client; NEXUS stores only the
  peer ID and hands the browser a `rustdesk://` link.
- The NEXUS database stores no device credential of any kind.

## P2 design boundary

1. **External secret store.** Use an external vault such as HashiCorp Vault /
   OpenBao (or a cloud secret manager with equivalent controls). NEXUS stores
   only a reference — for example `vault://nexus/devices/42/ssh` — plus a
   non-secret version/rotation timestamp.
2. **Short-lived retrieval.** The broker authenticates to the vault with its own
   workload identity (AppRole/SPIFFE/instance role), not a static password in
   the NEXUS environment. Credentials are fetched at connect time, kept only in
   process memory for the connection, and dropped on close.
3. **Least privilege.** One vault policy per broker capability and device scope;
   no wildcard read. The web tier must not be able to read SSH keys directly if
   a separate broker worker can do it.
4. **No echo.** Responses, redirects, audit details, exceptions and logs never
   contain the secret. Retrieval failures return stable codes such as
   `credential_unavailable` without vault internals.
5. **Rotation and revocation.** Rotate credentials in the vault, not in NEXUS.
   Closing a session or revoking a user stops future retrieval; already-issued
   short-lived credentials expire by policy.
6. **Audit.** Record who requested which credential reference, for which device
   and session, and whether retrieval succeeded. Do not record the value.
7. **Encryption if caching is unavoidable.** Any local cache requires envelope
   encryption with a key held outside the database, a short TTL, and a documented
   threat-model exception. Plaintext columns are not acceptable.
8. **Break-glass.** A separately audited, time-boxed path for emergencies; never
   a permanent shared password.

## Explicit non-goals

- Browser-side credential entry stored in `localStorage` or cookies.
- Credentials embedded in launch URLs or WebSocket query strings.
- Reusing the NEXUS login password or TOTP seed as a device credential.
- Copying Guacamole/RustDesk credentials into the NEXUS database.

## Release gate

Before any credential-backed SSH/RDP/VNC path ships: vault integration tests,
secret-leak scanning of responses and logs, least-privilege policy review,
rotation drill and a threat-model update. Until then, the SSH endpoint remains
an authorization stub and RDP/VNC credentials remain owned by Guacamole.
