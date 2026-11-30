# Remote providers staging and approval runbook

**Migration gate: Guacamole redirect remains until explicit migration decision.**

This runbook covers staging validation, approval gates, rollout, rollback and
ongoing maintenance for the native RDP/VNC providers. It does not authorize
removing the Guacamole redirect. The update workflow that produces the
artifact being staged is in
[`remote-providers-update.md`](remote-providers-update.md).

## Purpose and scope

Use this runbook when:

- a new IronRDP or noVNC pin is proposed;
- the `native_remote_enabled` flag (`NEXUS_NATIVE_REMOTE_ENABLED`) is enabled
  in a new environment or widened to a new user group;
- credentials, the TLS proxy, or gateway transport settings change;
- a rollback or maintenance drill is performed.

Staging mirrors production topology: gunicorn with 2 workers, PostgreSQL,
Redis-backed rate limiting, loopback-only bind and the same TLS proxy.

## Topology

```text
browser
  |  https + wss (same-origin)
  v
TLS proxy  -- forwards public Host header, X-Forwarded-Proto: https, Upgrade headers
  |
  v
NEXUS 127.0.0.1:8080 (gunicorn, 2 workers)
  |-- PostgreSQL   (users, devices, groups, sessions, audit)
  |-- Redis        (shared rate-limit counters)
  |-- egress policy + use-time resolution
        |--> RDP 3389 (allowlisted destinations only)
        |--> VNC 5900-5903 (allowlisted destinations only)

Guacamole 127.0.0.1:8081 (independent gateway, unchanged)
```

Rules:

- NEXUS stays bound to loopback; only the TLS proxy is reachable from clients.
- PostgreSQL and Redis publish no ports.
- No RDP/VNC port is exposed publicly.
- The proxy must not join the backend network and must forward the public
  **Host header** and `X-Forwarded-Proto` or every WebSocket handshake
  closes 4403.
- The two gunicorn workers share state through PostgreSQL/Redis only; do not
  add an in-process session or socket registry.
- The image runs `gunicorn --workers 2 --threads 4 --worker-class gthread`.
  An open native session permanently occupies one thread for its whole life,
  so the deployment ceiling is **8 concurrently open native sessions**
  (`workers x threads`). Handshakes beyond the ceiling wait for a free thread
  and then time out; they are not served by an extra process. Changing the
  ceiling means changing the worker/thread class, and that requires a fresh
  full staging run.

## Entry criteria

Do not start staging until all of these are true:

- [ ] The update PR passed review and human approval (gate 1 in the update
      runbook), including pin/inventory hashes and full-suite evidence.
- [ ] The exact image digest to be staged is recorded.
- [ ] `NEXUS_RDP_CREDENTIALS` and/or `NEXUS_VNC_CREDENTIALS` are provisioned
      for the staging devices, with `host` pins matching saved device rows.
- [ ] The staging egress allowlist covers the fixture targets (and nothing
      broader).
- [ ] The TLS proxy forwards the **Host header**, `X-Forwarded-Proto: https`
      and the WebSocket upgrade headers.
- [ ] A PostgreSQL backup exists and the previous image digest is recorded.
- [ ] At least one auditor account and one non-member account are available
      for the authorization checks.

## Flag rollout

`NEXUS_NATIVE_REMOTE_ENABLED` is off by default. It is read per request, but
the value comes from the process environment, so changing it requires
recreating the container:

```bash
# enable for staging
NEXUS_NATIVE_REMOTE_ENABLED=1 docker compose up -d --force-recreate nexus

# roll back to the legacy path
NEXUS_NATIVE_REMOTE_ENABLED=0 docker compose up -d --force-recreate nexus
```

Rollout order (never skip a step):

1. **Off:** baseline. Confirm the workspace renders no native viewer and the
   Guacamole redirect still works.
2. **Internal users:** enable the flag; open `/?device=<id>` as an authorised
   group member. Keep the flag off for everyone else.
3. **One group:** enable the flag for a single pilot group; confirm members
   connect, a non-member receives 4404 and a member without read receives
   4403, both with zero proxied bytes.
4. **Pilot devices:** widen to a small set of low-risk devices; monitor audit
   rows and handshake failures.
5. **Broad:** enable for all intended devices only after gate 2 sign-off.

The flag gates rendering, not authorization: the gateway still enforces the
server-side session and group role on every handshake.

## Staging validation matrix

Every row must be recorded with a pass/fail, the command or observation, and
the tester. A skipped row counts as failed. Run the matrix once per bundle
change and once per flag-rollout stage that changes exposure.

### Security and transport

| # | Check | How | Pass condition |
| --- | --- | --- | --- |
| 1 | Global CSP matches the approved header | `curl -sI https://staging/healthz` | `default-src 'self'`, `connect-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`; no `unsafe-inline`/`unsafe-eval`; `'wasm-unsafe-eval'` is present whether or not `NEXUS_NATIVE_REMOTE_ENABLED` is set (assessment-approved delta) |
| 2 | WASM served same-origin | Fetch the pinned bundle path in DevTools | `application/wasm`, correct magic bytes, no `data:application/wasm` |
| 3 | WebSocket handshake | DevTools Network -> WS | `101 Switching Protocols`, same-origin `wss://`, no cross-origin URL |
| 4 | Origin enforcement | Replay handshake with a foreign `Origin` | Close 4403 before auth/dial |
| 5 | Proxy headers | Proxy log plus handshake result | Public **Host header** and `X-Forwarded-Proto: https` present; no 4403 storm |
| 6 | Session required | Handshake with no/expired session cookie | Close 4403; no dial |
| 7 | Revocation at handshake | Revoke sessions, then reconnect | New handshake refused; document the live-stream residual below |

### Authorization and egress

| # | Check | How | Pass condition |
| --- | --- | --- | --- |
| 8 | Non-member denied | Authorised session, device in another group | 4404; zero bytes proxied. A member without read gets 4403 |
| 9 | Read role connects | Group reader opens the viewer | Allowed; audit row written |
| 10 | SSRF/rebind refused | Fixture hostname rebinding to RFC1918 between save and connect | Refused at use-time resolution; no dial |
| 11 | Private destination denied | Unallowlisted 10.x / 169.254.169.254 fixture | Refused; no proxied bytes |
| 12 | Protocol/port allowlist | RDP not 3389, VNC outside 5900-5903 | Refused |

### Credentials and audit

| # | Check | How | Pass condition |
| --- | --- | --- | --- |
| 13 | No browser secrets | DevTools Network/Application, page source | No password, NLA hash or VNC auth material |
| 14 | No log secrets | `docker compose logs nexus` plus audit metadata | No credential values; `log_redacted` drops address/host keys |
| 15 | Credential pins enforced | Mis-keyed `host`/`address` entry | Fails closed as `provider_misconfigured` before dial |
| 16 | Connect audited | `GET /api/audit` as auditor | `remote.connect` present for allowed and denied outcomes |
| 17 | Disconnect audited | Close the session | `remote.disconnect` present after a live session |
| 18 | Password-protected VNC | Connect a VNC target requiring RFB auth | Must fail closed (not supported today); record the limitation |

### Functional suites

| # | Check | How | Pass condition |
| --- | --- | --- | --- |
| 19 | RDP transport connect | `IronRDPViewer` on a disposable fixture | `101 Switching Protocols`, same-origin `wss://`, bytes flow both ways, `remote.connect` audit row. Credentials are validated but not consumed by this proxy |
| 20 | RDP disconnect and auth observables | Close the viewer, then run a wrong-credential fixture | `remote.disconnect` audit row after a live session; no credential material in the browser, network panel or logs. A wrong-credential fixture cannot yet produce an NLA auth-fail mapping because the NLA bridge is not yet wired; record that gap, do not mark the row as passing auth |
| 21 | Input and resize | Key/pointer events, resize window | Frames acked; no unbounded buffering |
| 22 | RDP disconnect | Close viewer | Socket closes; disconnect audited |
| 23 | VNC connect/disconnect | `NoVNCViewer` on a disposable fixture | Same behavior as RDP (resize is best-effort) |
| 24 | Reconnect/backoff | Drop the socket | Bounded retries; terminal close on 4403/4404 |
| 25 | Legacy path | Open a device with the flag off | Guacamole redirect unchanged and working |
| 26 | Two workers | Repeat checks 3, 8, 16 with several connections | Same decisions and audit rows regardless of worker |
| 27 | `SOCK_SERVER_OPTIONS` | Inspect running config/report | `max_message_size=1048576`, `ping_interval=25`, `receive_bytes=65536` unless a reviewed change says otherwise |
| 28 | Load smoke | Up to 8 concurrent handshakes plus sustained input (the `workers x threads` ceiling; see Resource bounds) | No worker restart, no memory growth without bound, 429 beyond the per-connection budget. Do not record this row as passing beyond 8 concurrent sessions |

### Evidence to attach

- Exact image digest, pins (commit + artifact SHA-256) and deployed flag value.
- Command output for the CSP, handshake and audit checks.
- Completed matrix with tester names and timestamps.
- Any accepted gap, with the owner and review date.

## Approval gates

| Gate | When | Approvers | Record |
| --- | --- | --- | --- |
| A. Staging entry | Before deploy | Release owner | Artifact digest, rollback digest, provisioning checklist |
| B. Staging sign-off | After the matrix | QA + security + service owner | Completed matrix, accepted gaps |
| C. Promotion | Before production rollout | Release owner + on-call | Gate B evidence, rollout plan, rollback plan |
| D. Post-deploy verification | After rollout | On-call | Health, audit, CSP, Guacamole checks |

Gate B covers the matrix as run: up to 8 concurrently open native sessions,
the `workers x threads` ceiling. It is not a sign-off for 20 concurrent
viewers, and no gate record may be written to imply that.

All approvals are human and written in the change ticket. A green pipeline is
evidence, not approval. **There is no auto-deploy**: a person applies the
approved digest, and a person can stop or reverse the rollout at any gate.

## Rollout and post-deploy verification

After gate C:

1. Apply the approved image digest; do not rebuild.
2. Keep `NEXUS_NATIVE_REMOTE_ENABLED=0` for the first health check.
3. Enable the flag for stage 1 users; verify health, audit and CSP.
4. Widen per the flag rollout order, watching handshake close codes
   (4403/4404/1011), connect latency and audit volume.
5. Confirm the Guacamole redirect still works for devices outside the native
   rollout.

Stop and roll back on: unexplained 4403s, credential material in logs or
DevTools, missing audit rows, worker restarts, or a broken legacy path.

## Rollback

Rollback is a first-class outcome, not a failure. The Guacamole path is the
always-available fallback.

1. **Flag off:** set `NEXUS_NATIVE_REMOTE_ENABLED=0` and recreate the `nexus`
   container. This drops native WebSocket connections and removes the viewer
   from new pages. Guacamole remains untouched. The flag gates rendering, not
   authorization: to actually block a user or host, revoke sessions/disable
   the accounts and remove the destination from `NEXUS_EGRESS_ALLOWLIST`.
2. **Previous image:** redeploy the previous approved image digest. Do not
   rebuild the old source or reuse a mutable tag.
3. **Verify fallback:** sign in, open a device and confirm the Guacamole
   redirect (or the previously configured RDP path) works.
4. **Verify data:** audit rows remain readable; no schema change is expected
   for a provider-only update. If a migration shipped, use the Alembic gate in
   `docs/RELEASE-NOTES.md` and a tested restore rather than a downgrade.
5. **Communicate:** notify affected users, record the failing check and the
   digest restored, and schedule the review before retrying.
6. **Preserve evidence:** keep the staging report, logs and audit extract for
   the post-incident review.

## Maintenance cadence

| Frequency | Task | Notes |
| --- | --- | --- |
| Weekly | Triage Dependabot/Renovate PRs; review gateway audit anomalies and 4403/1011 rates | Monitor-only automation; no auto-merge |
| Weekly | Confirm credential-store entries still match active devices | Remove stale entries; a stale entry fails closed, it does not fall back |
| Monthly | Re-check pins/tags, SBOM and license report; smoke the supported browser matrix | Record results in the service log |
| Monthly | Review `SOCK_SERVER_OPTIONS` and proxy idle timeouts against observed sessions | Change only with a staging run |
| Quarterly | Rehearse flag-off rollback and previous-image restore | Time-box the drill; record duration |
| Quarterly | Access review of groups that can read RDP/VNC devices | Read grants connect today; treat it as remote-desktop access |
| Per release | Full staging matrix and approval gates | See above |
| On advisory | Emergency update path in the update runbook | Same gates, compressed schedule |
| Annually | Revisit the migration decision and DR restore | Written decision, not an implicit drift |

## Migration decision gate

The native providers ship alongside Guacamole; neither replaces the other by
default. **Guacamole redirect remains until explicit migration decision.**

Moving users off the redirect requires all of the following:

1. Native RDP and VNC have passed the full staging matrix and run in
   production for at least one full release cycle with no P1/P2 incident
   attributable to the native path.
2. The accepted feature gaps are documented and signed off by the product
   owner (for example no web audio path, partial clipboard support, no
   password-protected VNC).
3. Rollback to flag off and the Guacamole path has been rehearsed within the
   last quarter.
4. Security signs off the credential-handling model and the residual risks
   (live-session revocation, proxy header dependency, browser WSS/CSP matrix).
5. A written migration decision names the cutover date, the users/devices in
   scope, the support window for the redirect and the owner who can reverse
   it.

Until that decision exists, the redirect stays in place, is tested as part of
every staging run, and is never removed as a side effect of a provider update.

## Known limitations and residual risks

- **Live-session revocation (Task 4 F5):** revocation applies on the next
  handshake; an active stream continues until one side closes. Mitigate with
  flag off, session revocation and account disable; do not add an unreviewed
  timer to the proxy loop.
- **Viewer decode (Task 6 N1):** until the vendored IronRDP bundle replaces the
  stub, the viewer is a transport shell. Staging validates handshake, authZ,
  audit, CSP and byte flow, not rendered pixels.
- **Browser proof (Task 6 N2):** CI asserts CSP tokens and source conformance;
  a human DevTools pass is required after every bundle change.
- **Credential handshake (validated, not consumed):** credential stores are
  validated but not consumed. `build_target` pins and validates each entry and discards it;
  `credentials_for()` feeds an NLA/RFB bridge that is not yet wired, and the
  byte proxy never receives credential material. Rows 19-20 therefore assert
  transport and audit observables only.
- **Password-protected VNC (Task 7 finding 7):** the RFB password cannot be
  injected by the byte-proxy slice. The viewer fails closed; do not enable VNC
  against a password-protected server until the handshake work lands.
- **Scope of read access:** the `read` group role grants connect, matching the
  existing shared-device read rule. A read grant is remote-desktop access;
  review group membership accordingly.
- **Proxy dependency:** without the public **Host header** and
  `X-Forwarded-Proto`, every handshake closes 4403. This is a deployment
  defect, not an application bug.
- **Resource bounds:** `max_message_size` and per-connection buffering bound a
  single session; the process model bounds the total. The shipped
  `--workers 2 --threads 4` (`gthread`) configuration runs one thread per open
  native session for the session's whole life, so the ceiling is **8
  concurrent sessions** (`workers x threads`). A ninth handshake waits for a
  thread and times out. Gate B and row 28 sign off that ceiling only; neither
  is evidence that 20 concurrent viewers are supported. Size the worker/thread
  class for the expected concurrency, load-test to the new ceiling and re-run
  the full matrix before widening the flag.

## References

- [`remote-providers-update.md`](remote-providers-update.md)
- [`docs/upstream/remote-providers-inventory.md`](../upstream/remote-providers-inventory.md)
- [`docs/secrets.md`](../secrets.md)
- [`docs/RELEASE-NOTES.md`](../RELEASE-NOTES.md)
- [`docs/assessments/2026-11-28-ironrdp-feasibility.md`](../assessments/2026-11-28-ironrdp-feasibility.md)
- [`docs/assessments/2026-11-28-novnc-feasibility.md`](../assessments/2026-11-28-novnc-feasibility.md)
