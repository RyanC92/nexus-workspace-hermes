# Remote providers update runbook (IronRDP / noVNC)

Status: operational runbook. Applies to the native in-browser RDP and VNC
providers, not to the independent Guacamole gateway.

| Item | Value |
| --- | --- |
| RDP provider | IronRDP, pinned `IRONRDP_PIN = "ironrdp-v0.17.0"` |
| VNC provider | noVNC, pinned `NOVNC_PIN = "v1.7.0"` |
| Pin record | [`docs/upstream/remote-providers-inventory.md`](../upstream/remote-providers-inventory.md) and its lock JSON |
| Monitoring | Dependabot and Renovate, monitor-only |
| Staging | [`remote-providers-staging.md`](remote-providers-staging.md) |
| Feature flag | `NEXUS_NATIVE_REMOTE_ENABLED` (default off) |

**Golden rule:** every update is a reviewed branch that passes the full test
suite and a human-approved staging run before promotion. There is **no
auto-deploy** and **no auto-merge** anywhere in this workflow. Dependabot or
Renovate opening a pull request starts a review; it never ships code.

## Non-negotiables

- **Human approval at every gate.** A machine may build, test and report; a
  named person approves the staging run and a second named person approves
  promotion. Record both in the change ticket.
- **No auto-deploy.** The pipeline may open a pull request, run tests and
  publish an SBOM; it may not merge, tag a release or deploy.
- **No auto-merge.** Renovate `automerge` stays false and Dependabot pull
  requests are merged manually after review.
- **No Codex agents** in the review or release path.
- **Guacamole redirect remains until explicit migration decision.** This
  runbook never removes or rewrites the redirect.
- **Credentials stay server-side.** `NEXUS_RDP_CREDENTIALS` and
  `NEXUS_VNC_CREDENTIALS` are process environment secrets; they never enter
  the database, audit rows, logs or a browser response.
- **Full suite, both databases.** SQLite and PostgreSQL parity must pass;
  a green new test file is not enough.

## Cadence and ownership

| Cadence | Action | Owner |
| --- | --- | --- |
| Weekly | Triage Dependabot/Renovate pull requests and security advisories; review `remote.connect`/`remote.disconnect` audit anomalies | service owner |
| Monthly | Re-check pins against upstream tags; review browser matrix and known gaps; review credential-store entries against device inventory | service owner + security |
| Per release | Run this workflow end to end, including the staging runbook | release owner |
| Quarterly | Rehearse rollback to flag off and the previous image; review SBOM/license output | operations |
| On advisory | Emergency update path below; the same gates apply, compressed in time only | security + release owner |

## Update workflow

### 1. Detect

Sources, in order of urgency:

1. A security advisory for IronRDP, noVNC, `flask-sock`/`simple-websocket`, or a
   transitive dependency.
2. A Dependabot or Renovate pull request. Both monitor the pinned manifest and
   open pull requests only; neither merges or deploys.
3. A manual `git ls-remote --tags` check when reconciling the inventory.

Record the current pin, the proposed pin and the upstream commit SHA. Never
use `latest` or a branch name as a pin.

### 2. Branch

Create a reviewed branch from the current deploy branch. Do not commit on the
monitor pull request branch and do not reuse an old update branch.

```bash
git fetch origin
git switch -c chore/remote-providers-<package>-<new-pin> origin/<deploy-branch>
```

One package per branch unless a single upstream release couples them (for
example a shared transport dependency). Keep the diff limited to pins,
vendored artifacts, lock files and the inventory.

### 3. Bump the pin

Update, in one commit:

- `IRONRDP_PIN` / `NOVNC_PIN` in `app/main.py` (never a floating value);
- `docs/upstream/remote-providers-inventory.md` (exact tag, commit, license,
  patch-isolation note);
- `docs/upstream/remote-providers.lock.json` and any hash-pinned lock file;
- toolchain pins when upstream changed them (Rust, wasm target, `wasm-pack`,
  Node/npm) so a rebuild is reproducible.

Annotated tags must be resolved to the peeled commit. Record both the tag
object and the commit in the inventory when they differ.

### 4. Compatibility review

Before building, read the upstream changelog and diff at the new pin and check:

- **Transport/API:** WebSocket path, framing, resize and input events, the
  `IronRDPViewer.mount` / `NoVNCViewer.mount` contract, and disconnect codes
  `4403` / `4404`.
- **CSP/WSS:** no inline script, no `eval`, no `data:` wasm, no worker or blob
  requirement that the self-only policy refuses. `'wasm-unsafe-eval'` remains
  the only relaxation for the IronRDP bundle.
- **Credentials:** no change that would make the gateway hand credentials to
  the browser. The current proxy never receives them: stores are validated at
  `build_target`, and `credentials_for()` feeds an NLA/RFB bridge that is
  not yet wired.
- **License:** IronRDP stays Apache-2.0-compatible and noVNC stays MPL-2.0;
  vendoring rules (unmodified `core/`, shipped LICENSE) still hold.
- **Browser matrix:** note any engine that drops or changes WASM/WSS support.

If the change requires a CSP relaxation wider than `'wasm-unsafe-eval'` or a
second auth/role path, stop and take it back to design review. It is no longer
a routine update.

### 5. Rebuild

Build in a clean checkout at the exact tag; never vendor code from a branch or
a developer machine.

```bash
# IronRDP (illustrative; use the pinned toolchain from the inventory)
git checkout <commit>
npm ci
wasm-pack build --target web
git diff --exit-code -- Cargo.lock   # an unlocked resolution must not ship
sha256sum dist/*                     # record artifact SHA-256 in the inventory

# noVNC
git checkout <commit>
npm ci
# vendor the unmodified tree under app/static/vendor/novnc/ and keep LICENSE
```

Rules:

- Replace the transitional stub under `app/static/js/remote/ironrdp-pkg/`
  only with the built `dist/`; update the manifest `status` from `stub`.
- Serve every asset same-origin. No runtime fetch from a CDN.
- Record the **artifact SHA-256** next to the commit SHA in the inventory.
- Patches, if unavoidable, live under `docs/upstream/patches/<package>-<pin>/`
  and are applied by the build script; never edit the vendored tree.
- Build the SBOM and license report from the same artifact that will deploy.

### 6. Test

Run the focused suites, then the full suite on both databases, then the static
viewer checks.

```bash
python -m pytest tests/test_remote_pipeline.py tests/test_remote_rdp.py \
  tests/test_remote_vnc.py tests/test_remote_gateway.py -v
python -m pytest -q

# PostgreSQL parity: loopback database named *_test or *_parity
NEXUS_TEST_DATABASE_URL='postgresql+psycopg://nexus:...@127.0.0.1:5432/nexus_parity' \
  python -m pytest -q

node --check app/static/js/remote/ironrdp-viewer.js
node --check app/static/js/remote/novnc-viewer.js
git diff --check
```

The update is not ready if any of the following fails: pin/inventory agreement,
SBOM/license jobs, the full SQLite suite, PG parity, CSP assertions, or the
viewer syntax checks. Attach the exact commands and summary lines to the pull
request.

### 7. Report

The pull request body is the update report. It must contain:

- old pin -> new pin, package and upstream release notes link;
- tag object and commit SHA, plus artifact SHA-256;
- compatibility findings and any accepted gap;
- SBOM and license-scan links;
- test evidence: focused suites, full SQLite suite, PG parity, viewer syntax;
- credential impact (none, or the exact migration step);
- **rollback pin**: the previous tag, commit, artifact digest and image digest.

A reviewer must be able to revert the change from the report alone.

### 8. Review and human approval

Code review covers the pin diff, build script, vendored artifact and inventory.
Security review is required when the update touches authentication, transport,
TLS, CSP or credential handling. The reviewer confirms that no auto-merge or
auto-deploy path was added and that the Guacamole redirect is untouched.

**Approval gate 1 - update approved:** reviewer plus security (when required)
sign off the report. Only then may the branch be deployed to staging.

### 9. Staging

Deploy the reviewed artifact to staging following
[`remote-providers-staging.md`](remote-providers-staging.md). Staging uses the
same image digest that is proposed for production and the same flag
(`NEXUS_NATIVE_REMOTE_ENABLED`), credentials and egress allowlist shape.

**Approval gate 2 - staging sign-off:** QA, security and the service owner
record pass/fail for every row of the staging validation matrix. A skipped row
is a failed row. No staging sign-off, no promotion.

### 10. Promote

Promote the exact artifact that passed staging; do not rebuild during
promotion. Pin the image by digest, not by a mutable tag. Roll the flag out in
stages (internal users -> one group -> pilot devices -> all enabled devices)
and watch the same signals as staging.

**Approval gate 3 - production promotion:** release owner and on-call approve
the rollout window and the rollback digest. The pipeline still performs no
automatic deployment; a human applies the approved digest.

### 11. Verify

After promotion:

- `GET /healthz` and `GET /readyz` are healthy on both workers;
- a real device connect/disconnect produces `remote.connect` and
  `remote.disconnect` audit rows;
- CSP headers are unchanged (`default-src 'self'`, `connect-src 'self'`,
  `'wasm-unsafe-eval'` only where expected, no `unsafe-inline`/`unsafe-eval`);
- the browser network panel shows no credential material and the WebSocket is
  same-origin `wss://`;
- the Guacamole redirect still opens the configured gateway for devices that
  have not moved to the native viewer;
- error rate, handshake failures (4403/4404/1011) and latency stay within the
  staging baseline.

If verification fails, roll back immediately; do not debug forward in
production.

### 12. Rollback

1. **Flag off first:** set `NEXUS_NATIVE_REMOTE_ENABLED=0` (or remove it) and
   recreate the `nexus` container so the process environment changes. Existing
   WebSocket connections close; new workspace pages render no native viewer.
   Guacamole remains the fallback path and is unchanged. The flag gates
   rendering, not authorization: to actually block a user or host, revoke
   sessions/disable the accounts and remove the destination from
   `NEXUS_EGRESS_ALLOWLIST`.
2. **Previous image:** redeploy the previous approved image digest recorded in
   the update report. Never rebuild an old source tree under time pressure.
3. **Credentials:** leave the credential stores in place unless the rollback is
   credential-related. A flag-off deployment does not authorise access and
   consumes no credential; the provider still reads and validates the store on
   any handshake, and the NLA/RFB bridge that would use it is not wired.
4. **Schema:** provider-only updates ship no migration. If the update did
   include a schema change, follow the Alembic upgrade gate in
   `docs/RELEASE-NOTES.md`; do not downgrade a production schema without a
   tested restore.
5. **Verify:** health, Guacamole redirect, audit rows and sign-in still work.
6. **Record:** open an incident note with the failing gate, the digest rolled
   back to and the next review date.

## Approval gates at a glance

| Gate | When | Approvers | Evidence required |
| --- | --- | --- | --- |
| 1. Update approved | Before staging | Reviewer + security when applicable | PR report, test evidence, pins/hashes |
| 2. Staging sign-off | After staging validation | QA + security + service owner | Completed staging matrix |
| 3. Production promotion | Before rollout | Release owner + on-call | Staging sign-off, rollout and rollback digests |
| 4. Post-deploy verification | After rollout | On-call | Health, audit, CSP and Guacamole checks |

No gate may be satisfied by an automated job alone. A human approval comment
in the change ticket is the record.

## Credential wiring (release gate)

`NEXUS_RDP_CREDENTIALS` and `NEXUS_VNC_CREDENTIALS` are JSON objects keyed by
device id, supplied through the process environment. Wire them into the
`nexus` service, for example in `compose.yaml` or a deployment override:

```yaml
services:
  nexus:
    environment:
      NEXUS_NATIVE_REMOTE_ENABLED: ${NEXUS_NATIVE_REMOTE_ENABLED:-0}
      NEXUS_RDP_CREDENTIALS: ${NEXUS_RDP_CREDENTIALS:-}
      NEXUS_VNC_CREDENTIALS: ${NEXUS_VNC_CREDENTIALS:-}
```

Add the matching values to the host `.env` (mode 0600, never committed) and
document them in the secret inventory. Each entry needs a `host` pin matching
the saved device host; an optional `address` pin must match the dialed
literal. A mismatched or missing pin fails closed as
`provider_misconfigured` before any dial. RDP has a migration-only
`NEXUS_RDP_ALLOW_UNPINNED=1` escape hatch; VNC has none.

**Hard release gate:** do not set `NEXUS_NATIVE_REMOTE_ENABLED=1` in
production until both stores are provisioned, validated in staging and
approved. Enabling the flag without credentials leaves RDP/VNC connections
failing closed, which is safe but not a working rollout.

## Gateway operational prerequisites

### TLS proxy: forward the public Host header and `X-Forwarded-Proto`

The gateway compares the browser `Origin` with `request.host_url`. The TLS
proxy must therefore:

- forward the public **Host header** unchanged;
- send `X-Forwarded-Proto: https` (ProxyFix runs with `x_proto=1`, and
  `NEXUS_TRUSTED_PROXY_HOPS` must match the number of proxies);
- pass the WebSocket upgrade headers (`Upgrade: websocket`,
  `Connection: Upgrade`) and keep the connection open for the session.

Symptom of a missing header: every WebSocket handshake closes **4403**, even
for an authorised user. Check the proxy access log for the upstream request
scheme and host before changing application code.

### `SOCK_SERVER_OPTIONS` tuning

Flask-Sock options are set in `app/main.py`:

| Option | Default | Meaning | Tuning guidance |
| --- | --- | --- | --- |
| `max_message_size` | `1048576` (1 MiB) | Largest single inbound message | Raise only after measuring real RDP/VNC frames; every connection can hold this much. Never disable the cap. |
| `ping_interval` | `25` seconds | Protocol ping for dead peers and idle NAT mappings | Keep below the proxy/load-balancer idle timeout. Lower for faster dead-peer detection; raise to cut keepalive traffic. |
| `receive_bytes` | `65536` (64 KiB) | Socket read chunk | Larger chunks reduce syscalls on high-throughput sessions; smaller chunks bound per-read latency. |

Changing these requires a container recreate. Record the deployed values in
the staging report so production matches what was validated.

### Live-session revocation (residual risk)

Session revocation is checked at handshake time. Revoking a session (logout,
`POST /api/auth/revoke-sessions`, password change, disable) stops the **next**
connection, but a WebSocket that is already streaming keeps proxying bytes
until one side closes. There is deliberately no re-check timer in the proxy
loop (Task 4 F5).

Operational mitigations, in order:

1. Disable the account and revoke sessions; the user cannot reconnect.
2. Set `NEXUS_NATIVE_REMOTE_ENABLED=0` and recreate `nexus` to drop all native
   streams at once (Guacamole remains available).
3. Apply a network ACL or terminate the target-side session.
4. Accept the residual for ordinary logout, and record it in the incident or
   change note.

Do not add an ad-hoc timer to the proxy loop without a review of its cost on
every connection.

## Task 6 viewer notes

- **N1 - no real decode until the bundle is vendored.** The committed viewer
  is a transport/UI shell: it opens the gateway socket, forwards input and
  resize frames and can probe the same-origin stub. It does not decode RDP or
  render a remote desktop until the built IronRDP bundle replaces the stub.
  Staging therefore validates handshake, authZ, audit, CSP and byte flow, not
  pixel output.
- **N2 - browser proof is header and static conformance.** The automated suite
  asserts CSP tokens and source conformance; no graphical browser runs in CI.
  After a bundle bump, a human must repeat the DevTools pass (no CSP
  violations, same-origin `wss://`, no credential material) in the supported
  browsers before promotion.

## Emergency security update

A security advisory may compress the schedule, not the gates:

1. Set the flag off first if the vulnerability is exploitable in the current
   deployment; the Guacamole path keeps working.
2. Build from the fixed tag, run the focused and full suites and PG parity.
3. Obtain reviewer and security approval in the incident channel; record it in
   the ticket.
4. Stage the minimum validation matrix (CSP, handshake, authZ, audit,
   credentials, connect/disconnect) and promote the same digest.
5. Verify and keep the flag off until the normal rollout can resume if the
   fix is not yet proven.

Never hot-patch a vendored tree or deploy an unreviewed artifact.

## References

- [`docs/upstream/remote-providers-inventory.md`](../upstream/remote-providers-inventory.md)
- [`docs/runbooks/remote-providers-staging.md`](remote-providers-staging.md)
- [`docs/assessments/2026-11-28-ironrdp-feasibility.md`](../assessments/2026-11-28-ironrdp-feasibility.md)
- [`docs/assessments/2026-11-28-novnc-feasibility.md`](../assessments/2026-11-28-novnc-feasibility.md)
- [`docs/secrets.md`](../secrets.md)
- [`docs/RELEASE-NOTES.md`](../RELEASE-NOTES.md)
