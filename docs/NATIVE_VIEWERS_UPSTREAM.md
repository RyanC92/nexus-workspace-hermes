# NEXUS — Native remote viewers and upstream lifecycle

**Status:** Approved architectural direction; implementation pending  
**Applies to:** Native browser-based RDP and VNC integrations  
**Primary upstreams:**
- IronRDP: https://github.com/Devolutions/IronRDP
- noVNC: https://github.com/novnc/noVNC

This document defines how NEXUS adopts and maintains these external projects. It is an implementation plan, not a claim that either integration or its update pipeline is already operational.

## 1. Decision and intended user experience

NEXUS will add **IronRDP + WebAssembly (WASM)** as its native browser-based RDP viewer and **noVNC** as its native browser-based VNC viewer.

“Native” means the viewer is integrated into the authenticated NEXUS workspace and presented as a first-party NEXUS connection experience. It does not mean that the RDP or VNC protocol is implemented by NEXUS itself, nor that browser code may connect directly to raw RDP/VNC TCP services.

Users should be able to open supported sessions inside the NEXUS interface without installing a desktop client, browser extension, or navigating to a separate third-party management portal.

NEXUS remains authoritative for:
- User identity, MFA, and future OIDC/SSO.
- Server-side role and device authorization.
- Connection definitions and allowed target selection.
- Session creation, expiry, termination, and audit events.
- Issuing or brokering narrowly scoped, short-lived session access.

The browser must never receive NEXUS service credentials, gateway administrator credentials, reusable target credentials, or unrestricted target/network access.

## 2. Integration responsibilities

### IronRDP + WASM — RDP

Use the maintained IronRDP project and verify the current state of its browser/WASM support before selecting a package, API, or embedding model.

Upstream: https://github.com/Devolutions/IronRDP

Implementation requirements:
- Evaluate upstream-supported WASM crates/packages and browser-facing components. Do not assume a particular package name, API stability, or feature set without checking the current upstream documentation and release state.
- Render the RDP viewer inside the NEXUS workspace as a first-party connection view.
- Use a controlled transport/gateway appropriate to the browser implementation. Browsers cannot open arbitrary raw RDP TCP sockets; use an authenticated WebSocket or other upstream-supported browser transport where required.
- NEXUS must authorize the user and target before any remote connection is established.
- Keep credentials and privileged connection parameters server-side wherever the protocol and chosen implementation permit.
- Record and clearly document feature support and gaps, including NLA/CredSSP, keyboard/mouse, clipboard, dynamic resizing, audio, file/drive redirection, reconnect, and browser compatibility. Do not advertise a feature until tested end-to-end.
- Pin the exact upstream package/crate versions and record the source revision used to produce shipped WASM assets.

### noVNC — VNC

Use the upstream noVNC client as the native browser VNC viewer.

Upstream: https://github.com/novnc/noVNC

Implementation requirements:
- Embed the noVNC client in the NEXUS workspace as a first-party connection view.
- Connect through a controlled WebSocket-to-VNC gateway/proxy. Do not expose raw VNC ports to the public internet or let the browser choose arbitrary target hosts.
- NEXUS must authorize the user, device, and session before opening the WebSocket path.
- Keep gateway and VNC credentials out of browser-visible configuration and responses.
- Validate keyboard/mouse, clipboard, scaling/resizing, reconnect, authentication behavior, and supported browser combinations against the actual VNC servers in scope.
- Pin the exact upstream package/source revision and record how the client assets are built and served.

## 3. Provider architecture and coexistence

Implement both viewers as modular protocol providers behind a stable NEXUS connection-provider boundary. Keep protocol-specific viewer code, transport adapters, and configuration isolated from core authentication, authorization, inventory, and session lifecycle logic.

The common provider contract should cover (as appropriate to each protocol):
- Provider identity and supported capabilities.
- Server-authorized session preparation.
- A short-lived, user/session-bound browser launch configuration.
- Transport establishment and close/revoke handling.
- Normalized connection state and user-safe errors.
- Audit events and capability reporting.

Avoid coupling NEXUS business logic to internal upstream APIs. Prefer supported upstream packages and extension points. Any unavoidable local patch must be isolated, documented, version-scoped, and covered by tests.

### Existing Guacamole path

The repository currently documents a server-side Guacamole launch gate for RDP and VNC (`docs/GUACAMOLE_NATIVE.md`, `docs/VNC_VIA_GUACAMOLE.md`). Preserve this working path during implementation. It can remain a fallback and migration path until the native viewers have passed feature, security, and operational acceptance tests.

Do not remove Guacamole, its launch gate, mappings, tests, or documentation as part of introducing the new viewers. Do not claim that the existing Guacamole redirect is a native in-page viewer: the current documented implementation redirects to Guacamole, and a full NEXUS-proxied WebSocket tunnel is separately identified as pending.

The migration decision for each protocol must be explicit. A native viewer may become the preferred launch path only after its acceptance criteria are satisfied; fallback behavior must remain documented and tested.

### Future protocol compatibility

Keep the provider boundary compatible with the planned Moonlight/Sunshine streaming provider and existing SSH/RustDesk work. Do not force video-streaming protocols into the RDP/VNC viewer abstraction. Share identity, authorization, inventory, and session lifecycle where appropriate, while allowing protocol-specific transport and capability models.

## 4. External dependency inventory and source-of-truth

Maintain a machine-readable dependency inventory for both upstream projects. At minimum record:
- Project and canonical upstream repository URL.
- Consumed artifact/package/crate and exact pinned version.
- Upstream release tag and immutable commit/revision where available.
- License and the date/source of license verification.
- Local adapter version and any local patches.
- Build instructions and generated asset provenance.
- Last reviewed release and last successful integration-test run.
- Known compatibility constraints and deferred features.
- Relevant security advisories and remediation status.

Use lockfiles and exact versions/immutable references for reproducible builds. Do not consume a moving branch or automatically ship “latest” in production. Keep generated WASM/browser assets reproducible from pinned source and toolchains.

Before implementation, verify current upstream maintenance activity, release status, package/API stability, supported browsers, licensing, security reporting channels, and redistribution obligations. Record findings in the inventory; do not infer these from repository names or old notes.

## 5. Upstream update and security-maintenance pipeline

**This pipeline is part of the feature's definition of done.** IronRDP and noVNC are external projects and will evolve independently. NEXUS must have a repeatable, reviewable process for bringing in security fixes, dependency updates, and future upstream functionality.

### 5.1 Monitoring and detection

Configure automated monitoring for:
- New upstream releases and relevant release notes.
- Security advisories/CVEs affecting the upstream projects or their transitive dependencies.
- Vulnerabilities reported by dependency scanners.
- Material upstream changes to public APIs, WASM build tooling, browser transport, protocol behavior, and supported runtimes.

Use maintained tools such as Dependabot or Renovate for package manifests/lockfiles and a scheduled GitHub Actions workflow or equivalent for release/advisory checks where automated dependency PRs do not cover the source. Prefer official GitHub release/advisory metadata and the upstream security policy.

The scheduled check should run at least daily, subject to GitHub/API rate limits. It should create or update a dependency-update issue/PR or otherwise produce a visible actionable alert; it must not silently change the production dependency version.

### 5.2 Update pull request workflow

For each actionable update:

1. Identify and classify the change: security patch, patch/minor release, major release, transitive dependency update, or upstream API/toolchain change.
2. Capture the upstream release notes, advisory/CVE references, affected versions, fixed versions, and relevant commit/tag.
3. Create an isolated branch and a reviewable pull request.
4. Update pinned dependency declarations and lockfiles; update the recorded upstream revision.
5. Rebuild WASM and browser assets from the pinned source/toolchain when required. Do not hand-edit generated artifacts as a substitute for a reproducible build.
6. Adapt only the NEXUS-specific provider/transport layer needed for compatibility. Keep local changes separate from upstream source whenever possible.
7. Run dependency/license/security scans and the full relevant regression suite.
8. Produce a concise PR report listing upstream changes, security impact, code/API changes, test results, limitations, and rollback considerations.
9. Require human review and approval before merge.
10. Deploy the candidate to staging and run protocol-level smoke/acceptance tests against controlled test endpoints.
11. Promote through the repository's normal reviewed release process. Verify production health and retain the previous known-good artifact for rollback.

Do not automatically merge or deploy upstream changes directly to production. Automated PR creation is encouraged; automatic production adoption is not.

### 5.3 Security update prioritization

Triage security updates promptly based on severity, exploitability, exposure, affected versions, and whether the vulnerable code path is enabled. Initial operational targets:
- Critical: immediate triage and mitigation; target a patched or mitigated release within 24–48 hours when a fix is available.
- High: prioritized review; target remediation within 7 days when a fix is available.
- Medium/low and routine updates: handle in the normal maintenance cycle based on risk.

These are targets, not guarantees. Record exceptions, compensating controls, owner, and planned remediation. Do not bypass essential testing or review simply because an update is security-related; use an expedited test/review path.

### 5.4 Local patches and upstream divergence

Avoid long-lived forks unless required by a demonstrated technical limitation or upstream project policy.

For any local patch:
- Document the reason, owner, upstream base revision, and affected behavior.
- Keep it as a separate patch or isolated adapter change where practical.
- Test patch applicability against the next candidate upstream revision.
- Flag patch conflicts as a blocking manual review item.
- Check periodically whether the behavior has been fixed or accepted upstream.
- Remove obsolete patches promptly.

Never silently overwrite local changes during an upstream sync.

## 6. CI, security, and regression gates

Add provider-specific checks to the existing GitHub Actions CI in addition to current Python, Docker, SAST, dependency-audit, and container checks.

Required gates as applicable:
- Reproducible frontend/WASM build from pinned dependencies and toolchain.
- Lockfile consistency and dependency vulnerability scanning.
- License and notice-file checks for redistributed upstream code/assets.
- Secret scanning and container/image scanning.
- SBOM generation that includes the browser/WASM dependencies and relevant build provenance.
- Unit tests for provider adapters, session authorization, expiry, close/revoke, and error handling.
- Integration tests for browser transport/gateway authorization and origin checks.
- Protocol-level tests against isolated disposable RDP and VNC endpoints.
- Browser E2E tests for session launch, rendering, input, resize, clipboard where supported, and close.
- Regression tests for existing Guacamole launch/fallback behavior.
- Multi-user isolation and unauthorized-target tests.

A successful compilation or dependency scan alone is not proof of working remote desktop functionality. Tests must distinguish mocked transport tests from real protocol integration tests.

Every proposed upstream update must pass all applicable gates before merge. Staging validation and the normal release approval process remain required before production.

## 7. Security invariants

- NEXUS authenticates and authorizes every connection before establishing the protocol transport.
- Every session is bound to the initiating NEXUS user, authorized device, protocol, and expiry.
- WebSocket upgrade requests validate the NEXUS session, session ownership, origin, target binding, and active-session state.
- Use short-lived, single-purpose session tickets; do not place reusable credentials in URLs or browser local storage.
- The browser cannot supply an arbitrary hostname, IP, port, or gateway connection identifier.
- Revalidate and constrain target resolution at connection time to mitigate SSRF and DNS rebinding; enforce configured target allowlists.
- Raw RDP/VNC services and internal gateway administration interfaces remain private; do not publish them directly to the internet.
- Apply transport encryption on external paths; explicitly document trust boundaries on internal paths.
- Enforce session limits, expiry, termination, and audit logging server-side.
- Never log passwords, reusable tokens, session secrets, or sensitive clipboard contents.
- Keep gateway/service credentials server-side and use least-privilege service identities.
- Preserve multi-user isolation and existing NEXUS authorization checks for all launch, reconnect, and close operations.

## 8. Implementation phases and roadmap

### Phase A — Verify upstream feasibility

- [ ] Inspect current IronRDP repository, releases, WASM/browser packages, APIs, build instructions, license, and maintenance/security policy.
- [ ] Confirm the intended IronRDP browser architecture and required WebSocket/transport bridge.
- [ ] Inspect current noVNC release, embedding approach, license, transport expectations, and maintenance/security policy.
- [ ] Record exact upstream references, package choices, feature support, and known gaps in the dependency inventory.
- [ ] Decide whether an upstream fork is truly necessary; default to consuming upstream packages/source without a fork.

### Phase B — Build shared NEXUS integration foundation

- [ ] Define the modular provider contract and capability model.
- [ ] Define secure browser session tickets and WebSocket authorization/origin/target checks.
- [ ] Integrate provider launch and close operations with existing NEXUS authorization, session records, and audit events.
- [ ] Add isolated test endpoints/fixtures and provider-level test harnesses.

### Phase C — Native viewers

- [ ] Implement IronRDP/WASM provider and native in-page RDP viewer.
- [ ] Implement noVNC provider and native in-page VNC viewer.
- [ ] Add normalized session states, reconnect/error handling, responsive layout, and user controls.
- [ ] Document tested feature support and unsupported capabilities for each provider.
- [ ] Keep Guacamole operational as fallback until each native provider is accepted.

### Phase D — Upstream lifecycle automation

- [ ] Add dependency inventory and pinned upstream provenance.
- [ ] Configure release/advisory monitoring and dependency update automation.
- [ ] Add reviewed update PR workflow and reproducible asset builds.
- [ ] Add security, license, SBOM, and provider regression gates to CI.
- [ ] Add staging validation, promotion, rollback, and maintenance runbooks.
- [ ] Exercise the workflow with a harmless test update and document evidence that it works.

## 9. Definition of done

This direction is implemented only when all applicable items below are evidenced:

- IronRDP/WASM and noVNC are available as native in-page connection types in NEXUS.
- NEXUS authentication, MFA, permissions, target allowlists, and session ownership are enforced before transport establishment.
- Both providers work within the documented Docker deployment and reverse-proxy topology.
- Raw RDP/VNC services and gateway administration interfaces are not publicly exposed.
- Protocol capabilities are tested against controlled endpoints and documented accurately.
- Existing Guacamole RDP/VNC launch and fallback behavior remains intact until a deliberate, validated migration.
- Dependency versions, upstream revisions, licenses, patches, and build provenance are recorded.
- Automated upstream release/security monitoring produces actionable update PRs or alerts.
- Update PRs rebuild assets reproducibly and run security, licensing, and regression gates.
- Staging validation, human approval, normal release promotion, and rollback are documented and exercised.
- The maintenance procedure is understandable and repeatable by a future maintainer without relying on undocumented knowledge.
