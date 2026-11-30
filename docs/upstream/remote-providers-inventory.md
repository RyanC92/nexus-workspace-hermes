# Remote providers upstream inventory

Status: authoritative pin record for the native RDP/VNC viewers.
Verified: 2026-11-28 (tag-to-commit re-checked with `git ls-remote --tags`).
Machine-readable companion: `docs/upstream/remote-providers.lock.json`,
which Renovate watches and `tests/test_remote_pipeline.py` validates against
`IRONRDP_PIN` / `NOVNC_PIN` in `app/main.py`.

Nothing here is fetched at runtime. Both bundles are built from the exact
tag, verified against the commit below, and vendored same-origin.

## Pinned inputs

| package | pinned version | hash (commit SHA / artifact SHA-256) | license | patch-isolation note |
| --- | --- | --- | --- | --- |
| `ironrdp` | `ironrdp-v0.17.0` | `11a0810cfbbabd8b8023875a05e3041216d4b01b` | Apache-2.0 (upstream declares `MIT OR Apache-2.0`; NEXUS consumes under Apache-2.0) | No patches. Build from the pin, vendor `dist/` under `app/static/vendor/ironrdp/`; the transitional stub lives at `app/static/js/remote/ironrdp-pkg/ironrdp-v0.17.0/`. A future patch lives in `docs/upstream/patches/ironrdp-v0.17.0/`, is applied by the build script, and is never an edit of the vendored tree; this row stays the pointer. |
| `novnc` | `v1.7.0` | `63107bd06d9e1f6136ff21aeda8cd62cbf0d433e` | MPL-2.0 | No patches. Vendor the unmodified tree under `app/static/vendor/novnc/`; never minify or transpile `core/` (MPL-2.0 §3.1) and ship the upstream LICENSE. A future patch lives in `docs/upstream/patches/novnc-v1.7.0/` with a pointer in this row. |

Tag resolution (annotated tags resolved to the peeled commit):

- `ironrdp-v0.17.0` → tag object `02b0b9ca9e4e9f77a9562dab003626f8006e30f5` → commit `11a0810cfbbabd8b8023875a05e3041216d4b01b`.
- `v1.7.0` → tag object `9e7def8703ac3234c4bae0cd08663f5dd526ee22` → commit `63107bd06d9e1f6136ff21aeda8cd62cbf0d433e`.

Source archives fetched from codeload on 2026-11-28 (the commit SHA remains
the authoritative identity; the tarball hash is a convenience check):

- IronRDP: `733bc2c61d13f63d7f4103baa2458d8185c0d54d98a72ea7d2098f92f0f47b57`.
- noVNC: `06dac239be3973ed79a00e357a68aab996e6ed2fd496ee2cc6e6a34020344ac9`.

## Toolchain pins

The upstream Rust tag pins Rust and `Cargo.lock` but not Node/npm or the
`wasm-pack` CLI. Those are pinned separately here (Task 1/6 lesson):

| tool | pinned value | provenance |
| --- | --- | --- |
| Rust | `1.89.0` | `rust-toolchain.toml` at `ironrdp-v0.17.0` |
| wasm target | `wasm32-unknown-unknown` | `crates/ironrdp-web/rust-toolchain.toml` at the pin |
| wasm-pack | `0.13.1` | `xtask/src/bin_version.rs` at the pin (`WASM_PACK`) |
| Node.js | `26.13.0` | NEXUS build environment; pass to `actions/setup-node` |
| npm | `11.20.0` | ships with Node 26.13.0; use `npm ci` |
| wasm-bindgen | resolved by wasm-pack 0.13.1 from the committed `Cargo.lock` | do not install a floating CLI |

Committed JavaScript lockfiles at the pin, verified by SHA-256:

- `web-client/iron-remote-desktop/package-lock.json`: `1bde8e4e81a1fdc5c3b0f242876c25b95429c9348056999b8f7296e40f4b8d84`.
- `web-client/iron-remote-desktop-rdp/package-lock.json`: `299b8ed46c3323f356924aa7fb1c6d068110a4087afeda69c03c4901259d2088`.
- `web-client/iron-svelte-client/package-lock.json`: `a8bad0b2554823e566d83c69e4cbdb79be37dfc8bae7323cbbd5c17b45a3abed`.

Build rules:

1. Use `npm ci` in each of the three web-client packages. `xtask web install`
   itself runs `npm install`, which re-resolves `^` ranges, so it is only for
   a throwaway upstream checkout, never the NEXUS artifact build.
2. `xtask web build` runs `wasm-pack build --target web`; it does **not**
   pass `--locked`. The `--locked` in `xtask wasm check` belongs to its
   `cargo rustc` command, not the web build. After building, assert
   `git diff --exit-code -- Cargo.lock` (or run `cargo metadata --locked`
   first) so an unlocked resolution cannot slip into the vendored artifact.
3. Record the built artifact SHA-256 here before replacing the stub. The pin
   in `app/main.py` and the host-page `data-ironrdp-pin`/`data-novnc-pin`
   attributes are a single source: the viewers read the rendered attribute
   rather than keeping a second hard-coded copy.

## Monitoring (monitor only)

- `.github/dependabot.yml` watches pip, GitHub Actions and the Dockerfile.
  It opens pull requests only; it has no auto-merge and no auto-deploy.
- `renovate.json` watches the same ecosystems plus custom regex managers
  for `Devolutions/IronRDP` and `novnc/noVNC` in the lock manifest.
  `automerge` is false globally; every bump is a reviewed change.
- No Codex agents, no auto-merge, no auto-deploy anywhere in the pipeline.

## Release gates and runbooks

- **Hard release gate:** do not set `NEXUS_NATIVE_REMOTE_ENABLED=1` until
  `NEXUS_RDP_CREDENTIALS` / `NEXUS_VNC_CREDENTIALS` are provisioned, staging
  passes and a human approves promotion. The full workflow is in
  [`docs/runbooks/remote-providers-update.md`](../runbooks/remote-providers-update.md)
  and
  [`docs/runbooks/remote-providers-staging.md`](../runbooks/remote-providers-staging.md).
  Neither runbook allows auto-merge or auto-deploy.
- **Migration gate:** Guacamole redirect remains until explicit migration decision.
  The redirect stays in place and is tested in every staging run; removing it
  requires a separate written decision after the native viewers have been
  validated in production.
- `NEXUS_RDP_CREDENTIALS` must be provisioned before the RDP flag is enabled
  (Task 5 gate; Task 9 owns the runbook entry).
- `NEXUS_VNC_CREDENTIALS` likewise, and password-protected VNC is not
  supported by the byte-proxy slice: the RFB password cannot be injected
  yet (Task 7 finding 7). Record alongside the RDP credential gate and do
  not enable VNC against a password-protected server until the handshake
  task lands.

## CSP note: `'self'` and ws/wss

CSP3 same-origin matching is scheme-sensitive: a `ws:`/`wss:` URL's origin
differs from the document's `http:`/`https:` origin, and MDN's `connect-src`
page notes that `'self'` does not resolve to websocket schemes in all
browsers. The deployed gateway is same-origin, so test the actual browser
matrix. If an engine refuses it, add the narrowest literal: the deployment's
exact `wss://<host>` origin (or `ws://127.0.0.1:8080` for local development
only). Never widen to bare `ws:`/`wss:`, and never add `'unsafe-inline'` or
`'unsafe-eval'`.

## Patch policy

No upstream files are patched today. If a security fix cannot wait for a
re-pin, the patch is a reviewed file under `docs/upstream/patches/<package>-<pin>/`,
applied by the build script after the clean checkout, with its origin issue
and the exact pin recorded in this file. Patches never live inside the
upstream or vendored directories, so a bundle bump is a clean replace.

## Devolutions Gateway viewer (P2, optional)

Vendored under `app/static/ironrdp/` (option (b) transport). Source:
Devolutions/IronRDP npm packages, consumed under MIT OR Apache-2.0.

| package | pinned version | license | note |
| --- | --- | --- | --- |
| `@devolutions/iron-remote-desktop` | 0.12.0 | MIT OR Apache-2.0 | viewer shell; keep notices |
| `@devolutions/iron-remote-desktop-rdp` | 0.8.0 | MIT OR Apache-2.0 | RDP WASM backend |
| Devolutions Gateway | v2026.3.3 (image) | Apache-2.0 | WebSocket transport; provisioner keys |

The Gateway is opt-in via `NEXUS_RDP_PROVIDER=ironrdp` and the compose
`gateway` service. Guacamole remains the default. The in-page mount is
wired in `app/static/app.js` (`openIronRdp`); full verification requires a
live Gateway and browser.
