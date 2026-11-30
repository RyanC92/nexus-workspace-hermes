# IronRDP feasibility assessment — 2026-11-28

> Task 1 of native-rdp-vnc plan. Scope: public repo metadata, registry metadata,
> license text and read-only source inspection at the pinned tag. No vendored
> code, no patches. **No protocol tests possible yet**: there is no provider,
> gateway, or WASM bundle in this repo to test against (those arrive in
> Tasks 3-4), so this task ships a report, not green protocol tests.
>
> `IRONRDP_PIN = "ironrdp-v0.17.0"`
>
> `IRONRDP_GO_NOGO = "go"`

## WASM build

IronRDP is a Rust workspace whose core is `no_std`-compatible and performs no I/O
— applications supply the transport and runtime (ARCHITECTURE.md). The web
client lives in `web-client/iron-remote-desktop-rdp` and compiles the Rust session
stack to WebAssembly. The build path at the pinned tag is:

1. `cargo xtask web build` → `wasm-pack build --target web` against
   `crates/ironrdp-web`, with `rust-toolchain.toml` pinning Rust **1.89.0**
   and `crates/ironrdp-web/rust-toolchain.toml` adding the
   `wasm32-unknown-unknown` target. The web build itself does **not** pass
   `--locked`: `wasm-pack build` (CLI pinned to 0.13.1 in
   `xtask/src/bin_version.rs`) invokes cargo without it, and the `--locked`
   in this repo belongs to `xtask wasm check` (`cargo rustc --locked`).
   After `xtask web build`, assert `git diff --exit-code -- Cargo.lock`
   (or run `cargo metadata --locked` first) so the committed lock is what
   was actually built. Task 8 records this build rule in the upstream
   inventory.
2. `xtask` rewrites the wasm-bindgen glue to
   `import wasmUrl from './ironrdp_web_bg.wasm?url'` (replacing
   `new URL(..., import.meta.url)`, which Vite mishandles).
3. The TS/Svelte layers build with Vite: `iron-remote-desktop` (the
   protocol-agnostic web component, Svelte 5.20, `compilerOptions:
   { customElement: true }`) and `iron-remote-desktop-rdp` (the RDP backend).

**Distribution channel (corrected).** The upstream README at the pinned tag
tells Devolutions members to install from **JFrog Artifactory** and everyone
else to `npm install` **targeting a local `dist/` folder** — it does not
promise a public artifact. The scoped packages do exist on the public npm
registry (jsDelivr mirrors npm, so they are technically CDN-reachable), but
their version line is **decoupled from the Rust tags**: at 2026-11-27,
`@devolutions/iron-remote-desktop-rdp` latest is **0.8.0 (published
2026-11-23)** and `@devolutions/iron-remote-desktop` latest is **0.12.0
(2026-11-23)**, distributed from separate `npm-iron-remote-desktop-v*` git
tags (e.g. `npm-iron-remote-desktop-v0.12.0`), while the in-repo packages are
`"private": true` at version `0.0.0`. Both npm versions postdate the pinned
Rust tag (2026-07-10), so installing from npm vendors post-0.17 master code,
not `ironrdp-v0.17.0`. Under `script-src 'self'` a CDN is unusable anyway.

**NEXUS path:** build the web client from the pinned tag, then vendor the
resulting `dist/` into `app/static/vendor/ironrdp/` and serve it same-origin.
Never fetch from npm/jsDelivr at runtime.

**Toolchain pinning caveat.** The Rust tag pins Rust (1.89.0) and `Cargo.lock`,
and it *does* carry a `package-lock.json` in each web-client package, but it
does **not** pin the Node/npm version (no `engines`, no `.nvmrc`) and does not
pin the `wasm-pack` CLI version. Task 8 must therefore record, next to the tag
SHA: Node/npm major, `wasm-pack` version, and the SHA-256 of the three
`package-lock.json` files; the build must use `npm ci` (not `npm install`,
which re-resolves `^` ranges in devDependencies) so the JS toolchain is pinned
separately from the Rust tag.

The canonical client is the same one the upstream README lists as powering
[Devolutions Gateway](https://github.com/Devolutions/devolutions-gateway),
[Cloudflare Access](https://blog.cloudflare.com/browser-based-rdp/) and
[Teleport](https://goteleport.com/) browser RDP, plus downstream forks
(electrum `ironrdp-wasm`, tabby-rdp). Those are upstream self-descriptions,
not independently audited here.

Build implications for NEXUS (Task 3-4 consumers):

- The WASM bundle must be built once from the pinned source (Rust toolchain +
  wasm target), vendored as a build artifact, and served as a same-origin static
  bundle under `app/static` — no CDN, per self-only CSP.
- The build container needs Rust 1.89.0 + `wasm32-unknown-unknown` +
  `wasm-pack`, separate from the `postgres:17-alpine` prod image
  (build-time only).
- Third-party WASM rebuilds (electrum, tabby) prove the build path is
  reproducible outside Devolutions, but NEXUS must build from upstream
  `Devolutions/IronRDP` at the pinned tag, not from a fork, to keep the
  license/provenance story clean.

## Browser matrix

IronRDP's web client targets evergreen browsers with WebAssembly + WebSocket
support — the same baseline Cloudflare Access and Devolutions Gateway rely on
in production. **This table is qualitative**: upstream publishes no browser
compatibility matrix and no cross-browser CI run was found, so Task 6 must
smoke-test all three rows against the vendored bundle (unchecked claims are
marked).

| Browser | Status | Notes |
|---|---|---|
| Chrome / Edge (Chromium) | Supported | Primary target; RFX/H.264 decode paths exercised here |
| Firefox | Supported | WASM + WSS fine; codec perf lower than Chromium (unchecked) |
| Safari | Supported with caveats | WASM OK; audio/camera edge cases historically lag (unchecked) |

Known upstream caveats relevant to NEXUS:

- Remote cursor shapes: [Devolutions/IronRDP#1900](https://github.com/Devolutions/IronRDP/issues/1900)
  (issue, opened 2026-09-04, closed 2026-09-08), fixed by
  [Devolutions/IronRDP#1910](https://github.com/Devolutions/IronRDP/pull/1910)
  (PR, merged 2026-09-08).
- Pointer cache: [Devolutions/IronRDP#2291](https://github.com/Devolutions/IronRDP/pull/2291)
  (PR, merged 2026-10-28).
- Session-replay web component: [Devolutions/IronRDP#1216](https://github.com/Devolutions/IronRDP/pull/1216)
  (PR, opened 2026-04-13, merged 2026-11-20).
- Feature envelope: [Devolutions/IronRDP discussion #712](https://github.com/Devolutions/IronRDP/discussions/712)
  (open discussion, opened 2025-03-23) — the web client is best for low-fps,
  low-bandwidth traditional desktop use, not a high-frame-rate / gaming
  replacement. This is community guidance, not a support statement.

Firewalls that block WebSockets break it entirely (no long-poll fallback);
NEXUS self-hosted loopback (`127.0.0.1:8080`) deployments must allow WS on the
same origin.

## Input/clipboard/audio gaps

Upstream feature state (master README §Features, checked 2026-11-27 +
post-0.17 PR activity):

- **Supported in core**: clipboard redirection (CLIPRDR), audio output
  (RDPSND), device/smart-card redirection (RDPDR), dynamic resolution,
  text clipboard two-way sync, NLA via CredSSP (NTLM + Kerberos), TLS 1.2/1.3,
  RD Gateway (MS-TSGU) transport, KDC proxy + RDCleanPath for
  gateway-mediated just-in-time connections.
- **Input**: keyboard/mouse present; touch/pen injection via MS-RDPECI landed
  in [Devolutions/IronRDP#2319](https://github.com/Devolutions/IronRDP/pull/2319)
  (merged 2026-10-30) and
  [Devolutions/IronRDP#2372](https://github.com/Devolutions/IronRDP/pull/2372)
  (merged 2026-11-04); MS-RDPEPNP plug-and-play device redirection landed in
  [Devolutions/IronRDP#2318](https://github.com/Devolutions/IronRDP/pull/2318)
  (merged 2026-10-31).
- **Gaps / watch items**:
  - Audio is **output-only in the web client**. Microphone capture is absent;
    camera input is nascent
    ([Devolutions/IronRDP#2467](https://github.com/Devolutions/IronRDP/pull/2467),
    "feat(web): add H.264 camera frames", merged 2026-11-20). Note that
    [Devolutions/IronRDP#2480](https://github.com/Devolutions/IronRDP/pull/2480)
    (merged 2026-11-20) is `feat(ffi): add native audio playback` — an FFI/native
    binding, **not** a web-client audio path; do not count it as fixing the web gap.
  - Drive redirection (RDPDR file transfer) in the browser goes through the
    gateway bridge, not direct disk access — Task 4 must decide whether to
    expose it at all (least-privilege default: off).
  - xrdp interop: [neutrinolabs/xrdp#3604](https://github.com/neutrinolabs/xrdp/issues/3604)
    (issue, opened 2025-09-01, closed 2025-09-03) is the xrdp-side report that
    ironrdp-client/ironrdp-web cannot connect; the IronRDP-side rendering defect
    is [Devolutions/IronRDP#1251](https://github.com/Devolutions/IronRDP/issues/1251)
    (issue, opened 2026-05-07, closed 2026-10-29), with a residual RDP6 tearing
    report in [Devolutions/IronRDP#2351](https://github.com/Devolutions/IronRDP/issues/2351)
    (issue, opened 2026-11-01, closed 2026-11-01). NEXUS targets Windows hosts
    first; Linux-target testing deferred.
  - Legacy hosts: CredSSP/NLA failure mode against Server 2008 R2
    ([Devolutions/IronRDP#1469](https://github.com/Devolutions/IronRDP/issues/1469),
    issue, opened 2026-07-23, still open) — out of scope for NEXUS (modern
    Windows targets).

None of these gaps blocks a read-mostly + text-clipboard MVP; audio-in and
drive upload stay disabled until Tasks 4–6 harden them.

## License review

IronRDP is dual-licensed **MIT OR Apache-2.0**. Evidence at the pinned tag:
`LICENSE-MIT` + `LICENSE-APACHE` at repo root, and the workspace
`Cargo.toml` sets `license = "MIT OR Apache-2.0"`, which every member crate
inherits (verified for the workspace; crates.io shows `ironrdp` 0.17.0 as
`MIT OR Apache-2.0`). The web-client npm packages carry the same
`MIT OR Apache-2.0` license field (`@devolutions/iron-remote-desktop@0.12.0`).

Compatibility with NEXUS distribution:

- Both MIT and Apache-2.0 are permissive; neither imposes copyleft on NEXUS
  code. Using the prebuilt WASM bundle + npm glue keeps NEXUS a "user" of
  the library, not a derivative of copylefted code (there is none).
- Obligations: preserve upstream copyright/license notices for the IronRDP
  bundle (ship `LICENSE-MIT`/`LICENSE-APACHE` + attribution in
  `app/static/vendor/ironrdp/`; credit Devolutions/IronRDP in docs).
  Apache-2.0 §4a–4d apply only if we modify and redistribute Rust sources —
  the Task 1–8 plan does not.
- No patent concerns beyond normal Apache-2.0 §3 coverage; RDP core protocol
  long out of patent-sensitive territory (community consensus; not legal advice).
- The `.rdp` file parser + typed config store are part of the same
  MIT/Apache-2.0 workspace (`ironrdp-rdpfile`, `ironrdp-propertyset`) — no
  separate license.
- Native-channel helper crates (`ironrdp-rdpdr-native`, `ironrdp-cliprdr-native`,
  `ironrdp-rdpeusb`) are workspace members under the same license; they are not
  part of the WASM/browser bundle NEXUS ships.
- Do NOT pull Devolutions Gateway server code or .NET bindings into NEXUS;
  this assessment covers the Rust core + web-client WASM packages only.

Conclusion: license is **compatible** with NEXUS self-hosted distribution
under either MIT or Apache-2.0 election; elect Apache-2.0 for the vendored
bundle to retain the patent grant.

## CSP/WSS fit

Current strict CSP (`app/main.py` `headers()`, lines 557–560):
`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none';
frame-ancestors 'none'`, plus `X-Frame-Options: DENY`.

### WASM needs `'wasm-unsafe-eval'` (correction)

`script-src 'self'` does **not** permit WebAssembly compilation. Since Chrome
97, Firefox 102 and Safari 15.4, compiling/instantiating a module requires
`'wasm-unsafe-eval'` (or the broader `'unsafe-eval'`) in `script-src`; without
it, `WebAssembly.instantiateStreaming` / `instantiate` throws `CompileError`
and reports a CSP violation
([MDN: script-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)).
wasm-bindgen glue at the pinned tag calls `WebAssembly.instantiateStreaming`
with a fallback, so this applies to every build.

**Task 6 MUST add `'wasm-unsafe-eval'` to `script-src`.** That keyword permits
*only* WebAssembly compilation — it does not permit string→JS evaluation
(`eval`, `new Function`), and it is orthogonal to `'unsafe-inline'`. The XSS
posture is unchanged: an injected string still cannot become JavaScript.
Browsers that predate the keyword ignore it (unknown source expressions are
ignored), so there is no regression there either.

### Runtime `<style>` injection vs `style-src 'self'`

The web component is compiled with `customElement: true` and
`shadow: 'none'`. Svelte 5's runtime style injector (`append_styles`) creates
a `<style>` element and appends it to `document.head` — confirmed by
`document.createElement("style")` inside the published
`@devolutions/iron-remote-desktop@0.12.0` bundle, and by the same code path in
the tag's `iron-remote-desktop` build. Under `style-src 'self'` with no
`'unsafe-inline'`, those injected rules are blocked and the component renders
unstyled.

Two acceptable resolutions, both keeping `'unsafe-inline'` out:

- Build the two library packages with CSS extraction (Svelte
  `compilerOptions.css: 'external'`; Vite lib mode emits a same-origin
  `.css`) and load it with `<link rel="stylesheet" href="/static/vendor/...">`.
  This keeps `style-src 'self'` exactly as-is.
- Otherwise allowlist the emitted style blocks by hash:
  `style-src 'self' 'sha256-<hash>'` per build. Narrow, but must be
  regenerated on every bundle bump.

`style-src 'unsafe-inline'` is a **NO-GO**.

### WASM fetch source: same-origin vs `data:`

`xtask` rewrites the glue to `import wasmUrl from './ironrdp_web_bg.wasm?url'`,
so the normal output fetches a same-origin `.wasm` under `connect-src 'self'`.
However, Vite lib-mode builds can inline the asset as
`data:application/wasm;base64,...` — the published 0.8.0 bundle does exactly
that and then `fetch()`es the data URL, which `connect-src 'self'` blocks.
Task 6 must assert the built bundle contains **no** `data:application/wasm`
string (forcing a same-origin `.wasm`, e.g. `build.assetsInlineLimit: 0`). If
inlining turns out unavoidable, add `data:` to `connect-src` as a narrow,
separate delta — recorded as its own header change, not bundled into the wasm
decision.

### Workers and cursors (checked)

- **No worker**: no `new Worker(` and no `blob:` URL construction exists in
  the web-client sources at the tag, so no `worker-src` / `blob:` carve-out is
  needed today. Task 6 re-greps every bundle bump; if a worker appears, prefer
  a same-origin worker file (`worker-src 'self'`) over a blob URL.
- **Cursors**: the cursor is applied via `canvas.style.cursor = url(data:image/...)`
  at `web-client/iron-remote-desktop/src/services/remote-desktop.service.ts:469`
  (`applyCursor` / `setCursorStyleOverride`). CSSOM property writes are not
  blocked by `style-src`, and the data-URL image is covered by the existing
  `img-src 'self' data:`. No `img-src blob:` needed.

### WSS

The IronRDP pattern encapsulates RDP-in-WebSocket (Cloudflare and Devolutions
Gateway both do WSS bridging because browsers cannot do raw TCP).

`'self'` is not a portable websocket wildcard. CSP3 same-origin matching is
scheme-sensitive (a `ws:`/`wss:` URL's origin differs from the page's
`https:` origin), and MDN's `connect-src` page records that `'self'` does
not resolve to websocket schemes in all browsers. Chrome/Edge and Firefox
commonly accept a same-host `wss:` under `'self'`, but that is not a
cross-engine guarantee, so the browser matrix — Safari included — must drive
the real handshake rather than trusting the prose. No third-party origin is
involved: the gateway terminates WSS same-origin and dials
`resolve_validated_address` → port 3389 (already in `PROTOCOL_PORTS`).

If an engine refuses it, the narrow fix is the exact deployed origin —
`connect-src 'self' wss://<gateway-host>` — or
`ws://127.0.0.1:8080` for local development only, kept out of production.
Never widen to bare `ws:`/`wss:`.

### Task 6 bundle-conformance checks (exact)

1. **Header assertion (exact string)**: the shipped external-CSS build
   emits exactly
   `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';
   img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri
   'none'; object-src 'none'; frame-ancestors 'none'`.
   `style-src` stays `'self'`: the stylesheet is a separate same-origin
   file. A per-build hash list is a different, explicitly recorded header
   delta with its own exact-string test; it is never an unstated variant of
   this one. Assert the literal string in a test, not a substring.
2. **No quoted `'unsafe-inline'` / `'unsafe-eval'` source expression**
   anywhere in the header. Match the quoted token or a directive-value
   boundary, never the bare substring `unsafe-eval`: that substring also
   occurs inside the permitted `'wasm-unsafe-eval'`, so a naive substring
   grep reports a false positive.
3. **No runtime style injection**: with the external-CSS build, assert the
   served bundle contains no `append_styles` call and no executable
   `createElement` for a `style` or `link` tag. Minification can rename
   identifiers, so the authoritative check is a runtime one: a
   `MutationObserver` on `document.head` records no added `<style>` or
   `<link>` during mount and a live RDP session. Re-run the grep after every
   bundle bump.
4. **No inlined wasm**: `grep -c 'data:application/wasm'` on the vendored
   bundle is 0; the referenced `.wasm` is same-origin and served as
   `application/wasm`.
5. **No workers**: `grep -c 'new Worker('` is 0 and no `blob:` URL is built;
   else `worker-src 'self'` and a same-origin worker file.
6. **No inline script/style in HTML**: the page's `index`/`app` template has no
   `<script>` without `src`, no `style=` attributes set from server templates,
   no `on*=` handlers.
7. **Live check**: load the page with devtools open and assert zero CSP
   violation reports while an RDP session renders, the cursor moves, and
   clipboard text syncs.

Net: the shipped build applies **two** narrow, named deltas —
`script-src` gains `'wasm-unsafe-eval'`, and the bundle ships an external
same-origin stylesheet so `style-src` stays `'self'` (no hash list, no
runtime injection). The per-build hash list and `connect-src data:` are
recorded, unused alternatives: if either is ever required it is its own exact
header delta, not a silent widening. There is no `'unsafe-inline'`, no
`'unsafe-eval'`, no CDN, and no third-party origin. Any future requirement
for those is a NO-GO trigger for that approach, not a CSP change.

## Pinned version proposal

`IRONRDP_PIN = "ironrdp-v0.17.0"`

Rationale:

- `ironrdp` **0.17.0** is the latest meta-crate on crates.io (published
  **2026-07-10T16:17:08Z**; README `[dependencies]` pins `version = "0.17"`),
  i.e. the newest stable API surface.
- The git tag is annotated: `ironrdp-v0.17.0` → tag object
  `02b0b9ca9e4e9f77a9562dab003626f8006e30f5` → commit
  **`11a0810cfbbabd8b8023875a05e3041216d4b01b`** (tagger
  2026-07-10T16:17:11Z). This is an exact tag, not `latest` / `master`;
  Task 8 MUST re-verify the tag→SHA mapping with
  `git ls-remote --tags upstream` at vendoring time and record it beside the pin.
- Post-0.17 master (Aug–Nov 2026) is high-churn: touch/pen injection, PnP
  redirection, H.264 camera, session replay, MS-RDPEPNP — valuable but unsoaked
  for a security-sensitive gateway. Pin the stable release; re-evaluate after
  Tasks 3–4 prove the bundle.
- NuGet `Devolutions.IronRdp` **2026.11.25** (latest at 2026-11-27) confirms
  active maintenance past 0.17, but the Rust/npm web-client line is what NEXUS
  consumes — 0.17.0 it is.
- The npm packages are **not** tag-aligned (see WASM build): 0.8.0/0.12.0 were
  published 2026-11-23 from post-0.17 master. Installing them would silently
  vendor un-pinned code, so Task 8 builds from the tag and vendors `dist/`.

## Risks

1. **Fast-moving upstream**: master adds protocol surface weekly (camera,
   replay, PnP, TermService). Pin insulates us, but security fixes need a
   re-pin process (Task 8).
2. **WASM bundle provenance**: building requires Rust 1.89.0 + wasm target +
   wasm-pack outside the `postgres:17-alpine` prod image. Reproducible-build
   script + artifact SHA recorded at Task 8; never fetch at runtime.
3. **NLA credential handling**: CredSSP/NTLM/Kerberos means NEXUS briefly
   holds the user's Windows password to complete NLA inside the gateway.
   Never log, never persist; per-session memory only; existing NEXUS auth
   (`app/authz.py`, no duplicate auth) gates session creation. Kerberos
   needs KDC line-of-sight via KDC-proxy design — NTLM fallback documented.
4. **No duplicate auth / Guacamole untouched**: IronRDP path reuses the
   existing session + authz checks; Guacamole redirect behavior unchanged.
5. **CSP conformance drift**: one new eval/inline-script/runtime-style in an
   updated bundle breaks the page. Task 6 gates every bundle bump on the exact
   header assertion + the seven conformance checks above; the shipped deltas
   are `'wasm-unsafe-eval'` plus external same-origin CSS (no style-src
   change), with `connect-src data:` recorded but unused.
6. **xrdp/legacy interop**: neutrinolabs/xrdp#3604, Devolutions/IronRDP#1251/
   #2351; Server 2008 R2 CredSSP failure Devolutions/IronRDP#1469. Windows
   10/11 + Server 2016+ first; others best-effort.
7. **Performance envelope**: low-fps/low-bandwidth desktop use per upstream;
   not a high-refresh/media path. Document expectations; no H.264 tuning in MVP.
8. **Toolchain drift**: Node/npm and wasm-pack are not pinned by the Rust tag;
   `npm install` would re-resolve devDependency ranges. Task 8 uses `npm ci`
   and records Node/npm/wasm-pack versions + lockfile hashes.
9. **No protocol tests yet**: this assessment is metadata-only. Real RDP
   handshake coverage arrives with provider + gateway (Tasks 3–4).

## Go/No-Go

**GO** — conditional on: exact pin `ironrdp-v0.17.0` (SHA
`11a0810cfbbabd8b8023875a05e3041216d4b01b`, re-verified at Task 8); **bundle
compiles wasm with `'wasm-unsafe-eval'` added; no inline script, no
`'unsafe-inline'`, no `'unsafe-eval'`**; runtime style injection eliminated
(external same-origin CSS or per-build hashes); WSS terminated at the NEXUS
gateway with `resolve_validated_address` egress enforcement; text-clipboard-only
MVP; and Guacamole redirect left untouched.

`IRONRDP_GO_NOGO = "go"`
