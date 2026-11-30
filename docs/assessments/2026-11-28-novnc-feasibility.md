# noVNC feasibility assessment — 2026-11-28

`NOVNC_PIN = "v1.7.0"`
`NOVNC_GO_NOGO = "go"`

> Assessment date: 2026-11-28. Upstream: https://github.com/novnc/noVNC.
> Method: web search + direct fetch of raw files at tag `v1.7.0`
> (`package.json`, `core/rfb.js`, `core/websock.js`, `core/util/cursor.js`,
> `core/display.js`, `core/decoders/h264.js`, `vnc.html`, `docs/LIBRARY.md`,
> `docs/EMBEDDING.md`, npm registry entry for `@novnc/novnc`) plus a pattern
> scan of the complete vendored file set from the `v1.7.0` tarball — **56
> files (42 `core/` + 14 `vendor/`) scanned clean** (see Risks R3).
>
> **No protocol tests are possible yet.** There is no VNC provider and no
> WebSocket gateway in this repo (they arrive in Tasks 3–4), so nothing in
> this document is validated against a live session. All findings below are
> static (source + docs inspection) only.

## Build/integration path

- **What we vendor:** the noVNC **core library** (`core/**/*.js`) plus its
  bundled third-party inflate code (`vendor/pako/`), NOT the demo
  application (`vnc.html` + `app/`). We write our own minimal host page
  (external `<script type="module">` + external stylesheet) that imports
  the single documented entry point `RFB` from `core/rfb.js` and connects
  it to our Task-4 gateway URL. Reference: upstream embedding docs,
  https://github.com/novnc/noVNC/blob/master/docs/EMBEDDING.md, and library
  docs, `docs/LIBRARY.md` at tag `v1.7.0` (fetched 2026-11-28).
- **Why core-only:** `vnc.html` at `v1.7.0` contains an **inline**
  `<script type="module">` block (fetched and confirmed 2026-11-28 — it
  fetches `defaults.json`/`mandatory.json` and calls `UI.start(...)`), and
  `app/ui.js` uses `innerHTML` (confirmed by fetch 2026-11-28). Vendoring
  the demo app would drag a full settings UI and inline-script CSP burden
  into our codebase for no benefit. The `RFB` API (`new RFB(target, url)`,
  boolean `scaleViewport` / `clipViewport` / `dragViewport` /
  `resizeSession`, `clipboard` event, `clipboardPasteFrom(text)`) is
  stable and documented at https://novnc.com/noVNC/docs/API.html (fetched
  2026-11-28). Note the demo app's `off`/`scale`/`remote` resize
  *selector* is an `app/ui.js` setting we do not vendor; in the core
  library `resizeSession` is a plain boolean.
- **Distribution channels (verified vs unchecked):**
  - ✅ **VERIFIED — npm:** package `@novnc/novnc`, version `1.7.0`,
    published 2026-04-28, 0 dependencies, license MPL-2.0
    (https://registry.npmjs.org/@novnc/novnc, fetched 2026-11-28).
    Since `v1.7.0` the npm bundle is ES-module format (`"type": "module"`,
    `"exports": "./core/rfb.js"`, `lib/` renamed to `core/`) — fixed by
    novnc/noVNC#1958 (PR, merged 2025-09-15). Related bundling caveat
    (top-level `await` in `browser.js` breaks some bundlers):
    novnc/noVNC#1943 + https://github.com/novnc/noVNC/issues/1943 (issue,
    opened 2025-03-13, closed as `notourbug`) — we serve the files
    directly, we do not bundle, so this does not apply.
  - ✅ **VERIFIED — GitHub release tag + tarballs:** tag `v1.7.0`,
    commit `63107bd06d9e1f6136ff21aeda8cd62cbf0d433e`, released 2026-04-28
    (https://github.com/novnc/noVNC/releases/tag/v1.7.0;
    tags list https://github.com/novnc/noVNC/tags, fetched 2026-11-28).
  - ⚠️ **UNCHECKED — CDN (jsDelivr/unpkg):** not checked from this
    sandbox. No CDN channel is assumed or required.
  - **Default assumption (per plan): build-from-tag + vendor `core/` +
    `vendor/`.** Concretely: download the `v1.7.0` tag tarball (or
    `npm pack @novnc/novnc@1.7.0`), copy `core/` + `vendor/` into
    `app/static/vendor/novnc/` (matching the IronRDP
    `app/static/vendor/ironrdp/` convention), serve same-origin. No build
    step, no bundler, no transpiler — modern browsers consume the ESM
    sources directly.
- **WebSocket proxy requirement:** noVNC speaks RFB-over-WebSocket and
  **cannot open raw TCP** from the browser. Anything the target VNC server
  cannot do over WebSockets must be bridged by a proxy. Upstream's answer
  is the sister project websockify (TCP↔WebSocket bridge); several servers
  (x11vnc/libvncserver, QEMU, MobileVNC) speak WebSockets natively and need
  no proxy (upstream README, https://github.com/novnc/noVNC, fetched
  2026-11-28). Our Task-4 gateway plays the websockify role server-side
  (authenticated, same-origin `wss:`), so the browser client never needs a
  user-supplied proxy or third-party WS endpoint.

## Browser matrix

- Upstream minimums (README, https://github.com/novnc/noVNC, fetched
  2026-11-28): **Chrome 89, Firefox 89, Safari 15, Opera 75, Edge 89**.
  Mobile iOS/Android browsers are explicitly supported; touch gestures
  emulate common mouse actions.
- Our matrix should be "latest stable Chrome/Firefox/Edge + Safari 15+",
  verified by manual smoke test per release (connect, resize, clipboard
  round-trip). Anecdotally noVNC powers Proxmox/OpenStack consoles, but
  that deployment commonality is **unchecked** (no upstream source cited);
  treat it as context only, not as engine-coverage evidence. The
  16-year-old project is still actively released (`v1.7.0` released
  2026-04-28), so engine-coverage risk is low.
- H.264 path uses WebCodecs (`supportsWebCodecsH264Decode` in
  `core/util/browser.js`); browsers without WebCodecs fall back to classic
  encodings (raw/copyrect/rre/hextile/tight/tightPNG/ZRLE/JPEG/Zlib).
  No separate codec pack to vendor.

## Input/clipboard/audio gaps

- **Keyboard/mouse:** full support, including back/forward mouse buttons
  and local cursor rendering (upstream feature list,
  https://novnc.com/noVNC/, fetched 2026-11-28). Touch gestures covered.
  Gap: none expected for desktop use; exotic layouts/IMEs need smoke
  testing against real targets in Task 7.
- **Scaling/clipping/resize:** supported by the boolean RFB properties
  `scaleViewport`, `clipViewport`, `dragViewport` and `resizeSession`,
  plus `qualityLevel` 0–9 (API docs, https://novnc.com/noVNC/docs/API.html,
  fetched 2026-11-28). `scaleViewport`/`clipViewport`/`dragViewport` are
  purely client-side and always work. `resizeSession = true` requests a
  *remote* desktop resize and requires the server to support the
  **ExtendedDesktopSize** pseudo-encoding (TigerVNC, x11vnc, QEMU, and
  RealVNC builds with the extension) — treat it as best-effort, with
  client-side scaling as the fallback. (`x11vnc -noshm` is unrelated to
  resize.) The `off`/`scale`/`remote` tri-state selector users see in the
  demo is an `app/ui.js` setting that we do not vendor: our host page owns
  that choice and builds the selector in Task 7.
  `ProviderCapabilities.supports_resize` is a static capability
  declaration (true: the client can request a remote resize), not a
  per-target pre-connect probe. The RFB handshake negotiates
  ExtendedDesktopSize at runtime on a best-effort basis, and the client
  always offers scale/clip as the fallback.
- **Clipboard:** copy/paste with full Unicode, including extended-clipboard
  pseudo-encoding; app-facing surface is the `clipboard` event (server→
  client) and `clipboardPasteFrom(text)` (client→server). Practical caveat:
  the browser async-clipboard API requires focus + permission, so our host
  page needs a visible paste affordance and graceful denial handling —
  UX work, not a protocol blocker.
- **Clipboard security:** clipboard text from the target is
  **attacker-influenced** (the remote desktop can set it). Render it with
  `textContent`/`value`, never `innerHTML`/`insertAdjacentHTML`, and treat
  it as untrusted display data. The VNC password the user types into our
  host page is held only for the RFB handshake — it must never reach the
  database, logs, or audit payloads (and must never be placed in a URL
  query).
- **Audio: GAP — noVNC has no audio support.** The RFB protocol path
  carries no audio; upstream tracking issue novnc/noVNC#302 +
  https://github.com/novnc/noVNC/issues/302 is **open** (issue, opened
  2013-09-18; last updated 2025-11-20; labels `feature`,
  `patchwelcome`). QEMU audio attempts stalled:
  novnc/noVNC#1952 + https://github.com/novnc/noVNC/pull/1952 (PR, opened
  2025-04-06; last updated 2026-11-23, no code activity since 2025-05-07)
  and novnc/noVNC#1457 + https://github.com/novnc/noVNC/pull/1457 (PR,
  opened 2020-08-27, closed unmerged); Replit's proprietary audio extension
  novnc/noVNC#1525 + https://github.com/novnc/noVNC/pull/1525 (PR, opened
  2021-02-22, closed unmerged). Consequence: VNC sessions are
  **video + input only**; RDP audio (if ever needed) must come from a
  different client stack (Task 1's RDP track). This is accepted scope, not
  a no-go.

## License review

- **Core library (`core/**/*.js`, incl. `tests/playback.js`): MPL-2.0.**
  Upstream `LICENSE.txt` paths are partly stale: it names
  `test/playback.js` while the file is `tests/playback.js` (plural — an
  upstream typo), and `core/des.js` while the file is
  `core/crypto/des.js`. The license terms are unchanged; only the recorded
  paths are out of date.
  **Demo page/assets are permissive:** `*.html` BSD-2-Clause,
  `app/styles/*.css` BSD-2-Clause, Orbitron fonts OFL-1.1, `app/images/`
  CC-BY-SA-3.0; incorporated third-party code is MPL-2.0-compatible
  (`core/base64.js` MPL-2.0, `core/crypto/des.js` BSD-style,
  `vendor/pako/` MIT). Source: `LICENSE.txt`,
  https://novnc.com/noVNC/LICENSE.txt, fetched 2026-11-28. npm registry
  confirms `license: MPL-2.0` for `@novnc/novnc@1.7.0` (unchecked items:
  none — both sources agree).
- **Obligations for our use (unmodified vendored copy, served statically):**
  1. retain all copyright/license headers and ship the MPL-2.0 text
     (`docs/LICENSE.MPL-2.0` from the tag) alongside the vendored files;
  2. record the exact pin (`v1.7.0`, full commit SHA — see Pinned version
     proposal) in this assessment and in the vendoring commit message;
  3. add a third-party-notices entry crediting noVNC + websockify-equivalent
     if we port any upstream proxy logic;
  4. **serve `core/` unmodified — do not minify or transpile it.** MPL-2.0
     §3.1 attaches the source obligation to distributing a *modified* form;
     minifying or transpiling counts as a modification and would require the
     readable Source Code Form to ship anyway. Serving the ESM files as-is
     keeps the boundary clean and satisfies §3.1.
  No copyleft contagion to our Flask code: MPL-2.0 is file-level; serving
  unmodified `core/` files as static JS keeps the obligation boundary at
  those files. **If we ever patch `core/`**, the modifications to those
  files must be published/disclosed per MPL-2.0 §3 — prefer upstreaming or
  wrapping (subclass/monkey-patch in our own files) instead of forking.
- Vendored `vendor/pako/` stays under its MIT license; keep its `LICENSE`
  file in place.

## CSP/WSS fit

- **Stance: no `script-src` relaxation proposed. Core library needs
  `script-src 'self'` only — with the verification limits stated below.**
- **Per-file evidence (raw fetches at tag `v1.7.0`, 2026-11-28):**
  - `core/websock.js`: no `eval(`, no `new Function`, no `Blob(`, no
    `URL.createObjectURL`, no `Worker(`, no `importScripts`, no
    `innerHTML`/`insertAdjacentHTML`. (One `.style.` hit: programmatic
    element-style assignment, which CSP `style-src` does **not** restrict —
    only inline `<style>` blocks and `style=""` attributes are gated.)
  - `core/util/cursor.js`: none of the above patterns present.
  - `core/display.js`: single `Blob(` hit is `canvas.toBlob(...)` (screenshot
    helper) — no `blob:` URL worker/ import, no `URL.createObjectURL`.
    No `Worker(`, `importScripts`, `OffscreenCanvas`, `WebAssembly`,
    `createImageBitmap`, `eval(`, `new Function`.
  - `core/decoders/h264.js`: none of the above patterns; decode path is
    WebCodecs, not a worker/wasm blob.
  - `vnc.html` (demo app — **we do NOT ship this**): contains an inline
    `<script type="module">` block. This is precisely why the integration
    path vendors `core/` only and our host page uses external files.
  - `app/ui.js` (demo app — **we do NOT ship this**): uses `innerHTML` and
    `.style.`; irrelevant to the core-only integration but confirms the
    decision to exclude `app/`.
- **Required header deltas (explicit):**
  1. `script-src 'self'` — **no change** (core is plain ESM, no eval).
     Our host page MUST use `<script type="module" src="...">` external
     files; no inline scripts (unlike upstream `vnc.html`).
  2. `style-src 'self'` — **no change**, provided our host page + the
     vendored `core/` CSS-free rendering use external stylesheets only.
     `core/` ships no CSS; canvas rendering needs no style relaxation.
  3. `connect-src` — **no change for the recommended same-origin shape;
     dev-only exact-origin delta only if a browser refuses loopback `ws:`.**
     Under the proxied `https://` origin (TLS terminated at the separate
     frontend proxy in front of compose's plain HTTP `127.0.0.1:8080`), the
     gateway is `wss://<self>/...`; the CSP recommendation is that
     `connect-src 'self'` covers it, but that is not a cross-engine
     guarantee. CSP3 same-origin matching is scheme-sensitive, and MDN's
     `connect-src` page records that `'self'` does not resolve to
     websocket schemes in all browsers. Treat the browser matrix as the
     proof and keep the fix narrow if an engine refuses: exactly
     `connect-src 'self' wss://<gateway-host>` (never bare `wss:`).
     The local-dev shape has the same caveat: page served from
     `http://127.0.0.1:8080` and gateway `ws://127.0.0.1:8080/...`; if a
     browser refuses that local `ws:` connection, add a **dev-only** delta
     naming the exact origin — `connect-src 'self' ws://127.0.0.1:8080` —
     never a wildcard, never in the production profile. A cross-origin
     gateway would instead need exactly `connect-src 'self'
     wss://<gateway-host>`; same-origin is the recommendation, decided in
     Task 4.
  4. `worker-src` / `child-src` / `object-src` / `base-uri` — **no
     change.** `core/` creates no workers today. Note the fallback: with
     neither `worker-src` nor `child-src` present, worker loading falls back
     to `script-src 'self'`, so a future `blob:`-URL worker would be blocked
     by `script-src` — the correct posture. If upstream ever ships a worker,
     serve a same-origin file and add `worker-src 'self'`; do not add
     `blob:`.
  5. `img-src` / `font-src` — **no change.** `core/util/browser.js` probes
     cursor-URI support with a single `data:image` URI; the existing
     `img-src 'self' data:` already covers it — **do not trim `data:`.**
     No fonts are loaded by `core/`. Our host page's own icons follow
     existing policy.
- **Security note (upstream-fresh):** novnc/noVNC#2051 +
  https://github.com/novnc/noVNC/issues/2051 (issue, opened 2026-05-01,
  still open) reports untrusted URL parameters allowing arbitrary WebSocket
  connections in the demo app. Our host page must NOT accept a gateway URL
  from query/fragment — the WebSocket URL is server-rendered/fixed to our
  Task-4 endpoint. This neutralises the reported vector by construction.
- **WSS fit:** `RFB` accepts a `wss:`/`ws:` URL (or a pre-made
  `WebSocket` / `RTCDataChannel`); TLS termination stays server-side. Our
  deployment has two access shapes: (1) **proxied `https:` origin** — the
  separate frontend proxy terminates TLS in front of compose's plain HTTP
  `127.0.0.1:8080`, so the gateway is `wss://<same-origin>/...` under the
  existing `connect-src 'self'` with no change; (2) **local dev
  `http://127.0.0.1:8080`** — the gateway is `ws://127.0.0.1:8080/...`,
  also same-origin and covered, with the dev-only exact-origin delta above
  as the only fallback if a browser refuses it. Authentication rides our
  existing session (no duplicate auth per global constraints) — the gateway
  enforces it; noVNC never sees credentials beyond the VNC password the
  user types into our page.

## Pinned version proposal

- `NOVNC_PIN = "v1.7.0"` — Git tag `v1.7.0`, release commit
  **`63107bd06d9e1f6136ff21aeda8cd62cbf0d433e`** (full 40-char SHA),
  released **2026-04-28**
  (https://github.com/novnc/noVNC/releases/tag/v1.7.0, fetched 2026-11-28).
- **Rationale:**
  1. Latest stable release as of 2026-11-28 (7 months old — mature, no
     newer stable or RC announced on the tags page).
  2. Fixes the npm ESM bundle (novnc/noVNC#1958, PR merged 2025-09-15),
     which is exactly the artifact shape our no-build vendoring consumes.
  3. Includes memory-efficiency (drop rendered image data) and H.264
     detection improvements over `v1.6.0` (release notes, same link).
  4. Zero-dependency package (620 KB unpacked, 66 files) — small, auditable
     vendor surface.
- **Pin hygiene:** the full commit SHA is recorded now
  (`63107bd06d9e1f6136ff21aeda8cd62cbf0d433e`). Tags are mutable labels,
  so the **vendoring gate still applies**: verify the downloaded tarball
  against the GitHub release artifact and confirm the extracted tree
  matches that SHA before copying into `app/static/vendor/novnc/`. Never
  pin `latest`/`master`.

## Risks

- **R1 — Audio absent (accepted):** VNC sessions will be silent. Mitigation:
  document as known limitation; RDP audio (if required) belongs to the
  Task-1 RDP track, not this client. No action.
- **R2 — Remote resize is server-dependent:** `scaleViewport`/`clipViewport`
  (client-side) always work; `resizeSession = true` needs the server's
  **ExtendedDesktopSize** pseudo-encoding and falls back to client-side
  scaling when absent. Owner: Task 7 (vendoring + host-page integration).
- **R3 — CSP pattern scan is per-tarball, not per-commit-history:** the full
  vendored file set from the `v1.7.0` tarball was scanned — **56 files
  (42 `core/` + 14 `vendor/`) clean** for
  `grep -rnE 'eval\(|new Function|Worker\(|importScripts|createObjectURL|unsafe-' core/ vendor/`
  on 2026-11-28. **Gate:** re-run the same grep after copying into
  `app/static/vendor/novnc/` and after **every** upstream bundle bump
  before serving. Owner: Task 7 (vendoring).
- **R4 — Clipboard permission UX:** async-clipboard requires focus/user
  gesture; denials must degrade to an explicit copy/paste control, not a
  silent failure. Owner: Task 7.
- **R5 — Upstream security follow-ups:** novnc/noVNC#2051 (issue, opened
  2026-05-01, still open — arbitrary WS via URL params) is neutralised by
  the fixed server-rendered gateway URL (see CSP/WSS fit). Re-check open
  upstream security issues at pin-inventory time. Owner: Task 8
  (pin-inventory).
- **R6 — H.264/WebCodecs variance:** older Safari (<15 unsupported anyway)
  and some mobile browsers fall back to legacy encodings with higher
  bandwidth. Same-origin gateway + JPEG-quality control (`qualityLevel`)
  mitigate. Smoke-test on the browser matrix in Task 7.
- **R7 — No live validation yet:** no provider (Task 3) and no gateway
  (Task 4) exist, so RFB handshakes, encodings, scaling and clipboard
  round-trips are all untested. This assessment is static-only by necessity;
  protocol testing belongs to Task 7 against the finished gateway.

## Go/No-Go

- **GO.** Vendor noVNC `v1.7.0` core library (`core/` + `vendor/`) as
  same-origin static ESM under `app/static/vendor/novnc/`, behind the
  Task-4 authenticated gateway, with our own minimal host page (no
  `vnc.html`/`app/`).
- **Conditions:**
  - (a) full-SHA pin + tarball verification at vendoring;
  - (b) re-run the CSP-pattern grep after vendoring and on every bundle
    bump (R3);
  - (c) fixed server-rendered `wss:` gateway URL, no user-supplied WS
    endpoints (#2051);
  - (d) audio documented as out of scope;
  - (e) protocol/matrix validation in Task 7.
- `NOVNC_GO_NOGO = "go"` — no blocking finding; nothing in licensing,
  browser support, CSP posture, or distribution channels weighs toward
  no-go.
