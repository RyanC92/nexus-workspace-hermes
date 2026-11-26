# Workspace UI security and accessibility notes

Scope: `app/templates/workspace.html`, `app/static/js/workspace.js`,
`app/static/css/workspace.css`, and the `GET /api/audit` endpoint.

## Data binding

- Devices, sessions and audit events come only from authorized endpoints:
  `/api/devices`, `/api/sessions`, `/api/audit` and `/api/me`.
- `/api/audit` is scoped server-side. Callers without `audit:read` see only
  rows whose `user_id` matches the live session; owner, admin and auditor
  roles see the whole workspace, matching `/admin/audit`.
- The UI keeps no offline demo fleet. An empty inventory renders an empty
  state, never sample hosts or metrics.
- Metrics are derived from the loaded rows (device count, last-seen buckets,
  active session count, audit page size). No availability history is invented;
  the fleet panel says so and draws no synthetic trend.

## Transport honesty (P2 boundaries)

- SSH: `POST /api/devices/<id>/ssh-launch` creates a real authorization and
  `RemoteSession`, but the terminal transport is pending. The UI says
  "Transport pending (P2)" and renders **no** shell prompt, command input or
  output. `/ssh/<id>` returns 501 until the broker lands, and 410 for a closed
  or expired session.
- RDP/VNC: the UI shows the one-time gateway link returned by the launch
  endpoint. NEXUS does not embed the stream in this page and never receives
  Guacamole admin credentials.
- RustDesk: the UI exposes the returned `rustdesk://` deep link only. The
  stream is not proxied and no RustDesk password is requested.
- Files (SFTP) and Automations render explicit "Unavailable"/"Not available"
  states with no sample files or simulated jobs.

## Clipboard and keyboard (security review notes)

- The Clipboard API is never used. The workspace does not read from or write
  to the clipboard, and no device value is auto-copied.
- There is no global key capture or `keydown` logging. Shortcuts are limited to:
  `/` to focus search, `Escape` to close dialogs, and `ArrowLeft` /
  `ArrowRight` / `Home` / `End` inside the session tab list.
- The session tab widget uses `role="tablist"`, `role="tab"`,
  `aria-selected`, `aria-controls` and roving `tabindex`; the detail area is
  a `role="tabpanel"`.
- The modal traps Tab focus, closes on Escape and restores focus to the
  invoker. All interactive controls are native buttons, inputs or selects.
- Fullscreen is limited to the session viewer panel through the standard
  Fullscreen API and is exposed with an `aria-pressed` toggle.

## Rendering and CSP

- Strict CSP is unchanged: `default-src 'self'; script-src 'self';
  style-src 'self'; connect-src 'self'; object-src 'none'`. The workspace has
  no inline scripts, inline styles, inline event handlers or `<style>` blocks.
- Server values are escaped before insertion into markup. Launch links are
  validated (`/`-relative same-origin path, or `rustdesk://`) before becoming
  an anchor.
- Launch tokens live only in the page's in-memory `Map`; nothing is written to
  `localStorage`, cookies or a service worker. They disappear on reload.
- Launch failures are rendered from server responses, including:
  - 403 access denied for a device the role cannot control,
  - 503 with the unconfigured-gateway detail and instructions,
  - 410 for a closed or expired session,
  - 409 missing gateway mapping, 502 gateway failure, 400 invalid target and
    404 unknown device.
- Close buttons call `DELETE /api/sessions/<id>/close`; server-side ownership
  checks still apply and a 403 is surfaced instead of hidden.

## Accessibility and responsiveness

- Skip link to the main content, labelled navigation, search input label,
  table captions and `aria-live` status toast / `role="alert"` error banner.
- Visible `:focus-visible` outlines on buttons, links, fields and tabs.
- Responsive layouts at 1150px, 740px and 450px keep the dark cyan/violet
  theme; the session viewer supports fullscreen without custom inline styles.
- `prefers-reduced-motion` disables transitions.

## Tests

`tests/test_ui_data.py` covers the endpoint contract with the Flask test
client and disposable SQLite rows: real inventory listing, scoped and
paginated audit visibility, session listing/close, and 403/503/410 launch
errors. It also asserts the workspace assets contain no demo fleet, sample
shell output or sample file listing. `tests/test_appsec.py` keeps the
no-inline-code and strict-CSP checks.
