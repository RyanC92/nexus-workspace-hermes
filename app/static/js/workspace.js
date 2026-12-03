'use strict';

/* NEXUS workspace client.
 *
 * Every view is bound to an authorized server endpoint:
 *   /api/devices  inventory visible to the signed-in user
 *   /api/sessions authorized RemoteSession rows
 *   /api/audit    paginated audit feed (own rows, or all for audit:read)
 *   /api/me       role and permissions for scope labels
 *
 * Terminal and SFTP transports are P2. The client states that explicitly and
 * never renders simulated shell output or sample files.
 */

const STATE = {
  devices: [],
  sessions: [],
  audit: [],
  auditHasMore: false,
  auditLimit: 50,
  me: null,
  view: 'overview',
  protocol: 'ssh',
  selectedSessionId: null,
  launchLinks: new Map(),
  lastFocus: null,
  searchTimer: null,
};

const PROTOCOLS = ['ssh', 'rdp', 'vnc', 'rustdesk'];
const PROTOCOL_LABELS = { ssh: 'SSH', rdp: 'RDP', vnc: 'VNC', rustdesk: 'RustDesk' };
const RECENT_MS = 5 * 60 * 1000;

const NAV_ITEMS = [
  { id: 'overview', icon: '◈', label: 'Overview' },
  { id: 'devices', icon: '▣', label: 'Devices' },
  { id: 'sessions', icon: '▱', label: 'Sessions' },
  { id: 'support', icon: '⇄', label: 'Remote Support' },
  { id: 'terminal', icon: '⌁', label: 'Terminal' },
  { id: 'files', icon: '▱', label: 'Files (SFTP)' },
  { id: 'automations', icon: 'ϟ', label: 'Automations' },
  { id: 'audit', icon: '▤', label: 'Audit Logs' },
  { id: 'settings', icon: '⚙', label: 'Settings' },
];

if (document.body && document.body.dataset.canAdmin === '1') {
  NAV_ITEMS.push({ id: 'administration', icon: '⚙', label: 'Administration' });
}

const PAGE_COPY = {
  devices: 'Browse the device inventory visible to your role.',
  sessions: 'Inspect server-authorized remote sessions and close them.',
  support: 'Authorize assisted access. RustDesk stays in the native client.',
  terminal: 'SSH authorization is real; the terminal transport is pending (P2).',
  files: 'SFTP file browsing is unavailable until the broker lands.',
  automations: 'Automations are not implemented in this Day 1 prototype.',
  audit: 'Audit events written by the NEXUS server, newest first.',
  settings: 'Account, transport policy and gateway status.',
  administration: 'Server-side admin settings (session cap, no-auth mode).',
};

const EVENT_LABELS = {
  login_success: 'Signed in',
  login_recovery: 'Signed in with a recovery code',
  login_failed: 'Sign-in failed',
  logout: 'Signed out',
  password_valid: 'Password verified',
  password_failed: 'Password rejected',
  password_changed: 'Password changed',
  mfa_reset: 'MFA reset',
  device_created: 'Device added',
  device_updated: 'Device updated',
  device_deleted: 'Device deleted',
  device_host_rejected: 'Device host rejected',
  session_start: 'Session authorized',
  session_end: 'Session closed',
  session_expired: 'Session expired',
  rustdesk_launch: 'RustDesk link issued',
  rdp_launch_failed: 'RDP launch failed',
  rdp_launch_rejected: 'RDP launch rejected',
  ssh_launch_rejected: 'SSH launch rejected',
};

const $ = (selector) => document.querySelector(selector);

function esc(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[character]));
}

function isTyping(element) {
  if (!element) return false;
  const tag = element.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || element.isContentEditable;
}

async function api(url, options = {}) {
  const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
  if (options.body !== undefined && options.body !== null && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (meta) headers['X-CSRFToken'] = meta.content;

  let response;
  try {
    response = await fetch(url, Object.assign({ credentials: 'same-origin' }, options, { headers }));
  } catch (cause) {
    const error = new Error('The server could not be reached.');
    error.status = 0;
    error.body = null;
    throw error;
  }

  let body = null;
  if (response.status !== 204) {
    try {
      body = await response.json();
    } catch (cause) {
      body = null;
    }
  }
  if (!response.ok) {
    const error = new Error((body && (body.detail || body.error)) || ('Request failed (' + response.status + ')'));
    error.status = response.status;
    error.body = body;
    throw error;
  }
  return body;
}

function errorMessage(error, fallback) {
  const body = error && error.body ? error.body : {};
  const detail = body.detail || '';
  switch (error ? error.status : 0) {
    case 0:
      return 'Network error. The NEXUS server could not be reached.';
    case 401:
      return 'Your session expired. Sign in again from the login page.';
    case 403:
      return 'Access denied. ' + (detail || 'Your role cannot perform this action on this device.');
    case 404:
      return detail || 'The device or session no longer exists.';
    case 409:
      return detail || 'The device is missing a server-managed gateway connection.';
    case 410:
      return 'Session ended. ' + (detail || 'This authorization is closed or expired; launch it again.');
    case 502:
      return detail || 'The remote gateway could not validate the session.';
    case 503:
      return (detail || 'The remote gateway is not configured.') + (body.instructions ? ' ' + body.instructions : '');
    default:
      return detail || body.error || (error && error.message) || fallback || 'Request failed.';
  }
}

function showError(message) {
  const banner = $('#errorBanner');
  if (!banner) return;
  banner.textContent = message;
  banner.hidden = false;
}

function clearError() {
  const banner = $('#errorBanner');
  if (!banner) return;
  banner.hidden = true;
  banner.textContent = '';
}

function toast(message) {
  const element = $('#toast');
  if (!element) return;
  element.textContent = message;
  element.classList.add('show');
  window.clearTimeout(window.nexusToastTimer);
  window.nexusToastTimer = window.setTimeout(() => element.classList.remove('show'), 3200);
}

function showLaunchResult({ title, message, link, linkLabel, note }) {
  const banner = $('#launchResult');
  if (!banner) return;
  banner.hidden = false;
  banner.textContent = '';

  const heading = document.createElement('strong');
  heading.textContent = title;
  banner.appendChild(heading);

  const paragraph = document.createElement('p');
  paragraph.textContent = message;
  banner.appendChild(paragraph);

  if (note) {
    const detail = document.createElement('p');
    detail.className = 'muted small';
    detail.textContent = note;
    banner.appendChild(detail);
  }

  if (link && linkLabel) {
    const anchor = document.createElement('a');
    anchor.className = 'btn primary';
    anchor.href = link;
    anchor.target = '_blank';
    anchor.rel = 'noopener noreferrer';
    anchor.textContent = linkLabel;
    banner.appendChild(anchor);
  }
}

function safeSameOriginPath(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//')) return null;
  if (/[\s\u0000-\u001f]/.test(value)) return null;
  return value;
}

function safeRustdeskUrl(value) {
  if (typeof value !== 'string' || !value.startsWith('rustdesk://')) return null;
  if (/[\s\u0000-\u001f]/.test(value)) return null;
  return value;
}

function parseDate(value) {
  const time = value ? Date.parse(value) : NaN;
  return Number.isFinite(time) ? time : null;
}

function isSeenRecently(device) {
  const seen = parseDate(device.last_seen);
  return seen !== null && Date.now() - seen <= RECENT_MS;
}

function formatRelative(value) {
  const time = parseDate(value);
  if (time === null) return 'no timestamp';
  const seconds = Math.max(0, Math.floor((Date.now() - time) / 1000));
  if (seconds < 45) return 'just now';
  if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago';
  if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago';
  return Math.floor(seconds / 86400) + 'd ago';
}

function formatAbsolute(value) {
  const time = parseDate(value);
  return time === null ? '—' : new Date(time).toLocaleString();
}

function formatDuration(startValue, endValue) {
  const start = parseDate(startValue);
  if (start === null) return '—';
  const end = endValue ? parseDate(endValue) : Date.now();
  if (end === null) return '—';
  const minutes = Math.max(0, Math.floor((end - start) / 60000));
  if (minutes < 60) return minutes + 'm';
  const hours = Math.floor(minutes / 60);
  return hours + 'h ' + (minutes % 60) + 'm';
}

function protocolLabel(protocol) {
  return PROTOCOL_LABELS[protocol] || String(protocol || 'unknown').toUpperCase();
}

function eventLabel(event) {
  return EVENT_LABELS[event] || String(event || 'event').replace(/_/g, ' ');
}

function eventIcon(event) {
  const name = String(event || '');
  if (/failed|rejected|denied|invalid/.test(name)) return '⚠';
  if (name.indexOf('session_') === 0) return '▣';
  if (name.indexOf('device_') === 0) return '▤';
  if (name.indexOf('login') === 0 || name === 'logout' || name === 'password_valid') return '✓';
  return 'ⓘ';
}

function deviceName(deviceId) {
  const device = STATE.devices.find((item) => String(item.id) === String(deviceId));
  return device ? device.name : 'Device #' + deviceId;
}

function activeSessions() {
  return STATE.sessions.filter((session) => session.status === 'active');
}

function currentSession() {
  const active = activeSessions();
  const selected = active.find((session) => session.id === STATE.selectedSessionId);
  return selected || active[0] || null;
}

function auditScopeLabel() {
  const me = STATE.me;
  if (!me) return 'Latest audit events from the server.';
  const permissions = Array.isArray(me.permissions) ? me.permissions : [];
  const wide = me.role === 'owner' || me.role === 'admin' || me.role === 'auditor' || permissions.includes('audit:read') || permissions.includes('*');
  return wide ? 'Showing all workspace audit events.' : 'Showing only your own audit events.';
}

/* --- data loading ---------------------------------------------------------- */

async function loadDevices() {
  const data = await api('/api/devices');
  STATE.devices = Array.isArray(data && data.devices) ? data.devices : [];
}

async function loadSessions() {
  const data = await api('/api/sessions');
  STATE.sessions = Array.isArray(data && data.sessions) ? data.sessions : [];
}

async function loadAudit(reset) {
  const offset = reset ? 0 : STATE.audit.length;
  const data = await api('/api/audit?limit=' + STATE.auditLimit + '&offset=' + offset);
  const events = Array.isArray(data && data.events) ? data.events : [];
  if (reset) {
    STATE.audit = events;
  } else {
    const seen = new Set(STATE.audit.map((event) => event.id));
    STATE.audit = STATE.audit.concat(events.filter((event) => !seen.has(event.id)));
  }
  STATE.auditHasMore = Boolean(data && data.pagination && data.pagination.has_more);
}

async function loadMe() {
  STATE.me = await api('/api/me');
}

async function refreshAll() {
  const results = await Promise.allSettled([loadDevices(), loadSessions(), loadAudit(true), loadMe()]);
  const failure = results.find((result) => result.status === 'rejected');
  if (failure) showError(errorMessage(failure.reason, 'Some workspace data could not be loaded.'));
  renderAll();
}

/* --- rendering ------------------------------------------------------------- */

function renderAll() {
  renderNav();
  renderFavorites();
  renderQuick();
  renderMetrics();
  renderEvents();
  renderSessions();
  renderSessionTabs();
  if (STATE.view !== 'overview') renderPage();
}

function renderNav() {
  const nav = $('#nav');
  if (!nav) return;
  nav.innerHTML = NAV_ITEMS.map((item) => {
    const active = STATE.view === item.id;
    const current = active ? ' aria-current="page"' : '';
    return '<button type="button" class="' + (active ? 'active' : '') + '" data-nav="' + item.id + '"' + current + '>' +
      '<span aria-hidden="true">' + item.icon + '</span> ' + esc(item.label) + '</button>';
  }).join('');
}

function renderFavorites() {
  const container = $('#favorites');
  if (!container) return;
  const favorites = STATE.devices.filter((device) => device.favorite);
  if (!favorites.length) {
    container.innerHTML = '<p class="muted small favorites-empty">No favorites yet.</p>';
    return;
  }
  container.innerHTML = favorites.map((device) => (
    '<button type="button" class="fav" data-device="' + device.id + '">' +
      '<span>' + esc(device.name) + '<span class="sub">' + esc(protocolLabel(device.protocol)) + ' · ' + esc(device.host || 'no host') + '</span></span>' +
      '<span class="dot" aria-hidden="true"></span>' +
    '</button>'
  )).join('');
}

function renderQuick() {
  const container = $('#quicktypes');
  if (!container) return;
  container.innerHTML = PROTOCOLS.map((protocol) => {
    const selected = STATE.protocol === protocol;
    return '<button type="button" class="btn ' + (selected ? 'selected' : '') + '" data-quick="' + protocol + '" aria-pressed="' + selected + '">' + protocolLabel(protocol) + '</button>';
  }).join('');
}

function renderMetrics() {
  const total = STATE.devices.length;
  const seen = STATE.devices.filter(isSeenRecently).length;
  const stale = STATE.devices.filter((device) => parseDate(device.last_seen) !== null && !isSeenRecently(device)).length;
  const never = total - seen - stale;
  const active = activeSessions().length;

  const set = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.textContent = String(value);
  };
  set('metricDevices', total);
  set('metricOnline', seen);
  set('metricOnlinePct', total ? Math.round((seen * 100) / total) + '%' : '—');
  set('activeCount', active);
  set('metricAudit', STATE.audit.length);
  set('fleetSeen', seen);
  set('fleetStale', stale);
  set('fleetNever', never);
  set('sessionCount', active);
}

function renderEventList(container, events) {
  if (!container) return;
  if (!events.length) {
    container.innerHTML = '<p class="muted small">No audit events yet.</p>';
    return;
  }
  container.innerHTML = events.map((event) => {
    const meta = [formatRelative(event.timestamp), event.event];
    if (event.user_id) meta.push('user ' + event.user_id);
    const detail = event.detail ? '<small>' + esc(event.detail) + '</small>' : '';
    return '<div class="event">' +
      '<span class="event-icon" aria-hidden="true">' + eventIcon(event.event) + '</span>' +
      '<div><strong>' + esc(eventLabel(event.event)) + '</strong>' +
      '<small>' + esc(meta.join(' · ')) + '</small>' + detail + '</div>' +
    '</div>';
  }).join('');
}

function renderEvents() {
  renderEventList($('#events'), STATE.audit.slice(0, 6));
  const scope = $('#eventScope');
  if (scope) scope.textContent = auditScopeLabel();
}

function renderSessions() {
  const body = $('#sessionRows');
  if (!body) return;
  const sessions = activeSessions();
  if (!sessions.length) {
    body.innerHTML = '<tr><td colspan="4" class="muted">No active sessions. Authorize a device to create one.</td></tr>';
    return;
  }
  body.innerHTML = sessions.slice(0, 8).map((session) => (
    '<tr>' +
      '<td><strong>' + esc(deviceName(session.device_id)) + '</strong></td>' +
      '<td><span class="pill">' + esc(protocolLabel(session.protocol)) + '</span></td>' +
      '<td><span title="' + esc(formatAbsolute(session.started_at)) + '">' + esc(formatDuration(session.started_at)) + '</span></td>' +
      '<td class="row-actions">' +
        '<button type="button" class="btn small" data-open-session="' + session.id + '">View</button> ' +
        '<button type="button" class="btn small danger" data-close-session="' + session.id + '">Close</button>' +
      '</td>' +
    '</tr>'
  )).join('');
}

function renderSessionTabs() {
  const container = $('#sessionTabs');
  const panel = $('#sessionPanel');
  if (!container) return;
  const sessions = activeSessions();
  const current = currentSession();
  if (current) STATE.selectedSessionId = current.id;

  if (!sessions.length) {
    container.innerHTML = '<p class="muted small">No active sessions. Authorize a device from Quick connect or Devices.</p>';
    if (panel) panel.removeAttribute('aria-labelledby');
    renderSessionDetail(null);
    return;
  }

  container.innerHTML = sessions.map((session) => {
    const selected = current && current.id === session.id;
    const label = deviceName(session.device_id);
    return '<div class="session-tabwrap' + (selected ? ' active' : '') + '" role="presentation">' +
      '<button type="button" class="session-tab' + (selected ? ' active' : '') + '" role="tab" id="session-tab-' + session.id + '"' +
        ' data-session-tab="' + session.id + '" aria-selected="' + selected + '" aria-controls="sessionPanel" tabindex="' + (selected ? '0' : '-1') + '">' +
        '<span class="dot" aria-hidden="true"></span>' +
        '<span>' + esc(label) + '<span class="sub">' + esc(protocolLabel(session.protocol)) + '</span></span>' +
      '</button>' +
      '<button type="button" class="tab-close" data-close-session="' + session.id + '" aria-label="Close session for ' + esc(label) + '">✕</button>' +
    '</div>';
  }).join('');

  if (panel) {
    if (current) panel.setAttribute('aria-labelledby', 'session-tab-' + current.id);
    else panel.removeAttribute('aria-labelledby');
  }
  renderSessionDetail(current);
}

function renderSessionDetail(session) {
  const container = $('#sessionDetail');
  if (!container) return;
  if (!session) {
    container.innerHTML = '<p class="muted">No active session selected. Authorized sessions appear as tabs above.</p>';
    return;
  }
  const link = STATE.launchLinks.get(session.id);
  const safeLink = safeSameOriginPath(link);
  const linkHtml = safeLink
    ? '<a class="btn primary" href="' + esc(safeLink) + '" target="_blank" rel="noopener noreferrer">Open authorized session</a>'
    : '';
  const transport = session.protocol === 'ssh'
    ? '<p class="note"><strong>Transport pending (P2).</strong> The SSH authorization is live, but no shell is attached and no command output is simulated.</p>'
    : '<p class="note"><strong>Gateway link is short-lived.</strong> If it already expired, launch the device again to mint a fresh authorization.</p>';

  container.innerHTML =
    '<div class="detail-head">' +
      '<div><h4>' + esc(deviceName(session.device_id)) + '</h4>' +
      '<span class="pill">' + esc(protocolLabel(session.protocol)) + '</span> ' +
      '<span class="status">' + esc(session.status) + '</span></div>' +
      '<button type="button" class="btn danger" data-close-session="' + session.id + '">Close session</button>' +
    '</div>' +
    '<dl class="detail-grid">' +
      '<div><dt>Session</dt><dd>#' + session.id + '</dd></div>' +
      '<div><dt>Device</dt><dd>' + esc(deviceName(session.device_id)) + '</dd></div>' +
      '<div><dt>Started</dt><dd>' + esc(formatAbsolute(session.started_at)) + '</dd></div>' +
      '<div><dt>Expires</dt><dd>' + esc(formatAbsolute(session.expires_at)) + '</dd></div>' +
      '<div><dt>Active for</dt><dd>' + esc(formatDuration(session.started_at)) + '</dd></div>' +
    '</dl>' +
    linkHtml + transport;
}

/* --- pages ----------------------------------------------------------------- */

function renderPage() {
  const title = $('#pageTitle');
  const description = $('#pageDesc');
  const body = $('#pageBody');
  if (!title || !description || !body) return;

  const item = NAV_ITEMS.find((entry) => entry.id === STATE.view) || NAV_ITEMS[0];
  title.textContent = item.label;
  description.textContent = PAGE_COPY[STATE.view] || '';

  if (STATE.view === 'devices') renderDevicesPage(body);
  else if (STATE.view === 'sessions') renderSessionsPage(body);
  else if (STATE.view === 'support') renderSupportPage(body);
  else if (STATE.view === 'terminal') renderTerminalPage(body);
  else if (STATE.view === 'files') renderFilesPage(body);
  else if (STATE.view === 'automations') renderAutomationsPage(body);
  else if (STATE.view === 'audit') renderAuditPage(body);
  else if (STATE.view === 'settings') renderSettingsPage(body);
  else if (STATE.view === 'administration') renderAdministrationPage(body);
}

function renderDevicesPage(body) {
  const query = ($('#globalSearch') ? $('#globalSearch').value : '').trim().toLowerCase();
  const devices = STATE.devices.filter((device) => {
    const haystack = [device.name, device.host, device.protocol, (device.tags || []).join(' ')].join(' ').toLowerCase();
    return !query || haystack.includes(query);
  });
  if (!devices.length) {
    body.innerHTML = '<div class="panel"><p class="muted">' + (query ? 'No devices match this search.' : 'No devices are stored yet. Create a connection to add real inventory.') + '</p></div>';
    return;
  }
  body.innerHTML = '<div class="devicegrid">' + devices.map((device) => {
    const seen = isSeenRecently(device);
    const tags = (device.tags || []).map((tag) => '<span class="pill">' + esc(tag) + '</span>').join(' ');
    return '<article class="panel device-card">' +
      '<div class="flex"><h3>' + esc(device.name) + '</h3>' +
        '<span class="' + (seen ? 'status' : 'muted') + '">● ' + (seen ? 'Seen recently' : 'No recent heartbeat') + '</span></div>' +
      '<p class="muted small">' + esc(protocolLabel(device.protocol)) + ' · ' + esc(device.host || 'no host') + '</p>' +
      '<p class="muted small">Last seen: ' + esc(formatRelative(device.last_seen)) + '</p>' +
      '<div class="tagrow">' + (tags || '<span class="muted small">untagged</span>') + '</div>' +
      '<div class="flex card-actions">' +
        '<button type="button" class="btn primary" data-connect-device="' + device.id + '">Connect</button>' +
        '<button type="button" class="btn" data-edit-device="' + device.id + '">Edit</button>' +
        '<button type="button" class="btn" data-favorite="' + device.id + '" aria-pressed="' + Boolean(device.favorite) + '">' +
          (device.favorite ? '★ Favorite' : '☆ Favorite') + '</button>' +
      '</div>' +
    '</article>';
  }).join('') + '</div>';
}

function renderSessionsPage(body) {
  if (!STATE.sessions.length) {
    body.innerHTML = '<div class="panel"><p class="muted">No remote sessions exist yet. Authorize a device to create one.</p></div>';
    return;
  }
  const rows = STATE.sessions.map((session) => {
    const active = session.status === 'active';
    return '<tr>' +
      '<td><strong>' + esc(deviceName(session.device_id)) + '</strong><br><span class="muted small">#' + session.id + '</span></td>' +
      '<td><span class="pill">' + esc(protocolLabel(session.protocol)) + '</span></td>' +
      '<td><span class="' + (active ? 'status' : 'muted') + '">' + esc(session.status) + '</span></td>' +
      '<td>' + esc(formatAbsolute(session.started_at)) + '</td>' +
      '<td>' + esc(formatDuration(session.started_at, session.ended_at)) + '</td>' +
      '<td class="row-actions">' +
        (active
          ? '<button type="button" class="btn small" data-open-session="' + session.id + '">View</button> ' +
            '<button type="button" class="btn small danger" data-close-session="' + session.id + '">Close</button>'
          : '<span class="muted small">ended</span>') +
      '</td>' +
    '</tr>';
  }).join('');
  body.innerHTML = '<div class="panel"><div class="tablewrap"><table>' +
    '<caption class="sr-only">Remote sessions visible to your role</caption>' +
    '<thead><tr><th scope="col">Target</th><th scope="col">Protocol</th><th scope="col">Status</th><th scope="col">Started</th><th scope="col">Duration</th><th scope="col">Action</th></tr></thead>' +
    '<tbody>' + rows + '</tbody></table></div>' +
    '<p class="note">Close sends DELETE /api/sessions/&lt;id&gt;/close. Closing is idempotent.</p></div>';
}

function renderSupportPage(body) {
  const rustdesk = STATE.devices.filter((device) => device.protocol === 'rustdesk');
  const desktops = STATE.devices.filter((device) => device.protocol === 'rdp' || device.protocol === 'vnc');
  const list = (devices) => devices.length
    ? devices.map((device) => '<div class="file-row"><span>' + esc(device.name) + ' <span class="muted small">' + esc(device.host || 'no host') + '</span></span>' +
      '<button type="button" class="btn" data-connect-device="' + device.id + '">Authorize</button></div>').join('')
    : '<p class="muted small">No matching devices.</p>';
  body.innerHTML =
    '<div class="panel"><h3>RustDesk support</h3>' +
      '<p class="muted small">NEXUS returns a native client deep link. The stream is never proxied and no password is placed in the browser.</p>' +
      list(rustdesk) + '</div>' +
    '<div class="panel support-gap"><h3>RDP / VNC gateway</h3>' +
      '<p class="muted small">Launch authorization is server-side. A configured Guacamole connection is required or the server returns 409/503.</p>' +
      list(desktops) + '</div>';
}

function renderTerminalPage(body) {
  const ssh = STATE.devices.filter((device) => device.protocol === 'ssh');
  const list = ssh.length
    ? ssh.map((device) => '<div class="file-row"><span>' + esc(device.name) + ' <span class="muted small">' + esc(device.host || 'no host') + '</span></span>' +
      '<button type="button" class="btn" data-connect-device="' + device.id + '">Authorize SSH</button></div>').join('')
    : '<p class="muted small">No SSH devices.</p>';
  body.innerHTML =
    '<div class="panel"><h3>Terminal</h3>' +
      '<p class="banner info">Transport pending (P2). SSH authorization and session lifecycle are real, but no shell is attached and no command output is simulated.</p>' +
      '<h4>SSH devices</h4>' + list +
      '<p class="note">The attach endpoint /ssh/&lt;id&gt; returns 501 until the broker transport lands. Expired or closed sessions return 410.</p></div>';
}

function renderFilesPage(body) {
  body.innerHTML =
    '<div class="panel"><h3>Files (SFTP)</h3>' +
      '<p class="banner info">Unavailable. The file browser transport is not implemented (P2), so no sample files or directory listings are shown.</p>' +
      '<p class="note">Files will appear here only when the broker can list them under the same server-side authorization gates.</p></div>';
}

function renderAutomationsPage(body) {
  body.innerHTML =
    '<div class="panel"><h3>Automations</h3>' +
      '<p class="banner info">Not available. This Day 1 prototype has no automation scheduler or job backend.</p>' +
      '<p class="note">Nothing is scheduled, simulated or queued from this screen.</p></div>';
}

function renderAuditPage(body) {
  body.innerHTML =
    '<div class="panel"><div class="flex"><h3>Workspace audit</h3>' +
      '<button type="button" class="btn small" data-refresh-audit="1">Refresh</button></div>' +
      '<p class="muted small">' + esc(auditScopeLabel()) + '</p>' +
      '<div id="auditList"></div>' +
      '<button type="button" class="btn" data-load-more-audit="1"' + (STATE.auditHasMore ? '' : ' hidden') + '>Load more</button>' +
      '<p class="note">Rows are written server-side; detail values are redacted before storage.</p></div>';
  renderEventList($('#auditList'), STATE.audit);
}

function renderAdministrationPage(body) {
  body.innerHTML =
    '<div class="panel"><h3>Administration</h3>' +
      '<p class="muted small">Server-side admin settings. Changes take effect immediately.</p>' +
      '<section class="section"><h4>Remote session cap</h4>' +
        '<label class="field-label" for="capValue">Concurrent sessions per user</label>' +
        '<input id="capValue" type="number" min="1" max="10" step="1" value="10">' +
        '<div class="actions"><button type="button" class="btn primary" id="capSave">Save</button></div>' +
        '<p id="capStatus" class="status" role="status"></p></section>' +
      '<section class="section"><h4>No-auth mode (testing only)</h4>' +
        '<p class="muted small">When enabled, all sign-ins are disabled and the single main administrator is signed in automatically.</p>' +
        '<label class="slider-label" for="noauthEnable">Disable authentication ' +
          '<span class="slider"><input id="noauthEnable" type="checkbox"><span class="slider-track"></span></span></label>' +
        '<label class="check" for="noauthConfirm"><input id="noauthConfirm" type="checkbox" value="1"> I understand this locks every account except the single main administrator.</label>' +
        '<div class="actions"><button type="button" class="btn primary" id="noauthSave">Save</button></div>' +
        '<p id="noauthStatus" class="status" role="status"></p>' +
        '<p class="note">Current mode: <strong id="noauthCurrent">off</strong>.</p></section>';
  wireAdminSettings();
}

function wireAdminSettings() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = meta ? meta.content : '';
  const capInput = document.getElementById('capValue');
  const capSave = document.getElementById('capSave');
  const capStatus = document.getElementById('capStatus');
  const capCurrent = null;
  if (capInput && capSave) {
    fetch('/admin/settings/remote-session-cap', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then((r) => r.json()).then((b) => { if (typeof b.value === 'number') { capInput.value = b.value; const c = document.getElementById('capCurrent'); if (c) c.textContent = b.value; } }).catch(() => {});
    capSave.addEventListener('click', () => {
      const v = Number(capInput.value);
      if (!Number.isInteger(v) || v < 1 || v > 10) { if (capStatus) capStatus.textContent = 'Enter 1-10.'; return; }
      capSave.disabled = true;
      fetch('/admin/settings/remote-session-cap', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRFToken': csrfToken }, body: JSON.stringify({ value: v }) })
        .then((r) => r.json().then((b) => ({ ok: r.ok, body: b })))
        .then((r) => { if (r.ok) { capInput.value = r.body.value; const c = document.getElementById('capCurrent'); if (c) c.textContent = r.body.value; if (capStatus) capStatus.textContent = 'Saved.'; } else { if (capStatus) capStatus.textContent = (r.body && r.body.error) || 'Save failed.'; } })
        .catch(() => { if (capStatus) capStatus.textContent = 'Network error.'; })
        .then(() => { capSave.disabled = false; });
    });
  }
  const noauthEnable = document.getElementById('noauthEnable');
  const noauthConfirm = document.getElementById('noauthConfirm');
  const noauthSave = document.getElementById('noauthSave');
  const noauthStatus = document.getElementById('noauthStatus');
  const noauthCurrent = document.getElementById('noauthCurrent');
  if (noauthEnable && noauthSave) {
    fetch('/admin/settings/no-auth', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then((r) => r.json()).then((b) => { if (typeof b.enabled === 'boolean') { noauthEnable.checked = b.enabled; if (noauthCurrent) noauthCurrent.textContent = b.enabled ? 'on' : 'off'; } }).catch(() => {});
    noauthSave.addEventListener('click', () => {
      if (!noauthConfirm || !noauthConfirm.checked) { if (noauthStatus) noauthStatus.textContent = 'Tick the confirmation box first.'; return; }
      noauthSave.disabled = true;
      fetch('/admin/settings/no-auth', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRFToken': csrfToken }, body: JSON.stringify({ enabled: !!noauthEnable.checked }) })
        .then((r) => r.json().then((b) => ({ ok: r.ok, body: b })))
        .then((r) => { if (r.ok) { noauthEnable.checked = r.body.enabled; if (noauthCurrent) noauthCurrent.textContent = r.body.enabled ? 'on' : 'off'; if (noauthStatus) noauthStatus.textContent = 'Saved. No-auth mode is now ' + (r.body.enabled ? 'on' : 'off') + '.'; if (noauthConfirm) noauthConfirm.checked = false; } else { if (noauthStatus) noauthStatus.textContent = (r.body && r.body.error) || 'Save failed.'; } })
        .catch(() => { if (noauthStatus) noauthStatus.textContent = 'Network error.'; })
        .then(() => { noauthSave.disabled = false; });
    });
  }
}

function renderSettingsPage(body) {
  const me = STATE.me;
  const account = me
    ? '<dl class="detail-grid">' +
        '<div><dt>Email</dt><dd>' + esc(me.email) + '</dd></div>' +
        '<div><dt>Role</dt><dd>' + esc(me.role) + '</dd></div>' +
        '<div><dt>MFA</dt><dd>' + (me.mfa_enabled ? 'enabled' : 'not enrolled') + '</dd></div>' +
        '<div><dt>Permissions</dt><dd>' + esc((me.permissions || []).join(', ') || 'none') + '</dd></div>' +
      '</dl>'
    : '<p class="muted">Account details are unavailable.</p>';
  body.innerHTML =
    '<div class="panel"><h3>Account</h3>' + account + '</div>' +
    '<div class="panel support-gap"><h3>UI security notes</h3><ul class="policy-list">' +
      '<li>No Clipboard API access: the workspace never reads or writes the clipboard.</li>' +
      '<li>No global keyboard capture: shortcuts are limited to / (search), Escape (dialogs) and arrow keys inside tabs.</li>' +
      '<li>The terminal has no input until the SSH broker transport lands.</li>' +
      '<li>Launch tokens live in memory only; nothing is written to localStorage or a service worker.</li>' +
      '<li>The strict CSP allows scripts and styles from this origin only.</li>' +
    '</ul></div>' +
    '<div class="panel support-gap"><h3>Gateway</h3>' +
      '<p class="muted small">RDP and VNC launch through a server-side Guacamole broker. The browser never receives the Guacamole admin credentials; each session link is a one-time server authorization.</p>' +
      '<p class="note">An administrator configures GUAC_API_URL, GUAC_ADMIN_USER, GUAC_ADMIN_PASS and GUAC_TOKEN_TTL.</p></div>';
}

/* --- actions --------------------------------------------------------------- */

function navigate(view) {
  if (!NAV_ITEMS.some((item) => item.id === view)) view = 'overview';
  STATE.view = view;
  const crumb = $('#crumb');
  const item = NAV_ITEMS.find((entry) => entry.id === view);
  if (crumb && item) crumb.textContent = item.label;
  const overview = $('#view-overview');
  const page = $('#view-page');
  if (overview) overview.classList.toggle('active', view === 'overview');
  if (page) page.classList.toggle('active', view !== 'overview');
  renderNav();
  if (view !== 'overview') renderPage();
  if (view === 'overview') {
    const main = $('#mainContent');
    if (main) main.focus({ preventScroll: true });
  }
}

function selectSession(sessionId) {
  STATE.selectedSessionId = Number(sessionId);
  renderSessionTabs();
  renderSessions();
}

async function toggleFavorite(deviceId) {
  const device = STATE.devices.find((item) => String(item.id) === String(deviceId));
  if (!device) return;
  clearError();
  try {
    await api('/api/devices/' + device.id + '/favorite', { method: device.favorite ? 'DELETE' : 'POST' });
    device.favorite = !device.favorite;
    renderAll();
    toast(device.favorite ? 'Added to favorites' : 'Removed from favorites');
  } catch (error) {
    showError(errorMessage(error, 'Could not update the favorite.'));
  }
}

async function createOrLaunch(protocol, host, name, credentials, rdp_settings) {
  const value = String(host || '').trim();
  if (!value) {
    showError('Enter a hostname, IP address or RustDesk ID.');
    return;
  }
  clearError();
  const existing = STATE.devices.find((device) => device.protocol === protocol && String(device.host || '').toLowerCase() === value.toLowerCase());
  if (existing) {
    await launchDevice(existing.id);
    return;
  }
  let created;
  try {
    created = await api('/api/devices', {
      method: 'POST',
      body: JSON.stringify({ name: String(name || '').trim() || value, protocol, host: value, credentials: credentials || undefined, rdp_settings: rdp_settings || undefined }),
    });
  } catch (error) {
    showError(errorMessage(error, 'The device could not be saved.'));
    return;
  }
  await loadDevices();
  renderAll();
  toast('Device saved to the inventory');
  await launchDevice(created.id);
}

async function launchDevice(deviceId) {
  const device = STATE.devices.find((item) => String(item.id) === String(deviceId));
  if (!device) {
    showError('That device is no longer in the visible inventory.');
    return;
  }
  clearError();
  const result = $('#launchResult');
  if (result) result.hidden = true;
  try {
    if (device.protocol === 'ssh') await launchSsh(device);
    else if (device.protocol === 'rdp' && document.body.dataset.rdpProvider === 'ironrdp') await launchIronRdp(device);
    else if (device.protocol === 'rdp' || device.protocol === 'vnc') await launchGuac(device);
    else if (device.protocol === 'rustdesk') await launchRustdesk(device);
    else showError('Unsupported protocol: ' + device.protocol);
  } catch (error) {
    showError(errorMessage(error, 'The launch failed.'));
    toast('Launch failed');
  }
}

async function launchSsh(device) {
  const data = await api('/api/devices/' + device.id + '/ssh-launch', { method: 'POST', body: '{}' });
  await loadSessions();
  await loadAudit(true);
  STATE.selectedSessionId = data.session_id;
  renderAll();
  navigate('overview');
  showLaunchResult({
    title: 'SSH session authorized',
    message: 'Session #' + data.session_id + ' for ' + device.name + ' is active until ' + formatAbsolute(data.expires_at) + '.',
    note: 'Transport pending (P2): no shell is attached and no command output is simulated. Known-host mode: ' + (data.known_hosts_mode || 'strict') + '.',
  });
  toast('SSH authorization created. Transport pending.');
}

async function launchGuac(device) {
  const data = await api('/api/devices/' + device.id + '/' + device.protocol + '-launch', { method: 'POST', body: '{}' });
  const link = safeSameOriginPath(data.launch_url);
  if (!link) throw new Error('The server returned an invalid launch URL.');
  STATE.launchLinks.set(data.session_id, link);
  await loadSessions();
  await loadAudit(true);
  STATE.selectedSessionId = data.session_id;
  renderAll();
  navigate('overview');
  showLaunchResult({
    title: protocolLabel(device.protocol) + ' session authorized',
    message: 'The gateway link for ' + device.name + ' expires in ' + data.expires_in + ' seconds. NEXUS does not stream the desktop in this page.',
    link,
    linkLabel: 'Open authorized session',
    note: 'The link is a one-time server authorization. Gateway credentials never reach the browser.',
  });
  toast('Authorized ' + protocolLabel(device.protocol) + ' session');
}

async function launchIronRdp(device) {
  let data;
  try {
    data = await api('/api/devices/' + device.id + '/rdp-preflight', { method: 'POST', body: '{}' });
  } catch (err) {
    const msg = (err && err.message) || '';
    if (msg.includes('credential_required')) {
      throw new Error('No RDP credentials are configured for this device on the server. Set NEXUS_RDP_CREDENTIALS for device ' + device.id + '.');
    }
    throw err;
  }
  // data: { kind, token, proxy_url, destination, username, password }
  const viewer = $('#rdpViewer');
  const screen = $('#rdpViewerScreen');
  const title = $('#rdpViewerTitle');
  if (!viewer || !screen) throw new Error('RDP viewer container missing.');
  title.textContent = 'RDP — ' + device.name;
  screen.innerHTML = '';
  viewer.hidden = false;
  try {
    await import('/static/ironrdp/iron-remote-desktop.js');
    const rdp = await import('/static/ironrdp/iron-remote-desktop-rdp.js');
    try { await rdp.init(); } catch (e) { console.warn('rdp.init failed, continuing:', e && e.message); }
    const element = document.createElement('iron-remote-desktop');
    element.setAttribute('scale', 'fit');
    element.setAttribute('flexcenter', 'true');
    element.module = rdp.Backend;
    screen.appendChild(element);
    const ui = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('RDP viewer did not become ready.')), 15000);
      element.addEventListener('ready', (e) => { clearTimeout(timer); resolve((e.detail && e.detail.irgUserInteraction) || null); }, { once: true });
    });
    if (!ui) throw new Error('RDP viewer did not expose user interaction.');
    console.log('UI OK, configBuilder type:', typeof ui.configBuilder);
    const builder = ui.configBuilder()
      .withDestination(data.destination)
      .withProxyAddress(data.proxy_url)
      .withAuthToken(data.token);
    if (data.username) builder.withUsername(data.username);
    if (data.password) builder.withPassword(data.password);
    const devDomain = device && device.rdp_domain;
    if (devDomain) { try { builder.withServerDomain(devDomain); } catch (e) {} }
    if (typeof ui.setEnableAutoClipboard === 'function') ui.setEnableAutoClipboard(true);
    console.log('calling connect');
    await ui.connect(builder.build());
    console.log('connect done');
    STATE.launchLinks.set(data.token, data.proxy_url);
    await loadAudit(true);
    toast('Connected to ' + device.name);
  } catch (err) {
    console.error('launchIronRdp error toString:', String(err));
    console.error('launchIronRdp error keys:', Object.keys(err||{}).join(','));
    console.error('launchIronRdp error message:', err && err.message);
    console.error('launchIronRdp error stack:', err && err.stack);
    viewer.hidden = true;
    throw err;
  }
}

async function launchRustdesk(device) {
  const data = await api('/api/devices/' + device.id + '/rustdesk-launch', { method: 'POST', body: '{}' });
  const link = safeRustdeskUrl(data.client_url);
  if (!link) throw new Error('The server returned an invalid RustDesk client URL.');
  await loadAudit(true);
  renderAll();
  navigate('support');
  showLaunchResult({
    title: 'RustDesk link ready',
    message: 'Open the link on a workstation with the RustDesk client installed. NEXUS does not proxy this stream.',
    link,
    linkLabel: 'Open RustDesk client',
    note: data.instructions,
  });
  toast('RustDesk client link issued');
}

async function closeSession(sessionId) {
  clearError();
  try {
    await api('/api/sessions/' + sessionId + '/close', { method: 'DELETE' });
    await Promise.all([loadSessions(), loadAudit(true)]);
    if (STATE.selectedSessionId === Number(sessionId)) STATE.selectedSessionId = null;
    renderAll();
    toast('Session closed');
  } catch (error) {
    showError(errorMessage(error, 'Could not close the session.'));
  }
}

async function loadMoreAudit() {
  clearError();
  try {
    await loadAudit(false);
    renderEvents();
    renderMetrics();
    if (STATE.view === 'audit') renderPage();
  } catch (error) {
    showError(errorMessage(error, 'Could not load more audit events.'));
  }
}

async function refreshAudit() {
  clearError();
  try {
    await loadAudit(true);
    renderEvents();
    renderMetrics();
    if (STATE.view === 'audit') renderPage();
    toast('Audit feed refreshed');
  } catch (error) {
    showError(errorMessage(error, 'Could not refresh the audit feed.'));
  }
}

/* --- modal ----------------------------------------------------------------- */

function modalFocusable() {
  const modal = $('#modalback');
  if (!modal) return [];
  return Array.from(modal.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), a[href]'))
    .filter((element) => element.offsetParent !== null);
}

function openModal(protocol, device) {
  const backdrop = $('#modalback');
  if (!backdrop) return;
  STATE.lastFocus = document.activeElement;
  STATE.editingDeviceId = device ? device.id : null;
  backdrop.hidden = false;
  const title = $('#modalTitle');
  if (title) title.textContent = device ? 'Edit connection' : 'New connection';
  const saveBtn = $('#createConnection');
  if (saveBtn) saveBtn.textContent = device ? 'Save changes' : 'Save and connect';
  const protoSelect = $('#modalProtocol');
  if (protoSelect) {
    if (device && device.protocol) protoSelect.value = device.protocol;
    else if (protocol && PROTOCOLS.includes(protocol)) protoSelect.value = protocol;
  }
  const host = $('#modalHost');
  if (host) host.value = device ? (device.host || '') : '';
  const name = $('#modalName');
  if (name) name.value = device ? (device.name || '') : '';
  const rs = (device && device.rdp_settings) || {};
  const u = $('#modalRdpUser'); if (u) u.value = device ? (device.rdp_username || '') : '';
  const pw = $('#modalRdpPass'); if (pw) pw.value = '';
  const dom = $('#modalRdpDomain'); if (dom) dom.value = device ? (device.rdp_domain || '') : '';
  const w = $('#modalRdpWidth'); if (w) w.value = rs.desktop_width || '';
  const h = $('#modalRdpHeight'); if (h) h.value = rs.desktop_height || '';
  const c = $('#modalRdpColor'); if (c) c.value = rs.color_depth || '';
  const a = $('#modalRdpAudio'); if (a) a.value = rs.audio || '';
  toggleRdpSettingsBlock();
  window.requestAnimationFrame(() => {
    const select = $('#modalProtocol');
    if (select) select.focus();
  });
}

function toggleRdpSettingsBlock() {
  const block = $('#rdpSettingsBlock');
  if (!block) return;
  const proto = $('#modalProtocol').value;
  block.hidden = proto !== 'rdp';
}

function closeModal() {
  const backdrop = $('#modalback');
  if (!backdrop || backdrop.hidden) return;
  backdrop.hidden = true;
  const restore = STATE.lastFocus;
  STATE.lastFocus = null;
  if (restore && typeof restore.focus === 'function') restore.focus();
}

function trapModalFocus(event) {
  const focusable = modalFocusable();
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

async function saveAndConnect() {
  const protocol = $('#modalProtocol').value;
  const host = $('#modalHost').value;
  const name = $('#modalName').value;
  if (!String(host).trim()) {
    showError('Enter a hostname, IP address or RustDesk ID.');
    const field = $('#modalHost');
    if (field) field.focus();
    return;
  }
  let credentials = null;
  let rdp_settings = null;
  if (protocol === 'rdp') {
    const u = $('#modalRdpUser'); const pw = $('#modalRdpPass'); const dom = $('#modalRdpDomain');
    const w = $('#modalRdpWidth'); const h = $('#modalRdpHeight'); const c = $('#modalRdpColor'); const a = $('#modalRdpAudio');
    credentials = { username: u ? u.value.trim() : '', password: pw ? pw.value : '', domain: dom ? dom.value.trim() : '' };
    rdp_settings = {};
    if (w && w.value) rdp_settings.desktop_width = Number(w.value);
    if (h && h.value) rdp_settings.desktop_height = Number(h.value);
    if (c && c.value) rdp_settings.color_depth = Number(c.value);
    if (a && a.value) rdp_settings.audio = a.value;
  }
  const editingId = STATE.editingDeviceId;
  closeModal();
  STATE.editingDeviceId = null;
  if (editingId) {
    const body = { name: name.trim() || undefined, protocol, host: host.trim(), credentials, rdp_settings };
    try {
      const updated = await api('/api/devices/' + editingId, { method: 'PUT', body: JSON.stringify(body) });
      const idx = STATE.devices.findIndex((d) => d.id === editingId);
      if (idx >= 0) STATE.devices[idx] = updated;
      renderAll();
      toast('Device updated');
    } catch (err) {
      showError(err.message || 'Update failed.');
    }
    return;
  }
  await createOrLaunch(protocol, host, name, credentials, rdp_settings);
}

/* --- fullscreen ------------------------------------------------------------ */

function setupFullscreen() {
  const button = $('#fullscreenToggle');
  const panel = $('#previewPanel');
  if (!button || !panel) return;
  if (!document.fullscreenEnabled || typeof panel.requestFullscreen !== 'function') {
    button.hidden = true;
    return;
  }
  button.addEventListener('click', async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await panel.requestFullscreen();
    } catch (error) {
      showError('Fullscreen is not available in this browser.');
    }
  });
  document.addEventListener('fullscreenchange', () => {
    const active = document.fullscreenElement === panel;
    button.setAttribute('aria-pressed', active ? 'true' : 'false');
    button.setAttribute('aria-label', active ? 'Exit fullscreen session viewer' : 'Toggle fullscreen session viewer');
  });
}

/* --- events ---------------------------------------------------------------- */

function init() {
  setupFullscreen();
  const modalProto = $('#modalProtocol');
  if (modalProto) modalProto.addEventListener('change', toggleRdpSettingsBlock);
  const rdpClose = $('#rdpViewerClose');
  if (rdpClose) rdpClose.addEventListener('click', () => {
    const v = $('#rdpViewer');
    const sc = $('#rdpViewerScreen');
    if (sc) sc.innerHTML = '';
    if (v) v.hidden = true;
  });

  document.addEventListener('click', (event) => {
    const target = event.target.closest('button, a');
    if (!target) return;

    if (target.dataset.nav) {
      navigate(target.dataset.nav);
      return;
    }
    if (target.dataset.action === 'new') {
      openModal();
      return;
    }
    if (target.dataset.proto) {
      openModal(target.dataset.proto);
      return;
    }
    if (target.dataset.quick) {
      STATE.protocol = target.dataset.quick;
      renderQuick();
      return;
    }
    if (target.dataset.sessionTab) {
      selectSession(target.dataset.sessionTab);
      return;
    }
    if (target.dataset.openSession) {
      selectSession(target.dataset.openSession);
      navigate('overview');
      return;
    }
    if (target.dataset.closeSession) {
      closeSession(target.dataset.closeSession);
      return;
    }
    if (target.dataset.editDevice) {
      const dev = STATE.devices.find((d) => String(d.id) === String(target.dataset.editDevice));
      if (dev) openModal(dev.protocol, dev);
      return;
    }
    if (target.dataset.connectDevice) {
      launchDevice(target.dataset.connectDevice);
      return;
    }
    if (target.dataset.device) {
      launchDevice(target.dataset.device);
      return;
    }
    if (target.dataset.favorite) {
      toggleFavorite(target.dataset.favorite);
      return;
    }
    if (target.dataset.refreshAudit) {
      refreshAudit();
      return;
    }
    if (target.dataset.loadMoreAudit) {
      loadMoreAudit();
    }
  });

  document.addEventListener('keydown', (event) => {
    const backdrop = $('#modalback');
    if (backdrop && !backdrop.hidden) {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeModal();
        return;
      }
      if (event.key === 'Tab') {
        trapModalFocus(event);
        return;
      }
    }

    if (event.key === '/' && !isTyping(event.target)) {
      event.preventDefault();
      const search = $('#globalSearch');
      if (search) search.focus();
      return;
    }

    const tab = event.target.closest('[role="tab"][data-session-tab]');
    if (!tab) return;
    const tabs = Array.from(document.querySelectorAll('[role="tab"][data-session-tab]'));
    const index = tabs.indexOf(tab);
    let next = null;
    if (event.key === 'ArrowRight') next = tabs[(index + 1) % tabs.length];
    else if (event.key === 'ArrowLeft') next = tabs[(index - 1 + tabs.length) % tabs.length];
    else if (event.key === 'Home') next = tabs[0];
    else if (event.key === 'End') next = tabs[tabs.length - 1];
    if (!next) return;
    event.preventDefault();
    const id = next.dataset.sessionTab;
    selectSession(id);
    window.requestAnimationFrame(() => {
      const replacement = document.querySelector('[data-session-tab="' + id + '"]');
      if (replacement) replacement.focus();
    });
  });

  const quickConnect = $('#quickConnect');
  if (quickConnect) {
    quickConnect.addEventListener('click', () => {
      const host = $('#host') ? $('#host').value : '';
      createOrLaunch(STATE.protocol, host, '');
    });
  }

  const hostField = $('#host');
  if (hostField) {
    hostField.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        const host = $('#host').value;
        createOrLaunch(STATE.protocol, host, '');
      }
    });
  }

  const search = $('#globalSearch');
  if (search) {
    search.addEventListener('input', () => {
      window.clearTimeout(STATE.searchTimer);
      STATE.searchTimer = window.setTimeout(() => {
        if (STATE.view !== 'devices') navigate('devices');
        else renderPage();
      }, 180);
    });
    search.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        if (STATE.view !== 'devices') navigate('devices');
        else renderPage();
      }
    });
  }

  const addFav = $('#addFav');
  if (addFav) addFav.addEventListener('click', () => navigate('devices'));

  const create = $('#createConnection');
  if (create) create.addEventListener('click', saveAndConnect);

  const close = $('#closeModal');
  if (close) close.addEventListener('click', closeModal);

  const cancel = $('#cancelModal');
  if (cancel) cancel.addEventListener('click', closeModal);

  const backdrop = $('#modalback');
  if (backdrop) {
    backdrop.addEventListener('click', (event) => {
      if (event.target === backdrop) closeModal();
    });
  }

  const cancelOnEscape = (event) => {
    if (event.key === 'Escape') closeModal();
  };
  document.addEventListener('keydown', cancelOnEscape);

  renderNav();
  renderQuick();
  refreshAll();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
