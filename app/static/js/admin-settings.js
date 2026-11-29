'use strict';

/* Admin settings: per-user native remote session cap.
 *
 * The HTML page talks only to the existing JSON admin API:
 *   GET  /admin/settings/remote-session-cap  -> { value, min, max }
 *   POST /admin/settings/remote-session-cap  {"value": N}
 *
 * The POST carries the CSRF token published in the page's meta tag. The
 * server re-validates the 1..10 integer range and writes an audit row, so a
 * tampered or stale form can never bypass the rule.
 */
(function () {
  var ENDPOINT = '/admin/settings/remote-session-cap';
  var MIN = 1;
  var MAX = 10;

  var form = document.getElementById('capForm');
  var input = document.getElementById('capValue');
  var save = document.getElementById('capSave');
  var status = document.getElementById('capStatus');
  var current = document.getElementById('capCurrent');
  if (!form || !input || !save || !status) return;

  var meta = document.querySelector('meta[name="csrf-token"]');
  var csrfToken = meta ? meta.content : '';

  function setStatus(message, kind) {
    status.textContent = message;
    status.className = kind ? 'status ' + kind : 'status';
  }

  function setCurrent(value) {
    if (current) current.textContent = String(value);
  }

  function parseValue(raw) {
    var text = String(raw == null ? '' : raw).trim();
    if (!/^\d+$/.test(text)) return null;
    var value = Number(text);
    if (!Number.isInteger(value) || value < MIN || value > MAX) return null;
    return value;
  }

  function load() {
    fetch(ENDPOINT, {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    }).then(function (response) {
      if (!response.ok) throw new Error('Unable to read the current cap.');
      return response.json();
    }).then(function (body) {
      if (typeof body.value === 'number') {
        input.value = String(body.value);
        setCurrent(body.value);
      }
    }).catch(function () {
      setStatus('Could not load the current cap. Reload the page to retry.', 'error');
    });
  }

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var value = parseValue(input.value);
    if (value === null) {
      setStatus('Enter a whole number between ' + MIN + ' and ' + MAX + '.', 'error');
      input.focus();
      return;
    }
    save.disabled = true;
    setStatus('Saving\u2026', '');
    fetch(ENDPOINT, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-CSRFToken': csrfToken,
      },
      body: JSON.stringify({ value: value }),
    }).then(function (response) {
      return response.json().catch(function () { return {}; })
        .then(function (body) { return { ok: response.ok, status: response.status, body: body }; });
    }).then(function (result) {
      if (!result.ok) {
        var message = result.body && result.body.error
          ? result.body.error
          : 'The cap could not be saved (HTTP ' + result.status + ').';
        setStatus(message, 'error');
        return;
      }
      input.value = String(result.body.value);
      setCurrent(result.body.value);
      setStatus('Saved. The cap is now ' + result.body.value + '.', 'ok');
    }).catch(function () {
      setStatus('Network error: the cap was not saved.', 'error');
    }).then(function () {
      save.disabled = false;
    });
  });

  load();
})();
