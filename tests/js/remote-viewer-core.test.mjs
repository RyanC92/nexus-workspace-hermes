/*
 * Behavioural tests for the shared remote-viewer transport policy.
 *
 * The 4429 no-reconnect rule used to be asserted by splitting the viewer
 * source around "scheduleReconnect();", which passed even if the branch was
 * rewritten to schedule a reconnect. closeDisposition() is now a pure,
 * exported function, so the rule is tested as behaviour with node --test.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const CORE_PATH = new URL(
  '../../app/static/js/remote/remote-viewer-core.js', import.meta.url);
const source = readFileSync(CORE_PATH, 'utf8');

function loadCore() {
  // The file is a browser IIFE over `window`; a bare sandbox is enough because
  // only the exports are touched here (mount() needs a document and is not
  // part of this policy test).
  const sandbox = { window: {} };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox, { filename: 'remote-viewer-core.js' });
  const core = sandbox.window.RemoteViewerCore;
  assert.ok(core, 'remote-viewer-core did not export RemoteViewerCore');
  return core;
}

test('4429 is a terminal session-cap refusal (never reconnects)', () => {
  const core = loadCore();
  const disposition = core.closeDisposition(core.CLOSE_TOO_MANY_SESSIONS);

  assert.equal(disposition.reconnect, false);
  assert.equal(disposition.tone, 'error');
  assert.equal(disposition.message, core.TOO_MANY_SESSIONS_MESSAGE);
  assert.match(disposition.message, /Too many active sessions/);
});

test('ordinary close codes still take the bounded reconnect path', () => {
  const core = loadCore();
  for (const code of [1000, 1006, 1011, 4403, 4404, 4428, 4430]) {
    const disposition = core.closeDisposition(code);
    assert.equal(disposition.reconnect, true, 'code ' + code);
    assert.equal(disposition.message, null);
  }
});

test('only the exact cap code 4429 is terminal', () => {
  const core = loadCore();
  assert.equal(core.closeDisposition(4429).reconnect, false);
  assert.equal(core.closeDisposition('4429').reconnect, true);
  assert.equal(core.closeDisposition(undefined).reconnect, true);
});
