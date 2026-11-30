/*
 * IronRDP viewer slice.
 *
 * Canvas-only client for the authenticated /ws/remote/rdp/<device_id>
 * gateway, built on RemoteViewerCore (pin, socket guard, framing, status,
 * resize, input, reconnect). It never dials the RDP target: every byte goes
 * through the same-origin WebSocket and the server owns auth, egress and
 * credentials.
 *
 * The pinned IronRDP WASM bundle is not vendored yet. probeBundle() and
 * probeWasm() exercise the same-origin load path and CSP; the decoder hook
 * replaces the stub draw when the real bundle lands. No inline style, no link
 * injection, no worker, no data: wasm.
 */
(function (global) {
  'use strict';

  var DEFAULT_PIN = 'ironrdp-v0.17.0';
  var PIN_ATTRIBUTE = 'data-ironrdp-pin';
  var BUNDLE_ROOT = '/static/js/remote/ironrdp-pkg/';
  var core = global.RemoteViewerCore;

  function resolvePin(value) {
    return core.resolvePin(value, { defaultPin: DEFAULT_PIN, label: 'IronRDP' });
  }

  function bundleBase(pin) {
    return BUNDLE_ROOT + resolvePin(pin) + '/';
  }

  function mount(el, opts) {
    opts = opts || {};
    var api = core.mount(el, {
      protocol: 'rdp',
      deviceId: opts.deviceId,
      socketUrl: opts.socketUrl,
      pin: opts.pin,
      pinAttribute: PIN_ATTRIBUTE,
      defaultPin: DEFAULT_PIN,
      pinLabel: 'IronRDP',
      canvasClass: 'ironrdp-canvas',
      statusClass: 'ironrdp-status',
      canvasAriaLabel: 'Remote desktop',
      labels: {
        connecting: 'Connecting to remote session…',
        waiting: 'Connected. Waiting for the IronRDP bundle…',
        receiving: 'Connected. Receiving remote desktop bytes.',
        error: 'Remote session connection error.',
        lost: 'Connection lost. Reconnecting…'
      },
      closeStatus: function (event) {
        if (event.code === 4403) {
          if (event.reason === 'mfa_required') {
            return { message: 'Enrol MFA before opening a remote session.' };
          }
          if (event.reason === 'protocol_not_allowed') {
            return { message: 'This share does not allow that protocol.' };
          }
          return { message: 'Not authorised for this device.' };
        }
        if (event.code === 4404) {
          return { message: 'Remote device not found.' };
        }
        return null;
      }
    });
    api.bundleBase = bundleBase(api.pin);
    return api;
  }

  function probeBundle(pin) {
    return global.fetch(bundleBase(pin) + 'manifest.json', {
      credentials: 'same-origin',
      cache: 'no-store'
    }).then(function (response) {
      if (!response.ok) {
        throw new Error('IronRDP bundle manifest is unavailable');
      }
      return response.json();
    });
  }

  function probeWasm(pin) {
    return global.fetch(bundleBase(pin) + 'ironrdp-stub.wasm', {
      credentials: 'same-origin',
      cache: 'no-store'
    }).then(function (response) {
      if (!response.ok) {
        throw new Error('IronRDP wasm asset is unavailable');
      }
      if (response.headers.get('Content-Type') !== 'application/wasm') {
        throw new Error('IronRDP wasm must be served as application/wasm');
      }
      return response.arrayBuffer();
    }).then(function (buffer) {
      var bytes = new Uint8Array(buffer);
      if (bytes.length < 4 || bytes[0] !== 0x00 || bytes[1] !== 0x61
          || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
        throw new Error('IronRDP asset is not a wasm module');
      }
      return true;
    });
  }

  function autoMount() {
    var nodes = global.document.querySelectorAll('[data-ironrdp-device-id]');
    for (var index = 0; index < nodes.length; index += 1) {
      var node = nodes[index];
      if (node.getAttribute('data-ironrdp-mounted') === '1') {
        continue;
      }
      var id = Number(node.getAttribute('data-ironrdp-device-id'));
      if (!Number.isInteger(id) || id <= 0) {
        continue;
      }
      try {
        mount(node, {
          deviceId: id,
          socketUrl: node.getAttribute('data-ironrdp-socket-url') || '',
          pin: node.getAttribute(PIN_ATTRIBUTE)
        });
        node.setAttribute('data-ironrdp-mounted', '1');
      } catch (error) {
        node.textContent = 'RDP viewer could not start.';
      }
    }
  }

  global.IronRDPViewer = {
    PIN: DEFAULT_PIN,
    pinAttribute: PIN_ATTRIBUTE,
    resolvePin: resolvePin,
    bundleBase: bundleBase,
    EVENTS: core.EVENTS,
    mount: mount,
    probeBundle: probeBundle,
    probeWasm: probeWasm,
    autoMount: autoMount
  };

  if (global.document.readyState === 'loading') {
    global.document.addEventListener('DOMContentLoaded', autoMount);
  } else {
    autoMount();
  }
}(window));
