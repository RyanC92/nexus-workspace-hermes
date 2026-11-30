/*
 * noVNC viewer slice.
 *
 * Canvas-only client for the authenticated /ws/remote/vnc/<device_id>
 * gateway, built on RemoteViewerCore (pin, socket guard, framing, status,
 * resize, input, reconnect). It never dials the VNC target: every byte goes
 * through the same-origin WebSocket and the server owns auth, egress and
 * credentials.
 *
 * The pinned noVNC core (NOVNC_PIN = v1.7.0) is not vendored yet; attachRfb()
 * is the hook the RFB decoder uses when it lands. Host-page rules: the
 * gateway URL is server-rendered and fixed (never read from the page query);
 * remote clipboard text is attacker-influenced, so it is written with
 * textContent and the local paste field is read from .value.
 */
(function (global) {
  'use strict';

  var DEFAULT_PIN = 'v1.7.0';
  var PIN_ATTRIBUTE = 'data-novnc-pin';
  var BUNDLE_BASE = '/static/vendor/novnc/';
  var core = global.RemoteViewerCore;

  function resolvePin(value) {
    return core.resolvePin(value, { defaultPin: DEFAULT_PIN, label: 'noVNC' });
  }

  function coreUrl(pin) {
    // The vendored core is a flat same-origin ESM tree; the server-rendered
    // pin is a cache key so a bundle bump is never served from a stale cache.
    return BUNDLE_BASE + 'core/rfb.js?pin=' + encodeURIComponent(resolvePin(pin));
  }

  function mount(el, opts) {
    opts = opts || {};
    var rfb = null;
    var scaleViewport = true;

    // Local paste field and remote clipboard display. Both are plain text:
    // value is read from the field, textContent is written to the display.
    var clipboardLabel = document.createElement('label');
    clipboardLabel.className = 'novnc-clipboard';
    clipboardLabel.textContent = 'Clipboard text';

    var clipboardInput = document.createElement('textarea');
    clipboardInput.className = 'novnc-clipboard-input';
    clipboardInput.rows = 2;
    clipboardInput.setAttribute(
      'aria-label', 'Clipboard text to send to the remote desktop');
    clipboardLabel.appendChild(clipboardInput);

    var clipboardButton = document.createElement('button');
    clipboardButton.type = 'button';
    clipboardButton.className = 'btn';
    clipboardButton.textContent = 'Send clipboard';

    var clipboardOutput = document.createElement('div');
    clipboardOutput.className = 'novnc-clipboard-remote';
    clipboardOutput.setAttribute('role', 'status');
    clipboardOutput.setAttribute('aria-live', 'polite');

    var api = core.mount(el, {
      protocol: 'vnc',
      deviceId: opts.deviceId,
      socketUrl: opts.socketUrl,
      pin: opts.pin,
      pinAttribute: PIN_ATTRIBUTE,
      defaultPin: DEFAULT_PIN,
      pinLabel: 'noVNC',
      canvasClass: 'novnc-canvas',
      statusClass: 'novnc-status',
      canvasAriaLabel: 'Remote VNC desktop',
      labels: {
        connecting: 'Connecting to VNC session…',
        waiting: 'Connected. Waiting for the noVNC bundle…',
        receiving: 'Connected. Receiving VNC bytes.',
        error: 'VNC session connection error.',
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
          return { message: 'VNC authentication failed for this device.' };
        }
        if (event.code === 4404) {
          return { message: 'Remote device not found.' };
        }
        return null;
      },
      decorate: function (container, viewer) {
        container.appendChild(clipboardLabel);
        container.appendChild(clipboardButton);
        container.appendChild(clipboardOutput);
        clipboardButton.addEventListener('click', function () {
          pasteClipboard(viewer);
        });
        viewer.clipboardNodes = [clipboardLabel, clipboardButton,
          clipboardOutput];
      },
      teardown: function () {
        [clipboardLabel, clipboardButton, clipboardOutput].forEach(function (n) {
          if (n.parentNode) {
            n.parentNode.removeChild(n);
          }
        });
      }
    });

    function pasteClipboard(viewer) {
      var text = clipboardInput.value;
      if (!text) {
        clipboardOutput.textContent = 'Nothing to send.';
        return;
      }
      if (rfb && typeof rfb.clipboardPasteFrom === 'function') {
        rfb.clipboardPasteFrom(text);
        clipboardOutput.textContent = 'Clipboard sent.';
        return;
      }
      clipboardOutput.textContent =
        'Clipboard will be sent once the noVNC bundle is vendored.';
    }

    api.bundleBase = BUNDLE_BASE;
    api.coreUrl = coreUrl(api.pin);
    api.setScale = function (enabled) {
      // Local-only preference: never implies a remote desktop resize.
      scaleViewport = !!enabled;
      api.canvas.classList.toggle('novnc-scale', scaleViewport);
      if (rfb) {
        rfb.scaleViewport = scaleViewport;
      }
      return scaleViewport;
    };
    api.attachRfb = function (instance) {
      // The pinned noVNC RFB instance attaches here once vendored. Keeping
      // the hook explicit means this slice never pretends to speak RFB.
      rfb = instance || null;
      if (rfb) {
        rfb.scaleViewport = scaleViewport;
      }
    };
    api.setClipboardText = function (text) {
      // Remote clipboard text is untrusted display data: textContent only.
      clipboardOutput.textContent = (typeof text === 'string') ? text : '';
    };
    return api;
  }

  function autoMount() {
    var nodes = global.document.querySelectorAll('[data-novnc-device-id]');
    for (var index = 0; index < nodes.length; index += 1) {
      var node = nodes[index];
      if (node.getAttribute('data-novnc-mounted') === '1') {
        continue;
      }
      var id = Number(node.getAttribute('data-novnc-device-id'));
      if (!Number.isInteger(id) || id <= 0) {
        continue;
      }
      try {
        mount(node, {
          deviceId: id,
          socketUrl: node.getAttribute('data-novnc-socket-url') || '',
          pin: node.getAttribute(PIN_ATTRIBUTE)
        });
        node.setAttribute('data-novnc-mounted', '1');
      } catch (error) {
        node.textContent = 'VNC viewer could not start.';
      }
    }
  }

  global.NoVNCViewer = {
    PIN: DEFAULT_PIN,
    pinAttribute: PIN_ATTRIBUTE,
    resolvePin: resolvePin,
    coreUrl: coreUrl,
    bundleBase: BUNDLE_BASE,
    EVENTS: core.EVENTS,
    mount: mount,
    autoMount: autoMount
  };

  if (global.document.readyState === 'loading') {
    global.document.addEventListener('DOMContentLoaded', autoMount);
  } else {
    autoMount();
  }
}(window));
