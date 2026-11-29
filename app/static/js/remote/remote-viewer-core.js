/*
 * Shared canvas transport for the native remote viewers (RDP, VNC).
 *
 * One implementation of the parts the protocol slices had duplicated: pin
 * validation, the same-origin socket guard, the JSON text framing, status
 * painting, viewport resize, keyboard/pointer input and bounded reconnect.
 * A protocol slice keeps only its canvas labels, close-code copy and any
 * protocol-specific chrome.
 *
 * There is no protocol decoder here and no binary framing: frames are UTF-8
 * JSON forwarded verbatim by /ws/remote/<protocol>/<device_id>. The server
 * owns authentication, authorisation, egress and credentials; the viewer
 * never dials a target and never builds a cross-origin socket.
 */
(function (global) {
  'use strict';

  var OUTBOUND_HIGH_WATER = 512 * 1024;
  var RECONNECT_BASE_MS = 500;
  var RECONNECT_MAX_MS = 8000;
  var MAX_RECONNECTS = 5;
  var OPEN = 1;
  // Server close when the per-user concurrent-session cap is reached. It is a
  // terminal refusal: retrying can only hit the same cap, so the shared
  // transport must not schedule a reconnect for it.
  var CLOSE_TOO_MANY_SESSIONS = 4429;
  var TOO_MANY_SESSIONS_MESSAGE =
    'Too many active sessions. Close one and try again.';
  var PIN_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
  var MAX_RESIZE = 16384;

  // Pure close-code policy for the shared transport. A session-cap refusal
  // (4429) is terminal: retrying can only hit the same cap, so it never
  // reconnects. Every other code falls through to the bounded reconnect;
  // slices return their own terminal codes (4403/4404) from opts.closeStatus
  // before this is consulted.
  function closeDisposition(code) {
    if (code === CLOSE_TOO_MANY_SESSIONS) {
      return {
        reconnect: false,
        message: TOO_MANY_SESSIONS_MESSAGE,
        tone: 'error'
      };
    }
    return { reconnect: true, message: null, tone: 'error' };
  }

  // Event kinds emitted as UTF-8 JSON. Exported so tests share one literal
  // instead of copying what the viewer sends.
  var EVENTS = Object.freeze({ key: 'key', pointer: 'pointer', resize: 'resize' });

  function encoder() {
    if (typeof global.TextEncoder === 'function') {
      return new global.TextEncoder();
    }
    return null;
  }

  function resolvePin(value, opts) {
    opts = opts || {};
    var label = opts.label || 'remote viewer';
    if (value === undefined || value === null || String(value).trim() === '') {
      return opts.defaultPin;
    }
    var pin = String(value).trim();
    // A pin is one directory/build identifier: reject separators and traversal.
    if (!PIN_PATTERN.test(pin) || pin.indexOf('..') !== -1) {
      throw new Error('invalid ' + label + ' pin');
    }
    return pin;
  }

  function socketPattern(protocol) {
    return new RegExp('^/ws/remote/' + protocol + '/[1-9][0-9]*$');
  }

  function sameOriginSocket(socketUrl, deviceId, protocol) {
    var raw = socketUrl || ('/ws/remote/' + protocol + '/' + deviceId);
    var parsed = new URL(raw, global.location.href);
    if (parsed.origin !== global.location.origin) {
      throw new Error('socketUrl must be same-origin');
    }
    if (!socketPattern(protocol).test(parsed.pathname)
        || parsed.search || parsed.hash) {
      throw new Error('socketUrl must be /ws/remote/' + protocol
        + '/<device_id>');
    }
    return parsed.pathname;
  }

  function mount(el, opts) {
    if (!el || typeof el.appendChild !== 'function') {
      throw new TypeError('mount requires a container element');
    }
    opts = opts || {};
    var protocol = String(opts.protocol || '');
    if (!/^[a-z]+$/.test(protocol)) {
      throw new TypeError('protocol must be a lower-case name');
    }
    var deviceId = Number(opts.deviceId);
    if (!Number.isInteger(deviceId) || deviceId <= 0) {
      throw new TypeError('deviceId must be a positive integer');
    }
    var socketPath = sameOriginSocket(opts.socketUrl, deviceId, protocol);
    var labels = opts.labels || {};
    var requestedPin = opts.pin;
    if (requestedPin === undefined && typeof el.getAttribute === 'function') {
      requestedPin = opts.pinAttribute
        ? el.getAttribute(opts.pinAttribute) : undefined;
    }
    var pin = resolvePin(requestedPin, {
      defaultPin: opts.defaultPin,
      label: opts.pinLabel || protocol
    });

    var canvas = document.createElement('canvas');
    canvas.className = opts.canvasClass || 'remote-canvas';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', opts.canvasAriaLabel || 'Remote desktop');
    canvas.tabIndex = 0;
    canvas.width = Math.max(1, Math.floor(el.clientWidth || 640));
    canvas.height = Math.max(1, Math.floor(el.clientHeight || 480));

    var status = document.createElement('div');
    status.className = opts.statusClass || 'remote-status';
    status.setAttribute('role', 'status');
    status.textContent = labels.connecting || 'Connecting to remote session…';

    el.appendChild(canvas);
    el.appendChild(status);

    var context = canvas.getContext('2d');
    var ws = null;
    var disposed = false;
    var reconnectTimer = null;
    var reconnects = 0;
    var sentBytes = 0;
    var droppedInput = 0;
    var textEncoder = encoder();

    function drawStatus(message, tone) {
      if (!context) {
        return;
      }
      var width = canvas.width;
      var height = canvas.height;
      context.fillStyle = '#0b1220';
      context.fillRect(0, 0, width, height);
      context.fillStyle = tone === 'error' ? '#ff8a8a' : '#c7d2e5';
      context.font = '14px sans-serif';
      context.textAlign = 'center';
      context.textBaseline = 'middle';
      context.fillText(message, width / 2, height / 2);
    }

    function setStatus(message, tone) {
      status.textContent = message;
      drawStatus(message, tone);
    }

    function sendEvent(payload) {
      if (!textEncoder || !ws || ws.readyState !== OPEN) {
        return false;
      }
      var body = JSON.stringify(payload);
      var size = textEncoder.encode(body).byteLength;
      if (ws.bufferedAmount + size > OUTBOUND_HIGH_WATER) {
        // Backpressure: drop this event instead of growing an unbounded
        // browser buffer. Mouse moves are safe to lose; the next one wins.
        droppedInput += 1;
        return false;
      }
      ws.send(body);
      sentBytes += size;
      return true;
    }

    function syncSize() {
      var width = Math.max(1, Math.floor(el.clientWidth || canvas.width));
      var height = Math.max(1, Math.floor(el.clientHeight || canvas.height));
      if (width === canvas.width && height === canvas.height) {
        return;
      }
      canvas.width = width;
      canvas.height = height;
      drawStatus(status.textContent, 'normal');
      sendEvent({ kind: EVENTS.resize, width: width, height: height });
    }

    function requestResize(width, height) {
      if (!Number.isInteger(width) || !Number.isInteger(height)
          || width <= 0 || height <= 0
          || width > MAX_RESIZE || height > MAX_RESIZE) {
        throw new RangeError('resize dimensions are out of range');
      }
      canvas.width = width;
      canvas.height = height;
      drawStatus(status.textContent, 'normal');
      return sendEvent({ kind: EVENTS.resize, width: width, height: height });
    }

    function onKey(event) {
      // Only forward while the canvas owns focus, so page shortcuts stay put.
      if (document.activeElement !== canvas) {
        return;
      }
      if (event.type === 'keydown' && event.key === 'Tab') {
        return; // never trap focus
      }
      sendEvent({
        kind: EVENTS.key,
        action: event.type,
        key: event.key,
        code: event.code,
        repeat: !!event.repeat,
        alt: event.altKey,
        ctrl: event.ctrlKey,
        meta: event.metaKey,
        shift: event.shiftKey
      });
      if (event.type === 'keydown' && event.key.length === 1) {
        event.preventDefault();
      }
    }

    function onPointer(event) {
      var rect = canvas.getBoundingClientRect();
      sendEvent({
        kind: EVENTS.pointer,
        action: event.type,
        x: Math.round(event.clientX - rect.left),
        y: Math.round(event.clientY - rect.top),
        button: event.button || 0,
        buttons: event.buttons || 0,
        deltaY: event.deltaY || 0
      });
      if (event.type === 'mousedown' || event.type === 'contextmenu') {
        event.preventDefault();
      }
    }

    function onScroll(event) {
      onPointer(event);
    }

    function scheduleReconnect() {
      if (disposed || reconnects >= MAX_RECONNECTS) {
        return;
      }
      var delay = Math.min(RECONNECT_MAX_MS,
        RECONNECT_BASE_MS * Math.pow(2, reconnects));
      reconnects += 1;
      reconnectTimer = global.setTimeout(connect, delay);
    }

    var api = null;

    function connect() {
      if (disposed) {
        return;
      }
      reconnectTimer = null;
      setStatus(labels.connecting || 'Connecting to remote session…', 'normal');
      ws = new WebSocket(socketPath);
      ws.binaryType = 'arraybuffer';

      ws.onopen = function () {
        reconnects = 0;
        setStatus(labels.waiting || 'Connected. Waiting for the decoder…',
          'normal');
        syncSize();
        if (typeof opts.onOpen === 'function') {
          opts.onOpen(api);
        }
      };

      ws.onmessage = function (event) {
        // Inbound frames are consumed as the browser delivers them; there is
        // no client-side queue. A protocol slice's decoder replaces this.
        if (status.textContent.indexOf('Connected') === 0) {
          setStatus(labels.receiving || 'Connected. Receiving remote bytes.',
            'normal');
        }
        if (typeof opts.onMessage === 'function') {
          opts.onMessage(event, api);
        }
      };

      ws.onerror = function () {
        setStatus(labels.error || 'Remote session connection error.', 'error');
      };

      ws.onclose = function (event) {
        ws = null;
        if (disposed) {
          return;
        }
        var handled = typeof opts.closeStatus === 'function'
          ? opts.closeStatus(event, api) : null;
        if (handled) {
          setStatus(handled.message, handled.tone || 'error');
          return;
        }
        var disposition = closeDisposition(event.code);
        if (!disposition.reconnect) {
          // Shared default for both slices: a session-cap refusal is terminal
          // and retrying cannot free a slot.
          setStatus(labels.tooManySessions || disposition.message,
            disposition.tone);
          return;
        }
        setStatus(labels.lost || 'Connection lost. Reconnecting…', 'error');
        scheduleReconnect();
      };
    }

    var resizeObserver = null;
    function teardownObserver() {
      if (resizeObserver) {
        resizeObserver.disconnect();
      } else {
        global.removeEventListener('resize', syncSize);
      }
    }

    function dispose() {
      if (disposed) {
        return;
      }
      disposed = true;
      if (reconnectTimer !== null) {
        global.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      teardownObserver();
      canvas.removeEventListener('keydown', onKey);
      canvas.removeEventListener('keyup', onKey);
      canvas.removeEventListener('mousemove', onPointer);
      canvas.removeEventListener('mousedown', onPointer);
      canvas.removeEventListener('mouseup', onPointer);
      canvas.removeEventListener('wheel', onScroll);
      canvas.removeEventListener('contextmenu', onPointer);
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        ws.close(1000, 'viewer disposed');
        ws = null;
      }
      if (typeof opts.teardown === 'function') {
        opts.teardown();
      }
      if (canvas.parentNode) {
        canvas.parentNode.removeChild(canvas);
      }
      if (status.parentNode) {
        status.parentNode.removeChild(status);
      }
    }

    api = {
      deviceId: deviceId,
      protocol: protocol,
      pin: pin,
      socketPath: socketPath,
      canvas: canvas,
      status: status,
      setStatus: setStatus,
      sendEvent: sendEvent,
      sendInput: sendEvent,
      syncSize: syncSize,
      requestResize: requestResize,
      stats: function () {
        return {
          reconnects: reconnects,
          sentBytes: sentBytes,
          droppedInput: droppedInput
        };
      },
      dispose: dispose
    };

    if (typeof opts.decorate === 'function') {
      opts.decorate(el, api);
    }

    if (typeof global.ResizeObserver === 'function') {
      resizeObserver = new global.ResizeObserver(syncSize);
      resizeObserver.observe(el);
    } else {
      global.addEventListener('resize', syncSize);
    }

    canvas.addEventListener('keydown', onKey);
    canvas.addEventListener('keyup', onKey);
    canvas.addEventListener('mousemove', onPointer);
    canvas.addEventListener('mousedown', onPointer);
    canvas.addEventListener('mouseup', onPointer);
    canvas.addEventListener('wheel', onScroll, { passive: false });
    canvas.addEventListener('contextmenu', onPointer);

    drawStatus(labels.connecting || 'Connecting to remote session…', 'normal');
    connect();

    return api;
  }

  global.RemoteViewerCore = {
    EVENTS: EVENTS,
    CLOSE_TOO_MANY_SESSIONS: CLOSE_TOO_MANY_SESSIONS,
    TOO_MANY_SESSIONS_MESSAGE: TOO_MANY_SESSIONS_MESSAGE,
    closeDisposition: closeDisposition,
    resolvePin: resolvePin,
    sameOriginSocket: sameOriginSocket,
    mount: mount
  };
}(window));
