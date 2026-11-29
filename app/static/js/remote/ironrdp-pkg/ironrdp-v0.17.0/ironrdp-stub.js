/*
 * Placeholder for the pinned IronRDP dist/ entry point (Task 8).
 * Kept deliberately inert: no inline style, no worker, no dynamic code, and
 * no data: wasm. It exists so the same-origin load path and CSP can be
 * exercised before the real bundle is vendored.
 */
(function (global) {
  'use strict';
  global.IronRDPPackage = Object.freeze({
    pin: 'ironrdp-v0.17.0',
    status: 'unbuilt-stub',
    wasm: '/static/js/remote/ironrdp-pkg/ironrdp-v0.17.0/ironrdp-stub.wasm'
  });
}(window));
