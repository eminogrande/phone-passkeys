// MiniPasskey - isolated-world bridge (runs at document_start before page JS).
// Receives one private MessagePort from page.js, enforces iframe Permissions
// Policy, and relays WebAuthn ceremonies to background.js.
(() => {
  'use strict';
  if (!window.isSecureContext) return;
  if (location.protocol !== 'https:' && location.hostname !== 'localhost') return;

  const INIT = '__minipasskey_port_v1__';
  const ports = new Map();
  let pagePort = null;

  function policyAllowed(cmd) {
    if (window === window.top) return null;
    const fp = document.featurePolicy || document.permissionsPolicy;
    const feat = cmd === 'create' ? 'publickey-credentials-create' : 'publickey-credentials-get';
    if (fp && typeof fp.allowsFeature === 'function' && !fp.allowsFeature(feat)) {
      return `Permissions-Policy blocks ${feat} in this cross-origin frame.`;
    }
    if (cmd === 'create' && navigator.userActivation && !navigator.userActivation.isActive) {
      return 'Cross-origin passkey creation requires user activation.';
    }
    return null;
  }

  function reply(requestId, payload) {
    if (pagePort) pagePort.postMessage(Object.assign({ requestId }, payload));
  }

  function onPageMessage(ev) {
    const data = ev.data;
    if (!data || typeof data !== 'object') return;
    const requestId = String(data.requestId || '');
    if (!requestId) return;

    if (data.type === 'request') {
      const cmd = data.cmd === 'create' ? 'create' : 'get';
      const denied = policyAllowed(cmd);
      if (denied) {
        reply(requestId, { error: { name: 'NotAllowedError', message: denied } });
        return;
      }
      let bg;
      try {
        bg = browser.runtime.connect({ name: 'minipasskey-req' });
      } catch (e) {
        reply(requestId, { error: { name: 'NotAllowedError', message: 'MiniPasskey unavailable.' } });
        return;
      }
      ports.set(requestId, bg);
      bg.onMessage.addListener((msg) => {
        if (!ports.has(requestId)) return;
        ports.delete(requestId);
        reply(requestId, msg);
        try { bg.disconnect(); } catch (_) {}
      });
      bg.onDisconnect.addListener(() => {
        if (!ports.has(requestId)) return;
        ports.delete(requestId);
        reply(requestId, { error: { name: 'NotAllowedError', message: 'MiniPasskey disconnected.' } });
      });
      bg.postMessage({ type: 'start', requestId, cmd, publicKey: data.publicKey });
    } else if (data.type === 'cancel') {
      const bg = ports.get(requestId);
      if (bg) try { bg.postMessage({ type: 'cancel' }); } catch (_) {}
    }
  }

  function onInit(ev) {
    if (ev.source !== window || ev.data !== INIT || !ev.ports || ev.ports.length !== 1) return;
    window.removeEventListener('message', onInit);
    pagePort = ev.ports[0];
    pagePort.onmessage = onPageMessage;
  }
  window.addEventListener('message', onInit);
})();
