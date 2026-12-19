// MiniPasskey - background controller.
// Uses ONLY the browser-verified sender URL for origin/topOrigin, validates via
// the native host BEFORE opening the QR dialog, and enforces one request at a time.
'use strict';

const HOST_NAME = 'minipasskey';
const REQ_PORT = 'minipasskey-req';
const DLG_PORT = 'minipasskey-dlg';
let active = null;

function originOf(url) {
  try { return new URL(url).origin; } catch (_) { return null; }
}

function errReply(name, message) {
  return { error: { name, message } };
}

browser.runtime.onConnect.addListener((port) => {
  if (port.name === REQ_PORT) onRequestPort(port);
  else if (port.name === DLG_PORT) onDialogPort(port);
});

function onRequestPort(port) {
  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'start') startRequest(port, msg);
    else if (msg.type === 'cancel' && active && active.requestPort === port) {
      finish(active, errReply('AbortError', 'The operation was aborted.'));
    }
  });
  port.onDisconnect.addListener(() => {
    if (active && active.requestPort === port) finish(active, null);
  });
}

function startRequest(port, msg) {
  const sender = port.sender || {};
  const origin = originOf(sender.url);
  if (!origin || !(origin.startsWith('https://') || /^http:\/\/localhost(:\d+)?$/.test(origin))) {
    port.postMessage(errReply('SecurityError', 'Passkeys require https:// or http://localhost.'));
    return;
  }
  const topOrigin = sender.tab && sender.tab.url ? originOf(sender.tab.url) : origin;
  const crossOrigin = (sender.frameId || 0) > 0 && !!topOrigin && topOrigin !== origin;
  if (active) {
    port.postMessage(errReply('NotAllowedError', 'Another passkey request is already in progress.'));
    return;
  }

  let native;
  try {
    native = browser.runtime.connectNative(HOST_NAME);
  } catch (_) {
    port.postMessage({ useNative: true });
    return;
  }

  const req = {
    id: String(msg.requestId),
    cmd: msg.cmd === 'create' ? 'create' : 'get',
    origin,
    topOrigin: crossOrigin ? topOrigin : null,
    rpId: null,
    fido: null,
    state: 'starting',
    detail: null,
    requestPort: port,
    tabWindowId: sender.tab ? sender.tab.windowId : null,
    nativePort: native,
    dialogWindowId: null,
    dialogPort: null,
    hostResponded: false,
    done: false,
  };
  active = req;

  native.onMessage.addListener((m) => onNativeMessage(req, m));
  native.onDisconnect.addListener((p) => {
    if (req.done) return;
    if (!req.hostResponded) {
      finish(req, { useNative: true });
      return;
    }
    const err = p.error || browser.runtime.lastError;
    finish(req, errReply('NotAllowedError', (err && err.message) || 'Native host exited unexpectedly.'));
  });

  native.postMessage({
    type: 'start',
    id: req.id,
    cmd: req.cmd,
    origin,
    topOrigin: req.topOrigin || undefined,
    options: msg.publicKey && typeof msg.publicKey === 'object' ? msg.publicKey : {},
  });
}

async function openDialog(req) {
  if (req.done || req.dialogWindowId != null) return;
  try {
    const win = await browser.windows.create({
      url: browser.runtime.getURL('dialog.html'),
      type: 'popup',
      width: 420,
      height: 580,
    });
    req.dialogWindowId = win.id;
    if (req.done) closeDialog(req);
  } catch (_) {
    finish(req, errReply('NotAllowedError', 'Could not open passkey dialog.'));
  }
}

function onNativeMessage(req, m) {
  if (!m || typeof m !== 'object' || req.done) return;
  req.hostResponded = true;
  if (m.type === 'qr') {
    req.fido = m.fido;
    req.rpId = m.rpId; // host-validated rpId only
    req.state = 'waiting';
    req.detail = null;
    openDialog(req);
    pushDialog(req);
  } else if (m.type === 'state') {
    req.state = m.state;
    req.detail = m.detail || null;
    if (m.state === 'card-waiting') openDialog(req);
    pushDialog(req);
  } else if (m.type === 'card') {
    req.card = { available: !!m.available, reader: m.reader || null, detail: m.detail || '', remaining: m.remainingDiscoverableCredentials };
    pushDialog(req);
  } else if (m.type === 'result') {
    finish(req, { credential: m.credential }, true);
  } else if (m.type === 'error') {
    finish(req, errReply(m.name || 'NotAllowedError', m.message || 'Passkey operation failed.'));
  }
}

function snapshot(req) {
  return {
    type: 'update',
    cmd: req.cmd,
    rpId: req.rpId,
    origin: req.origin,
    topOrigin: req.topOrigin,
    fido: req.fido,
    state: req.state,
    detail: req.detail,
    card: req.card || null,
  };
}

function pushDialog(req) {
  if (req.dialogPort) {
    try { req.dialogPort.postMessage(snapshot(req)); } catch (_) {}
  }
}

function closeDialog(req) {
  const id = req.dialogWindowId;
  req.dialogWindowId = null;
  if (id != null) browser.windows.remove(id).catch(() => {});
}

function finish(req, reply, completed = false) {
  if (req.done) return;
  req.done = true;
  if (active === req) active = null;
  if (reply) {
    try { req.requestPort.postMessage(reply); } catch (_) {}
  }
  const native = req.nativePort;
  if (native) {
    if (!completed) {
      try { native.postMessage({ type: 'cancel', id: req.id }); } catch (_) {}
    }
    setTimeout(() => { try { native.disconnect(); } catch (_) {} }, 1200);
  }
  closeDialog(req);
  if (req.tabWindowId != null) {
    browser.windows.update(req.tabWindowId, { focused: true }).catch(() => {});
  }
}

function onDialogPort(port) {
  const req = active;
  if (!req || req.done) {
    try { port.postMessage({ type: 'close' }); } catch (_) {}
    return;
  }
  req.dialogPort = port;
  port.postMessage(snapshot(req));
  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object' || req.done) return;
    if (msg.type === 'cancel') finish(req, errReply('NotAllowedError', 'Passkey request cancelled.'));
    else if (msg.type === 'useSecurityKey') finish(req, { useNative: true });
    else if (msg.type === 'useCard' && req.nativePort && req.card && req.card.available) {
      req.state = 'card-waiting';
      req.detail = 'Touch the card and enter your PIN.';
      try { req.nativePort.postMessage({ type: 'transport', transport: 'card', id: req.id }); } catch (_) {}
      pushDialog(req);
    }
  });
  port.onDisconnect.addListener(() => {
    if (req.dialogPort === port) req.dialogPort = null;
    req.dialogWindowId = null;
    if (!req.done) finish(req, errReply('NotAllowedError', 'Passkey dialog closed.'));
  });
}
