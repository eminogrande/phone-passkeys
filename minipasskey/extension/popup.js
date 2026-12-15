'use strict';
const el = document.getElementById('status');
browser.runtime.sendNativeMessage('minipasskey', { type: 'ping' }).then((reply) => {
  const bt = !!(reply && reply.bluetooth);
  el.className = bt ? 'ok' : 'bad';
  el.textContent = `Host v${reply && reply.version ? reply.version : '?'} ready. Bluetooth: ${bt ? 'on' : 'off (turn on to scan phone passkeys)'}.`;
}).catch((err) => {
  el.className = 'bad';
  el.textContent = `Native host unreachable: ${err && err.message ? err.message : err}`;
});
