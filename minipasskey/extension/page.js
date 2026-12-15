// MiniPasskey - page-world WebAuthn hook (runs at document_start before page JS).
// Freezes native built-ins, transfers one private MessagePort to bridge.js so
// later site scripts cannot eavesdrop or spoof messages, and passes conditional
// autofill and non-WebAuthn calls directly to Firefox.
(() => {
  'use strict';
  if (!window.isSecureContext) return;
  if (location.protocol !== 'https:' && location.hostname !== 'localhost') return;
  if (typeof CredentialsContainer === 'undefined' || typeof PublicKeyCredential === 'undefined') return;

  const MARK = Symbol.for('minipasskey.installed');
  if (window[MARK]) return;
  Object.defineProperty(window, MARK, { value: true });

  // Snapshot built-ins before any page script executes (defends against prototype pollution).
  const proto = CredentialsContainer.prototype;
  const nativeGet = proto.get;
  const nativeCreate = proto.create;
  const nativeCaps = PublicKeyCredential.getClientCapabilities;
  const PKCProto = PublicKeyCredential.prototype;
  const AttestProto = AuthenticatorAttestationResponse.prototype;
  const AssertProto = AuthenticatorAssertionResponse.prototype;
  const DOMEx = DOMException;
  const Prom = Promise;
  const AB = ArrayBuffer;
  const isView = AB.isView;
  const U8 = Uint8Array;
  const objCreate = Object.create;
  const defProp = Object.defineProperty;
  const entries = Object.entries;
  const keys = Object.keys;
  const jsonParse = JSON.parse;
  const jsonStringify = JSON.stringify;
  const nativeAtob = atob;
  const nativeBtoa = btoa;
  const fromCharCode = String.fromCharCode;

  // Establish private MessageChannel to bridge.js (never broadcast to '*').
  const channel = new MessageChannel();
  const bridgePort = channel.port1;
  window.postMessage('__minipasskey_port_v1__', location.origin, [channel.port2]);

  function bytesToB64u(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return nativeBtoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64uToBuf(str) {
    if (typeof str !== 'string') return null;
    const pad = '='.repeat((4 - (str.length % 4)) % 4);
    const bin = nativeAtob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
    const out = new U8(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function toJson(v) {
    if (v === null || v === undefined) return v;
    if (v instanceof AB) return bytesToB64u(new U8(v));
    if (isView(v)) return bytesToB64u(new U8(v.buffer, v.byteOffset, v.byteLength));
    if (Array.isArray(v)) return v.map(toJson);
    const t = typeof v;
    if (t === 'function' || t === 'symbol') return undefined;
    if (t === 'object') {
      const out = {};
      for (const k of keys(v)) {
        const val = toJson(v[k]);
        if (val !== undefined) out[k] = val;
      }
      return out;
    }
    return v;
  }

  function defAttrs(obj, attrs) {
    for (const [k, v] of entries(attrs)) {
      defProp(obj, k, { value: v, enumerable: true, configurable: true, writable: false });
    }
  }

  function defMethods(obj, methods) {
    for (const [k, v] of entries(methods)) {
      defProp(obj, k, { value: v, enumerable: false, configurable: true, writable: true });
    }
  }

  function decodeExts(json) {
    const out = {};
    if (!json || typeof json !== 'object') return out;
    for (const [k, v] of entries(json)) out[k] = v;
    if (json.prf && typeof json.prf === 'object') {
      out.prf = {};
      if (json.prf.enabled !== undefined) out.prf.enabled = json.prf.enabled;
      if (json.prf.results) {
        out.prf.results = { first: b64uToBuf(json.prf.results.first) };
        if (json.prf.results.second !== undefined) out.prf.results.second = b64uToBuf(json.prf.results.second);
      }
    }
    if (json.largeBlob && typeof json.largeBlob === 'object') {
      out.largeBlob = Object.assign({}, json.largeBlob);
      if (typeof json.largeBlob.blob === 'string') out.largeBlob.blob = b64uToBuf(json.largeBlob.blob);
    }
    return out;
  }

  function buildCredential(cmd, c) {
    if (!c || typeof c !== 'object' || !c.response) throw new Error('empty credential');
    const r = c.response;
    const clientDataJSON = b64uToBuf(r.clientDataJSON);
    const authenticatorData = b64uToBuf(r.authenticatorData);
    let response;
    if (cmd === 'create') {
      const transports = Array.isArray(r.transports) ? r.transports.slice() : ['hybrid'];
      const pubKey = r.publicKey ? b64uToBuf(r.publicKey) : null;
      const alg = typeof r.publicKeyAlgorithm === 'number' ? r.publicKeyAlgorithm : -7;
      response = objCreate(AttestProto);
      defAttrs(response, { clientDataJSON, attestationObject: b64uToBuf(r.attestationObject) });
      defMethods(response, {
        getTransports() { return transports.slice(); },
        getAuthenticatorData() { return authenticatorData; },
        getPublicKey() { return pubKey; },
        getPublicKeyAlgorithm() { return alg; },
      });
    } else {
      response = objCreate(AssertProto);
      defAttrs(response, {
        clientDataJSON,
        authenticatorData,
        signature: b64uToBuf(r.signature),
        userHandle: r.userHandle ? b64uToBuf(r.userHandle) : null,
      });
    }

    const extResults = decodeExts(c.clientExtensionResults);
    const json = jsonParse(jsonStringify(c));
    if (!json.clientExtensionResults) json.clientExtensionResults = {};
    if (!json.authenticatorAttachment) json.authenticatorAttachment = 'cross-platform';

    const cred = objCreate(PKCProto);
    defAttrs(cred, {
      id: c.id,
      rawId: b64uToBuf(c.rawId),
      type: 'public-key',
      response,
      authenticatorAttachment: c.authenticatorAttachment || 'cross-platform',
    });
    defMethods(cred, {
      getClientExtensionResults() { return extResults; },
      toJSON() { return jsonParse(jsonStringify(json)); },
    });
    return cred;
  }

  const pending = new Map();
  let seq = 0;

  bridgePort.onmessage = (ev) => {
    const data = ev.data;
    if (!data || typeof data !== 'object') return;
    const settle = pending.get(data.requestId);
    if (!settle) return;
    pending.delete(data.requestId);
    settle(data);
  };

  function requestViaPhone(cmd, options, thisArg) {
    const publicKey = toJson(options.publicKey);
    const signal = options.signal;
    const requestId = `${++seq}-${Math.random().toString(36).slice(2, 10)}`;

    return new Prom((resolve, reject) => {
      if (signal && signal.aborted) {
        reject(signal.reason || new DOMEx('The operation was aborted.', 'AbortError'));
        return;
      }
      const onAbort = () => {
        if (!pending.has(requestId)) return;
        pending.delete(requestId);
        bridgePort.postMessage({ type: 'cancel', requestId });
        reject(signal.reason || new DOMEx('The operation was aborted.', 'AbortError'));
      };
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      pending.set(requestId, (msg) => {
        if (signal) signal.removeEventListener('abort', onAbort);
        if (msg.useNative) {
          try { resolve((cmd === 'get' ? nativeGet : nativeCreate).call(thisArg, options)); }
          catch (e) { reject(e); }
          return;
        }
        if (msg.error) {
          reject(new DOMEx(msg.error.message || 'Operation not allowed.', msg.error.name || 'NotAllowedError'));
          return;
        }
        try { resolve(buildCredential(cmd, msg.credential)); }
        catch (e) { reject(new DOMEx(`Credential build failed: ${e && e.message}`, 'UnknownError')); }
      });

      bridgePort.postMessage({ type: 'request', requestId, cmd, publicKey });
    });
  }

  function shouldIntercept(opts) {
    return !!(opts && typeof opts === 'object' && opts.publicKey && opts.mediation !== 'conditional');
  }

  defProp(proto, 'get', {
    configurable: true, enumerable: true, writable: true,
    value: function get(options) {
      return shouldIntercept(options) ? requestViaPhone('get', options, this) : nativeGet.apply(this, arguments);
    },
  });
  defProp(proto, 'create', {
    configurable: true, enumerable: true, writable: true,
    value: function create(options) {
      return shouldIntercept(options) ? requestViaPhone('create', options, this) : nativeCreate.apply(this, arguments);
    },
  });

  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Prom.resolve(true);
  PublicKeyCredential.getClientCapabilities = async function () {
    let caps = {};
    try { if (typeof nativeCaps === 'function') caps = await nativeCaps.call(PublicKeyCredential); } catch (_) {}
    return Object.assign({}, caps, {
      hybridTransport: true,
      relatedOrigins: true,
      passkeyPlatformAuthenticator: true,
      userVerifyingPlatformAuthenticator: true,
    });
  };
})();
