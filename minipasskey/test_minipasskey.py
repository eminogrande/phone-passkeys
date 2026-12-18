#!/usr/bin/env python3
"""Comprehensive self-test suite for minipasskey host & extension."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import host
import card


def test_crypto_vectors() -> None:
    # NIST SP 800-38D AES-256-GCM Test Case 13 (empty plaintext)
    ct13 = host.aes256_gcm(b"\x00" * 32, b"\x00" * 12, b"", b"", True)
    assert ct13.hex() == "530f8afbc74536b9a963b4f1c4cb738b", ct13.hex()
    assert host.aes256_gcm(b"\x00" * 32, b"\x00" * 12, b"", ct13, False) == b""
    try:
        host.aes256_gcm(b"\x00" * 32, b"\x00" * 12, b"", bytes([ct13[0] ^ 1]) + ct13[1:], False)
        raise AssertionError("tampered GCM tag accepted")
    except ValueError:
        pass

    # NIST SP 800-38D AES-256-GCM Test Case 14 (16 zero bytes)
    ct14 = host.aes256_gcm(b"\x00" * 32, b"\x00" * 12, b"", b"\x00" * 16, True)
    assert ct14.hex() == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919", ct14.hex()
    assert host.aes256_gcm(b"\x00" * 32, b"\x00" * 12, b"", ct14, False) == b"\x00" * 16

    # NIST P-256 ECDH vector (matching snow v0.10 default.rs)
    priv = bytes.fromhex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433")
    peer_pub = bytes.fromhex(
        "04"
        "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"
        "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"
    )
    k = host.P256Key.from_raw_private(priv)
    assert k.ecdh(peer_pub).hex() == "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de"
    # Invalid off-curve point must be rejected
    try:
        k.ecdh(b"\x04" + b"\x00" * 64)
        raise AssertionError("invalid curve point accepted")
    except ValueError:
        pass
    k.close()

    # pxp HKDF test vectors (pxp/src/crypto.rs)
    ikm = bytes.fromhex("00112233445566778899aabbccddeeff")
    out_nosalt = host.cable_derive(ikm, b"", 1)
    assert out_nosalt.hex() == (
        "efafab5b2c84a11c80e3ad0770353138b414a859ccd3afcc99e3d3250dba6508"
        "4ede8e38e75432617c0ccae1ffe5d8143df0db0cd6d296f489419cd6411ee505"
    )
    salt = bytes.fromhex("ffeeddccbbaa998877665544332211")
    out_salt = host.cable_derive(ikm, salt, 1)
    assert out_salt.hex() == (
        "168cf3dd220a7907f8bac30f559be92a3b6d937fe5594beeaf1e50e35976b7d6"
        "54dd550e22ae4c801b9d1cdbf0d2b1472daa1328661eb889acae3023b7ffa509"
    )

    # digit_encode vector (pxp/src/digit_encode.rs)
    assert host.digit_encode(b"hello world") == "335311851610699281684828783"

    # tunnel domain decoding
    assert host.decode_tunnel_domain(0) == "cable.ua5v.com"
    assert host.decode_tunnel_domain(1) == "cable.auth.com"
    d256 = host.decode_tunnel_domain(256)
    assert d256.startswith("cable.") and d256.endswith((".com", ".org", ".net", ".info"))

    # trial_decrypt_advert with AES-256-ECB encrypt helper
    eid_key = bytes(range(64))
    plain = b"\x00" + bytes(range(1, 16))
    ctx = host._lc.EVP_CIPHER_CTX_new()
    try:
        host._chk(host._lc.EVP_CipherInit_ex(ctx, host._lc.EVP_aes_256_ecb(), None, eid_key[:32], None, 1), "enc")
        host._chk(host._lc.EVP_CIPHER_CTX_set_padding(ctx, 0), "nopad")
        buf, n1, n2 = host.create_string_buffer(32), host.c_int(0), host.c_int(0)
        host._chk(host._lc.EVP_CipherUpdate(ctx, buf, host.byref(n1), plain, 16), "upd")
        host._chk(host._lc.EVP_CipherFinal_ex(ctx, host.byref(buf, n1.value), host.byref(n2)), "fin")
        ct_blk = buf.raw[:16]
    finally:
        host._lc.EVP_CIPHER_CTX_free(ctx)
    tag4 = hmac.digest(eid_key[32:], ct_blk, "sha256")[:4]
    advert = ct_blk + tag4
    assert host.trial_decrypt_advert(eid_key, advert) == plain
    assert host.trial_decrypt_advert(eid_key, advert + b"\xa1\x01\x19\x12\x34") == plain
    assert host.trial_decrypt_advert(eid_key, advert[:-1] + bytes([advert[-1] ^ 1])) is None
    assert host.trial_decrypt_advert(eid_key, advert[:19]) is None
    print("[ok] crypto & caBLE test vectors")


def test_noise_knpsk0_handshake() -> None:
    static_i = host.P256Key()
    psk = secrets.token_bytes(32)
    init = host.NoiseKNpsk0Initiator(static_i, psk, b"\x01")
    msg1 = init.write_message_1()
    assert len(msg1) == 65 + 16

    # Independent responder implementation for Noise_KNpsk0_P256_AESGCM_SHA256
    ck = h = b"Noise_KNpsk0_P256_AESGCM_SHA256\x00"
    def mix_h(d: bytes) -> None:
        nonlocal h
        h = hashlib.sha256(h + d).digest()
    def hkdf(ikm: bytes, n: int) -> list[bytes]:
        t = hmac.digest(ck, ikm, "sha256")
        o1 = hmac.digest(t, b"\x01", "sha256")
        o2 = hmac.digest(t, o1 + b"\x02", "sha256")
        return [o1, o2] if n == 2 else [o1, o2, hmac.digest(t, o2 + b"\x03", "sha256")]
    mix_h(b"\x01")
    mix_h(static_i.pub65)
    # Read msg 1: -> psk, e
    ck, th, k = hkdf(psk, 3)
    mix_h(th)
    ie_pub, m1_ct = msg1[:65], msg1[65:]
    mix_h(ie_pub)
    ck, k = hkdf(ie_pub, 2)
    assert host.NoiseCipher(k).decrypt(h, m1_ct) == b""
    mix_h(m1_ct)
    # Write msg 2: <- e, ee, se
    re = host.P256Key()
    mix_h(re.pub65)
    ck, k = hkdf(re.pub65, 2)
    ck, k = hkdf(re.ecdh(ie_pub), 2)
    ck, k = hkdf(re.ecdh(static_i.pub65), 2)
    m2_ct = host.NoiseCipher(k).encrypt(h, b"")
    mix_h(m2_ct)
    msg2 = re.pub65 + m2_ct
    rk_recv, rk_send = hkdf(b"", 2)
    r_recv, r_send = host.NoiseCipher(rk_recv), host.NoiseCipher(rk_send)

    i_send, i_recv = init.read_message_2(msg2)
    for idx in range(5):
        p_in = f"ctap-req-{idx}".encode()
        assert r_recv.decrypt(b"", i_send.encrypt(b"", p_in)) == p_in
        p_out = f"ctap-resp-{idx}".encode()
        assert i_recv.decrypt(b"", r_send.encrypt(b"", p_out)) == p_out

    # Tampered message 2 must fail
    init_bad = host.NoiseKNpsk0Initiator(static_i, psk, b"\x01")
    init_bad.write_message_1()
    try:
        init_bad.read_message_2(msg2[:-1] + bytes([msg2[-1] ^ 1]))
        raise AssertionError("tampered Noise msg2 accepted")
    except host.ProtocolError as e:
        assert e.retryable
    re.close()
    static_i.close()
    print("[ok] Noise_KNpsk0_P256_AESGCM_SHA256 initiator <-> responder")


def test_cbor_and_ctap2() -> None:
    # Canonical map sorting: 1, 2, -1, "a", "z", "aa"
    m = {"aa": 1, "z": 2, "a": 3, -1: 4, 2: 5, 1: 6}
    enc = host.cbor_encode(m)
    assert host.cbor_decode(enc) == m
    # Verify exact CTAP2 canonical key order in encoded bytes
    assert enc.startswith(b"\xa6\x01\x06\x02\x05\x20\x04\x61a\x03\x61z\x02\x62aa\x01")
    # Reject trailing bytes & deep nesting
    for bad in (enc + b"\x00", b"\x81" * 40 + b"\x00", b"\x9f\xff"):
        try:
            host.cbor_decode(bad)
            raise AssertionError(f"bad CBOR accepted: {bad!r}")
        except ValueError:
            pass

    # MakeCredential + GetAssertion formatting with PRF + largeBlob + rpIdHash check
    rp_id = "example.com"
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    info = {1: ["FIDO_2_1"], 2: ["prf", "largeBlob"], 4: {"rk": True, "uv": True}, 9: ["hybrid", "internal"]}
    cd_json = host.build_client_data("create", host.b64u_enc(b"chal-123"), "https://example.com", None)
    cd_hash = hashlib.sha256(cd_json).digest()
    create_opts = {
        "rp": {"id": rp_id, "name": "Example"},
        "user": {"id": host.b64u_enc(b"uid-1"), "name": "alice", "displayName": "Alice"},
        "challenge": host.b64u_enc(b"chal-123"),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {"residentKey": "preferred", "userVerification": "preferred"},
        "extensions": {"prf": {"eval": {"first": host.b64u_enc(b"s1")}}, "largeBlob": {"support": "preferred"}, "credProps": True},
    }
    cmd_byte, ctap_req = host.build_ctap_request("create", rp_id, cd_hash, create_opts, info)
    assert cmd_byte == 0x01 and ctap_req[7] == {"rk": True, "uv": True}
    assert ctap_req[6]["largeBlob"] == {"support": "preferred"}
    assert ctap_req[6]["prf"]["eval"]["first"] == hashlib.sha256(b"WebAuthn PRF\x00s1").digest()

    # Fake ES256 attested authData
    kp = host.P256Key()
    cose_pub = host.cbor_encode({1: 2, 3: -7, -1: 1, -2: kp.pub65[1:33], -3: kp.pub65[33:65]})
    cred_id = b"cred-id-bytes"
    auth_data = rp_hash + bytes([0x45]) + struct.pack("!I", 1) + (b"\x00" * 16) + struct.pack("!H", len(cred_id)) + cred_id + cose_pub
    ctap_resp = {
        1: "none", 2: auth_data, 3: {},
        6: {"prf": {"enabled": True, "results": {"first": b"\xaa" * 32}}, "largeBlob": {"supported": True}},
    }
    out = host.format_ctap_response("create", rp_id, cd_json, create_opts, info, ctap_resp)
    assert out["id"] == host.b64u_enc(cred_id)
    assert host.b64u_dec(out["response"]["publicKey"]) == host.SPKI_P256 + kp.pub65
    assert out["response"]["publicKeyAlgorithm"] == -7
    assert out["clientExtensionResults"]["prf"]["enabled"] is True
    assert out["clientExtensionResults"]["largeBlob"] == {"supported": True}
    assert out["clientExtensionResults"]["credProps"] == {"rk": True}
    kp.close()

    # GetAssertion with native largeBlob read + deflate bomb check
    payload = b'{"apple":"trust-key"}'
    get_opts = {"challenge": host.b64u_enc(b"c2"), "rpId": rp_id, "extensions": {"largeBlob": {"read": True}}}
    cd_get = host.build_client_data("get", get_opts["challenge"], "https://example.com", None)
    ga_resp = {
        1: {"type": "public-key", "id": cred_id},
        2: rp_hash + bytes([0x05]) + struct.pack("!I", 2),
        3: b"sig-bytes",
        4: {"id": b"uid-1"},
        8: {"largeBlob": {"blob": host._deflate(payload), "originalSize": len(payload)}},
    }
    ga_out = host.format_ctap_response("get", rp_id, cd_get, get_opts, info, ga_resp)
    assert host.b64u_dec(ga_out["clientExtensionResults"]["largeBlob"]["blob"]) == payload
    # rpIdHash mismatch MUST fail with SecurityError
    bad_ga = {**ga_resp, 2: b"\xff" * 32 + bytes([0x05]) + struct.pack("!I", 2)}
    try:
        host.format_ctap_response("get", rp_id, cd_get, get_opts, info, bad_ga)
        raise AssertionError("rpIdHash mismatch accepted")
    except host.ProtocolError as e:
        assert e.name == "SecurityError"
    # Decompression bomb rejected
    bomb = host._deflate(b"\x00" * (2 * 1024 * 1024))
    assert host._inflate(bomb, None) is None
    print("[ok] CBOR, CTAP2 makeCredential/getAssertion, PRF, largeBlob & rpIdHash")


def test_psl_and_ssrf() -> None:
    psl = host.PublicSuffixMatcher()
    assert host.validate_rp_id("https://accounts.google.com", "google.com", psl) == "google.com"
    assert host.validate_rp_id("https://example.co.uk", "example.co.uk", psl) == "example.co.uk"
    assert host.validate_rp_id("http://localhost:8080", "localhost", psl) == "localhost"
    for origin, rpid in (
        ("https://alice.github.io", "github.io"),
        ("https://example.co.uk", "co.uk"),
        ("https://evil.com", "127.0.0.1"),
        ("http://example.com", "example.com"),
        ("https://evil.com", "google.com/foo"),
    ):
        try:
            host.validate_rp_id(origin, rpid, psl)
            raise AssertionError(f"should reject {origin} -> {rpid}")
        except host.ProtocolError as e:
            assert e.name == "SecurityError"

    # SSRF guard blocks loopback, private, link-local
    for blocked in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"):
        try:
            host._connect_public_tls(blocked, 443, 1.0)
            raise AssertionError(f"SSRF allowed {blocked}")
        except host.ProtocolError as e:
            assert e.name == "SecurityError"
    print("[ok] PSL validation & SSRF protection")


def test_native_host_stdio() -> None:
    def send(proc: subprocess.Popen[bytes], obj: dict) -> None:
        b = json.dumps(obj).encode()
        assert proc.stdin is not None
        proc.stdin.write(struct.pack("@I", len(b)) + b)
        proc.stdin.flush()

    def recv(proc: subprocess.Popen[bytes]) -> dict:
        assert proc.stdout is not None
        hdr = proc.stdout.read(4)
        assert len(hdr) == 4
        (ln,) = struct.unpack("@I", hdr)
        return json.loads(proc.stdout.read(ln).decode())

    env = dict(os.environ, MINIPASSKEY_CARD="off")
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "host.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    send(proc, {"type": "ping"})
    pong = recv(proc)
    assert pong["type"] == "pong" and pong["version"] == host.VERSION, pong
    assert pong["bluetooth"] is (host._bluez_adapter() is not None), pong
    assert pong["card"] is False, pong
    bluetooth = bool(pong["bluetooth"])

    # Spoofed rpId rejected BEFORE any QR is emitted
    send(proc, {"type": "start", "id": "bad1", "cmd": "get", "origin": "https://alice.github.io", "options": {"challenge": "AAAA", "rpId": "github.io"}})
    err = recv(proc)
    assert err["type"] == "error" and err["name"] == "SecurityError", err

    # Valid start -> emits QR with validated rpId + starts real BLE scan -> clean cancel
    if not bluetooth:
        proc.stdin.close()
        assert proc.wait(timeout=5) == 0
        print("[ok] native host stdio (ping, spoofed rpId rejected; BLE/QR path skipped: no adapter)")
        return
    send(proc, {"type": "start", "id": "ok1", "cmd": "get", "origin": "https://webauthn.io", "options": {"challenge": "AAAA", "rpId": "webauthn.io"}})
    seen = []
    for _ in range(5):
        msg = recv(proc)
        seen.append(msg)
        if msg["type"] == "qr":
            break
    qr = seen[-1]
    assert qr["type"] == "qr", seen
    assert qr["fido"].startswith("FIDO:/") and qr["rpId"] == "webauthn.io" and qr["origin"] == "https://webauthn.io", qr
    card_msgs = [m for m in seen if m["type"] == "card"]
    assert card_msgs == [{"type": "card", "id": "ok1", "available": False, "reader": None, "detail": "card transport disabled", "remainingDiscoverableCredentials": None}], card_msgs
    st = recv(proc)
    assert st["type"] == "state" and st["state"] == "waiting", st
    send(proc, {"type": "cancel", "id": "ok1"})
    ab = recv(proc)
    assert ab["type"] == "error" and ab["name"] == "AbortError", ab
    assert proc.stdin is not None
    proc.stdin.close()
    assert proc.wait(timeout=5) == 0
    print(f"[ok] live native host stdio (QR len={len(qr['fido'])}, Bluetooth=True, clean BLE cancel)")


def test_extension_js_and_qr() -> None:
    node = next(
        (p for p in (
            os.environ.get("NODE"),
            "/root/.local/share/pi-node/current/bin/node",
            "/home/em/.local/share/pi-node/current/bin/node",
            "/usr/bin/node",
        ) if p and os.path.exists(p)),
        "node",
    )
    ext = os.path.join(HERE, "extension")
    script = r"""
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

// 1. Test dialog.js ISO/IEC 18004 QR encoder by independently decoding the matrix!
const dialogSrc = readFileSync('/usr/local/lib/minipasskey/extension/dialog.js', 'utf8');
const ctx = vm.createContext({ Uint8Array, Array, Math, parseInt, Infinity, RegExp, Error });
const qrMod = vm.runInContext(dialogSrc + '; ({ QR_SPEC, GF_EXP, gfMul, ALNUM, buildQrMatrix })', ctx);

function verifyQrMatrix(uri) {
  const mat = qrMod.buildQrMatrix(uri);
  const size = mat.length;
  const ver = (size - 17) / 4;
  assert.ok(Number.isInteger(ver) && ver >= 1 && ver <= 10, `bad version ${ver}`);

  // Check all 3 finder patterns (7x7) + dark module
  for (const [fr, fc] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let r = 0; r < 7; r++) for (let c = 0; c < 7; c++) {
      const exp = (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4)) ? 1 : 0;
      assert.equal(mat[fr + r][fc + c], exp, `finder mismatch at ${fr+r},${fc+c}`);
    }
  }
  assert.equal(mat[size - 8][8], 1, 'dark module');

  // Read & validate both copies of format info
  let f1 = 0;
  for (let i = 0; i <= 5; i++) f1 = (f1 << 1) | mat[8][i];
  f1 = (f1 << 1) | mat[8][7];
  f1 = (f1 << 1) | mat[8][8];
  f1 = (f1 << 1) | mat[7][8];
  for (let i = 5; i >= 0; i--) f1 = (f1 << 1) | mat[i][8];
  let f2 = 0;
  for (let i = 0; i < 7; i++) f2 = (f2 << 1) | mat[size - 1 - i][8];
  for (let i = 7; i >= 0; i--) f2 = (f2 << 1) | mat[8][size - 1 - i];
  assert.equal(f1, f2, 'format copies disagree');
  const rawFmt = f1 ^ 0x5412;
  const eccLevel = (rawFmt >>> 13) & 3;
  const mask = (rawFmt >>> 10) & 7;
  assert.equal(eccLevel, 0, 'ECC level must be M (00)');
  // Verify BCH(15,5) syndrome == 0
  let syn = rawFmt;
  for (let i = 14; i >= 10; i--) if ((syn >>> i) & 1) syn ^= 0x537 << (i - 10);
  assert.equal(syn, 0, 'format BCH error');

  // Reconstruct function mask and unmask data bits
  const spec = qrMod.QR_SPEC[ver - 1];
  const aligns = spec[7];
  const func = Array.from({ length: size }, () => new Uint8Array(size));
  const mark = (r, c) => { if (r >= 0 && c >= 0 && r < size && c < size) func[r][c] = 1; };
  for (const [fr, fc] of [[0, 0], [0, size - 7], [size - 7, 0]])
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) mark(fr + dr, fc + dc);
  for (let i = 8; i < size - 8; i++) { mark(6, i); mark(i, 6); }
  mark(size - 8, 8);
  for (const ar of aligns) for (const ac of aligns) if (!func[ar][ac])
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) mark(ar + dr, ac + dc);
  for (let i = 0; i <= 8; i++) { mark(8, i); mark(i, 8); }
  for (let i = 0; i < 8; i++) { mark(8, size - 1 - i); mark(size - 1 - i, 8); }
  if (ver >= 7) {
    for (let i = 0; i < 18; i++) { mark(Math.floor(i / 3), size - 11 + (i % 3)); mark(size - 11 + (i % 3), Math.floor(i / 3)); }
  }

  const maskFn = [
    (r, c) => (r + c) % 2 === 0, (r, c) => r % 2 === 0, (r, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ][mask];

  const bits = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (!func[r][c]) bits.push(mat[r][c] ^ (maskFn(r, c) ? 1 : 0));
      }
    }
  }
  const cw = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    cw.push(v);
  }
  const [, totalData, ecLen, g1B, g1D, g2B, g2D] = spec;
  const blocks = Array.from({ length: g1B + g2B }, (_, i) => ({ data: [], ec: [], cap: i < g1B ? g1D : g2D }));
  let p = 0;
  for (let i = 0; i < Math.max(g1D, g2D); i++) for (const b of blocks) if (i < b.cap) b.data.push(cw[p++]);
  for (let i = 0; i < ecLen; i++) for (const b of blocks) b.ec.push(cw[p++]);
  // Verify Reed-Solomon syndromes == 0 for every block
  for (const b of blocks) {
    const poly = [...b.data, ...b.ec];
    for (let root = 0; root < ecLen; root++) {
      let acc = 0;
      for (const coef of poly) acc = qrMod.gfMul(acc, qrMod.GF_EXP[root]) ^ coef;
      assert.equal(acc, 0, `RS syndrome non-zero at root ${root}`);
    }
  }
  // Decode Alphanumeric + Numeric segments back to original URI
  const dataBits = [];
  for (const b of blocks) for (const byte of b.data) for (let i = 7; i >= 0; i--) dataBits.push((byte >>> i) & 1);
  let bi = 0;
  const read = (n) => { let v = 0; for (let i = 0; i < n; i++) v = (v << 1) | dataBits[bi++]; return v; };
  let decoded = '';
  while (bi + 4 <= dataBits.length) {
    const mode = read(4);
    if (mode === 0) break;
    if (mode === 0b0010) {
      const len = read(ver < 10 ? 9 : 11);
      for (let i = 0; i < len; i += 2) {
        if (i + 1 < len) { const v = read(11); decoded += qrMod.ALNUM[Math.floor(v / 45)] + qrMod.ALNUM[v % 45]; }
        else decoded += qrMod.ALNUM[read(6)];
      }
    } else if (mode === 0b0001) {
      const len = read(ver < 10 ? 10 : 12);
      for (let i = 0; i < len; i += 3) {
        const rem = Math.min(3, len - i);
        const v = read(rem === 3 ? 10 : rem === 2 ? 7 : 4);
        decoded += String(v).padStart(rem, '0');
      }
    } else throw new Error(`unexpected mode ${mode}`);
  }
  assert.equal(decoded, uri, 'decoded QR URI mismatch');
}

// Test multiple realistic FIDO URI lengths (V5, V6, V7, V8, V10)
for (const n of [150, 165, 195, 240, 320]) {
  console.log('QR', n);
  verifyQrMatrix('FIDO:/' + '0123456789'.repeat(Math.ceil(n / 10)).slice(0, n));
}
console.log('QR done');

// 2. Test page.js + bridge.js private MessageChannel & WebAuthn behavior
const bridgeSrc = readFileSync('/usr/local/lib/minipasskey/extension/bridge.js', 'utf8');
const pageSrc = readFileSync('/usr/local/lib/minipasskey/extension/page.js', 'utf8');

const winListeners = [];
let bgHandler = null;
const fakeWindow = {
  isSecureContext: true,
  location: { protocol: 'https:', hostname: 'webauthn.io', origin: 'https://webauthn.io' },
  addEventListener: (t, fn) => { if (t === 'message') winListeners.push(fn); },
  removeEventListener: (t, fn) => { const idx = winListeners.indexOf(fn); if (idx >= 0) winListeners.splice(idx, 1); },
  postMessage: (data, targetOrigin, ports) => {
    assert.equal(targetOrigin, 'https://webauthn.io', 'must NOT broadcast to *');
    for (const fn of [...winListeners]) fn({ source: fakeWindow, data, ports });
  },
};
fakeWindow.top = fakeWindow;
fakeWindow.window = fakeWindow;

class CredentialsContainer {
  get(o) { return Promise.resolve({ native: 'get', o }); }
  create(o) { return Promise.resolve({ native: 'create', o }); }
}
class PublicKeyCredential {
  static isUserVerifyingPlatformAuthenticatorAvailable() { return Promise.resolve(false); }
  static getClientCapabilities() { return Promise.resolve({ conditionalGet: true, hybridTransport: false }); }
}
class AuthenticatorAttestationResponse {}
class AuthenticatorAssertionResponse {}
const nav = { credentials: Object.create(CredentialsContainer.prototype) };

const fakeBrowser = {
  runtime: {
    connect: () => {
      const msgLs = [], discLs = [];
      const port = {
        onMessage: { addListener: (f) => msgLs.push(f) },
        onDisconnect: { addListener: (f) => discLs.push(f) },
        postMessage: (m) => bgHandler(m, (r) => msgLs.forEach((f) => f(r))),
        disconnect: () => {},
      };
      return port;
    },
  },
};

const env = vm.createContext({
  ...fakeWindow,
  window: fakeWindow,
  navigator: nav,
  document: {},
  browser: fakeBrowser,
  CredentialsContainer, PublicKeyCredential, AuthenticatorAttestationResponse, AuthenticatorAssertionResponse,
  DOMException, Promise, ArrayBuffer, Uint8Array, Map, Object, Array, JSON, Math, String, Symbol, Error,
  atob, btoa, MessageChannel,
});

vm.runInContext(bridgeSrc, env);
assert.equal(winListeners.length, 1);
vm.runInContext(pageSrc, env);
assert.equal(winListeners.length, 0, 'window message listener must be removed after MessagePort handshake');

// Conditional mediation passes through natively
const cond = await nav.credentials.get({ publicKey: { challenge: new Uint8Array([1]) }, mediation: 'conditional' });
assert.equal(cond.native, 'get');

// Normal get goes over private MessagePort -> bgHandler -> rebuilds PublicKeyCredential
bgHandler = (m, send) => {
  assert.equal(m.type, 'start');
  assert.equal(m.cmd, 'get');
  assert.equal(m.publicKey.rpId, 'webauthn.io');
  send({
    credential: {
      id: 'AQID', rawId: 'AQID', type: 'public-key', authenticatorAttachment: 'cross-platform',
      response: { clientDataJSON: 'e30', authenticatorData: 'AAAA', signature: 'BBBB', userHandle: 'CCCC' },
      clientExtensionResults: { prf: { results: { first: 'DDDD' } } },
    },
  });
};
const cred = await nav.credentials.get({ publicKey: { challenge: new Uint8Array([1, 2, 3]), rpId: 'webauthn.io' } });
assert.ok(cred instanceof PublicKeyCredential);
assert.ok(cred.response instanceof AuthenticatorAssertionResponse);
assert.equal(cred.id, 'AQID');
assert.equal(new Uint8Array(cred.getClientExtensionResults().prf.results.first).length, 3);

// Cross-origin iframe blocked by Permissions Policy
fakeWindow.top = {};
env.document.featurePolicy = { allowsFeature: () => false };
await assert.rejects(
  nav.credentials.get({ publicKey: { challenge: new Uint8Array([1]) } }),
  (e) => e instanceof DOMException && e.name === 'NotAllowedError'
);
console.log('[ok] dialog.js QR decode + RS check (V5..V10) & page.js/bridge.js tests');
process.exit(0);
"""
    script = script.replace("/usr/local/lib/minipasskey/extension", ext)
    with tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False) as f:
        f.write(script)
        path = f.name
    try:
        try:
            r = subprocess.run([node, path], capture_output=True, text=True, check=False, timeout=15)
        except subprocess.TimeoutExpired as e:
            raise AssertionError(f"Node test timed out; stdout={e.stdout!r}; stderr={e.stderr!r}")
        if r.returncode != 0:
            raise AssertionError(f"Node test failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        print(r.stdout.strip())
    finally:
        os.unlink(path)


class _FakeReader:
    """Reassembles chained CTAP APDUs and answers with canned responses."""

    def __init__(self, answers, handler=None):
        self.answers = list(answers)
        self.handler = handler
        self.apdus = []
        self.body = b""
        self.last_body = b""
        self.entered = False
        self.exited = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, *exc):
        self.exited = True
        return False

    def transmit(self, apdu):
        self.apdus.append(apdu)
        assert apdu[1] == 0x10, apdu.hex()
        assert apdu[4] == len(apdu) - 6 and len(apdu) - 6 <= card.MAX_CHUNK, apdu.hex()
        self.body += apdu[5:-1]
        if apdu[0] == 0x80:
            self.body, self.last_body = b"", self.body
            return self.handler(self.last_body) if self.handler else self.answers.pop(0)
        assert apdu[0] == 0x90, apdu.hex()
        return b"", 0x9000


def _cbor_resp(obj) -> tuple[bytes, int]:
    return b"\x00" + host.cbor_encode(obj), 0x9000


def _auth_data(rp_id: str, flags: int, counter: int = 7, cred_id: bytes = b"", cose: dict | None = None,
               ext: dict | None = None) -> bytes:
    ad = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack("!I", counter)
    if flags & 0x40:
        ad += b"\x00" * 16 + struct.pack("!H", len(cred_id)) + cred_id + host.cbor_encode(cose or {})
    if flags & 0x80:
        ad += host.cbor_encode(ext or {})
    return ad


def _card_cose(alg: int = -7) -> dict:
    k = host.P256Key()
    try:
        return {1: 2, 3: alg, -1: 1, -2: k.pub65[1:33], -3: k.pub65[33:65]}
    finally:
        k.close()


def test_card_transport() -> None:
    payload = host.cbor_encode({1: b"\x01" * 32, 2: {"id": "example.com"}})
    reader = _FakeReader([_cbor_resp({1: "packed", 3: {"sig": b"\xaa"}})])

    out = card.send_ctap(reader, card.CTAP_MAKE_CREDENTIAL, payload)

    assert out == {1: "packed", 3: {"sig": b"\xaa"}}
    assert reader.last_body == bytes([card.CTAP_MAKE_CREDENTIAL]) + payload
    assert len(reader.apdus) == 1 and reader.apdus[0][0] == 0x80

    # A request larger than one chunk is chained: 0x90 for all but the last APDU.
    big = host.cbor_encode({1: b"\x02" * 600})
    reader = _FakeReader([_cbor_resp({2: b"ok"})])
    card.send_ctap(reader, card.CTAP_GET_ASSERTION, big)
    assert len(reader.apdus) > 1
    assert [a[0] for a in reader.apdus] == [0x90] * (len(reader.apdus) - 1) + [0x80]
    assert reader.last_body == bytes([card.CTAP_GET_ASSERTION]) + big

    for bad, text in (((b"", 0x6A82), "SW 6A82"), ((b"", 0x9000), "empty CTAP response")):
        try:
            card.send_ctap(_FakeReader([bad]), card.CTAP_GET_INFO)
            raise AssertionError("expected CardError for " + text)
        except card.CardError as e:
            assert e.code == card.CardError.TRANSPORT and text in e.message, e.message

    for code, name in ((0x31, "NotAllowedError"), (0x28, "NotAllowedError"), (0x19, "InvalidStateError"),
                       (0x2B, "NotSupportedError"), (0x11, "UnknownError"), (0x77, "NotAllowedError")):
        try:
            card.send_ctap(_FakeReader([(bytes([code]), 0x9000)]), card.CTAP_GET_ASSERTION)
            raise AssertionError(f"expected ProtocolError for 0x{code:02X}")
        except host.ProtocolError as e:
            assert e.name == name, (code, e.name)

    try:
        card.send_ctap(_FakeReader([]), card.CTAP_MAKE_CREDENTIAL, b"\x00" * (card.MAX_CTAP_REQUEST + 1))
        raise AssertionError("expected CardError for oversized request")
    except card.CardError as e:
        assert "too large" in e.message

    assert card.MAX_CHUNK < card.MAX_CTAP_REQUEST and card.CRED_ID_LEN == 112
    print("[ok] card CTAP2 framing over PC/SC: chaining, status words, error mapping, size limit")


def test_card_auth_data_and_hmac_secret() -> None:
    rp = "example.com"
    cose = _card_cose()
    ad = _auth_data(rp, 0xC5, 9, b"\x11" * 112, cose, {"hmac-secret": b"\x00" * 32})
    p = card.parse_auth_data(ad, rp)
    assert p["flags"] == 0xC5 and p["up"] and p["uv"] and p["counter"] == 9
    assert p["cred_id"] == b"\x11" * 112 and p["cose"] == cose
    assert card.find_hmac_secret(p["extensions"]) == b"\x00" * 32
    assert card.find_hmac_secret({"prf": b"\x01" * 48}) == b"\x01" * 48
    assert card.find_hmac_secret({"x": b"\x02" * 80}) == b"\x02" * 80
    assert card.find_hmac_secret({"x": b"\x03" * 33}) is None and card.find_hmac_secret(None) is None

    for bad, text in ((ad[:36], "truncated authenticator data"), (_auth_data("evil.example", 0x41, 1), "different site")):
        try:
            card.parse_auth_data(bad, rp)
            raise AssertionError("expected SecurityError for " + text)
        except host.ProtocolError as e:
            assert e.name == "SecurityError" and text in e.message, e.message
    try:
        card.parse_auth_data(_auth_data(rp, 0x40, 1, b"\x11" * 4, cose)[:54], rp)
        raise AssertionError("expected SecurityError for truncated attested credential data")
    except host.ProtocolError as e:
        assert "truncated attested credential data" in e.message
    try:
        card.parse_auth_data(_auth_data(rp, 0x40, 1, b"\x11" * 112, cose)[:-6], rp)
        raise AssertionError("expected SecurityError for unreadable credential key")
    except host.ProtocolError as e:
        assert "unreadable authenticator data" in e.message

    k, kh, token, cd_hash = secrets.token_bytes(32), secrets.token_bytes(32), secrets.token_bytes(32), hashlib.sha256(b"cd").digest()
    salts = [secrets.token_bytes(32), secrets.token_bytes(32)]
    params = card.hmac_secret_params(cose, kh, k, salts)
    assert params[1] == cose and params[4] == card.PIN_PROTOCOL and len(params[2]) == 16 + 32 * len(salts)
    assert params[3] == hmac.digest(kh, params[2], "sha256")
    blob = params[2][:16] + card.aes256_cbc(k, params[2][:16], b"".join(salts), True)
    assert card.decrypt_hmac_secret(k, blob) == salts
    assert card.decrypt_hmac_secret(k, blob[:16] + card.aes256_cbc(k, blob[:16], salts[0], True)) == [salts[0]]
    assert card.pin_auth(token, cd_hash) == hmac.digest(token, cd_hash, "sha256")

    real = card.get_retries
    card.get_retries = lambda reader: 5
    try:
        e = card.card_error(0x31, object())
        assert e.name == "NotAllowedError" and e.message == "The card PIN was not accepted. 5 tries left.", e.message
        assert "no room" in card.card_error(0x28).message
        assert card.card_error(0x32).name == "NotAllowedError" and "blocked" in card.card_error(0x32).message
        assert "0x77" in card.card_error(0x77).message
    finally:
        card.get_retries = real
    print("[ok] card authenticator data parsing, hmac-secret parameters and CTAP error messages")


def test_card_pin_token_simulated_authenticator() -> None:
    """Simulated card: checks that the pinUvAuthToken request matches the applet's parser."""
    pin, rp_id, token = "123456", "example.com", secrets.token_bytes(32)
    card_key = host.P256Key()
    seen: dict = {}
    try:
        def handler(body: bytes):
            assert body[0] == card.CTAP_CLIENT_PIN, body[0]
            m, end = host.cbor_decode_one(body, 1)
            assert end == len(body), (end, len(body))
            if m.get(2) == card.CLIENT_PIN_GET_KEY_AGREEMENT:
                assert list(m.keys()) == [1, 2] and m[1] == card.PIN_PROTOCOL
                return _cbor_resp({1: {1: 2, 3: -25, -1: 1, -2: card_key.pub65[1:33], -3: card_key.pub65[33:65]}})
            # The applet reads keys 1, 2, 3, 6, 9, 10 in that order (FIDO2Applet.handleClientPinGetToken).
            assert body[1:7] == b"\xA6\x01\x02\x02\x09\x03", body[1:7].hex()
            assert list(m.keys()) == [1, 2, 3, 6, 9, 10], list(m.keys())
            assert m[1] == card.PIN_PROTOCOL and m[2] == card.CLIENT_PIN_GET_TOKEN_WITH_PERMISSIONS
            assert m[9] == card.PERM_MAKE_CREDENTIAL and m[10] == rp_id
            assert len(m[6]) == 32 and len(m[3][-2]) == 32 and len(m[3][-3]) == 32
            platform_pub = b"\x04" + m[3][-2] + m[3][-3]
            k, kh = card._derive(card_key.ecdh(platform_pub))
            assert card.aes256_cbc(k, m[6][:16], m[6][16:], False) == hashlib.sha256(pin.encode()).digest()[:16]
            seen.update(k=k, kh=kh, platform_pub=platform_pub)
            iv = secrets.token_bytes(16)
            return _cbor_resp({1: iv + card.aes256_cbc(k, iv, token, True)})

        reader = _FakeReader([], handler)
        session = card.get_pin_token(reader, pin, card.PERM_MAKE_CREDENTIAL, rp_id)
        assert len(reader.apdus) == 2
        assert session.token == token and session.k == seen["k"] and session.kh == seen["kh"]
        assert session.cose == {1: 2, 3: -25, -1: 1, -2: seen["platform_pub"][1:33], -3: seen["platform_pub"][33:65]}
    finally:
        card_key.close()
    print("[ok] card pinUvAuthToken request against a simulated authenticator (protocol 2, permissions, rpId)")


def test_card_response_and_ceremony() -> None:
    rp, cd_json = "example.com", b'{"type":"webauthn.get","challenge":"AA"}'
    cd_hash = hashlib.sha256(cd_json).digest()
    info = {2: ["rk", "clientPin", "hmac-secret"], 7: 23, 8: 112, 9: ["usb"], 20: 0}
    cose = _card_cose()
    cred_id = b"\x22" * 112

    create_opts = {"user": {"id": host.b64u_enc(b"user-1")}, "extensions": {"prf": {}, "credProps": True},
                   "authenticatorSelection": {"residentKey": "preferred"}}
    resp = {1: "none", 2: _auth_data(rp, 0xC5, 1, cred_id, cose, {"hmac-secret": True}), 3: {}}
    out = host.format_card_response("create", rp, cd_json, create_opts, info, resp)
    assert out["id"] == out["rawId"] == host.b64u_enc(cred_id) and out["type"] == "public-key"
    assert out["authenticatorAttachment"] == "cross-platform"
    assert out["response"]["transports"] == ["smart-card", "usb"]
    assert out["response"]["publicKeyAlgorithm"] == -7 and out["response"]["publicKey"]
    assert host.cbor_decode(host.b64u_dec(out["response"]["attestationObject"]))["fmt"] == "none"
    assert out["clientExtensionResults"] == {"prf": {"enabled": True}, "credProps": {"rk": True}}

    try:
        host.format_card_response("create", rp, cd_json, create_opts, info, {1: "none", 2: _auth_data(rp, 0x05, 1), 3: {}})
        raise AssertionError("expected UnknownError for missing attested credential data")
    except host.ProtocolError as e:
        assert "Missing attested credential data." in e.message

    k = secrets.token_bytes(32)
    session = card.PinSession(secrets.token_bytes(32), k, secrets.token_bytes(32), cose)
    salt = hashlib.sha256(b"WebAuthn PRF\x00" + b"salt").digest()
    iv = secrets.token_bytes(16)
    blob = iv + card.aes256_cbc(k, iv, salt, True)
    get_opts = {"allowCredentials": [{"id": host.b64u_enc(cred_id), "type": "public-key"}], "extensions": {"prf": {"eval": {"first": host.b64u_enc(b"salt")}}}}
    g = {1: {"id": cred_id, "type": "public-key"}, 2: _auth_data(rp, 0x85, 2, ext={"hmac-secret": blob}),
         3: b"\x33" * 70, 4: {"id": b"user-1"}}
    out = host.format_card_response("get", rp, cd_json, get_opts, info, g, session)
    assert out["id"] == host.b64u_enc(cred_id)
    assert out["response"]["signature"] == host.b64u_enc(b"\x33" * 70)
    assert out["response"]["userHandle"] == host.b64u_enc(b"user-1")
    assert out["clientExtensionResults"]["prf"]["results"] == {"first": host.b64u_enc(salt)}

    for broken, text in (({1: {"id": cred_id}, 2: g[2]}, "omitted signature"),
                         ({2: g[2], 3: g[3]}, "omitted credential ID"),
                         ({1: {"id": cred_id}, 3: g[3]}, "no authenticator data")):
        try:
            host.format_card_response("get", rp, cd_json, {"allowCredentials": []}, info, broken)
            raise AssertionError("expected UnknownError for " + text)
        except host.ProtocolError as e:
            assert e.name == "UnknownError" and text in e.message, e.message

    # run_card_ceremony with every card call faked.
    sent: list = []
    calls: list = []
    real = {n: getattr(card, n) for n in ("open_reader", "get_info", "prompt_pin", "get_pin_token", "send_ctap")}
    try:
        reader = _FakeReader([])
        card.open_reader = lambda: reader
        card.get_info = lambda r: info
        card.prompt_pin = lambda: "123456"
        card.get_pin_token = lambda r, pin, perms, rp: calls.append((pin, perms, rp)) or session
        card.send_ctap = lambda r, command, payload=b"": (
            {2: resp[2], 3: {}} if command == card.CTAP_MAKE_CREDENTIAL else {1: g[1], 2: g[2], 3: g[3], 4: g[4]})
        cancel = threading.Event()
        try:
            host.run_card_ceremony("r1", "create", rp, cd_json, cd_hash, create_opts, sent.append, cancel)
            raise AssertionError("expected refusal: the card reports no free resident slot")
        except host.ProtocolError as e:
            assert e.name == "NotAllowedError" and "no free memory for another discoverable passkey" in e.message
        assert reader.entered and reader.exited and calls == []
        assert [m["state"] for m in sent if m["type"] == "state"] == ["card-waiting", "card-reading"]

        sent.clear()
        host.run_card_ceremony("r2", "create", rp, cd_json, cd_hash, {**create_opts, "authenticatorSelection": {}},
                               sent.append, cancel)
        assert calls == [("123456", card.PERM_MAKE_CREDENTIAL, rp)]
        assert sent[-1]["type"] == "result" and sent[-1]["id"] == "r2"
        assert sent[-1]["credential"]["clientExtensionResults"]["credProps"] == {"rk": False}

        sent.clear()
        host.run_card_ceremony("r3", "get", rp, cd_json, cd_hash, get_opts, sent.append, cancel)
        assert calls[-1] == ("123456", card.PERM_GET_ASSERTION, rp)
        assert sent[-1]["credential"]["clientExtensionResults"]["prf"]["results"]["first"] == host.b64u_enc(salt)

        sent.clear()
        host.run_card_ceremony("r4", "get", rp, cd_json, cd_hash, {**get_opts, "userVerification": "discouraged"},
                               sent.append, cancel)
        assert len(calls) == 2 and "prf" not in sent[-1]["credential"]["clientExtensionResults"]

        card.open_reader = lambda: (_ for _ in ()).throw(card.CardError(card.CardError.NO_CARD, "No card is inserted in the reader."))
        try:
            host.run_card_ceremony("r5", "get", rp, cd_json, cd_hash, get_opts, sent.append, cancel)
            raise AssertionError("expected NotAllowedError for a missing card")
        except host.ProtocolError as e:
            assert e.name == "NotAllowedError" and e.message == "No card is inserted in the reader."
    finally:
        for n, f in real.items():
            setattr(card, n, f)
    print("[ok] card create/get response formatting, PRF results and run_card_ceremony (fake reader, no card touched)")


if __name__ == "__main__":
    test_crypto_vectors()
    test_noise_knpsk0_handshake()
    test_cbor_and_ctap2()
    test_psl_and_ssrf()
    test_native_host_stdio()
    test_extension_js_and_qr()
    test_card_transport()
    test_card_auth_data_and_hmac_secret()
    test_card_pin_token_simulated_authenticator()
    test_card_response_and_ceremony()
    print("ALL TESTS PASSED")
