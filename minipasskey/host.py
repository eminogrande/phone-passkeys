#!/usr/bin/env python3
"""minipasskey native host: FIDO2 CTAP 2.2 hybrid transport (caBLE v2).

Zero third-party packages: Python 3 stdlib + system libcrypto.so.3 (OpenSSL 3)
+ system BlueZ over GLib/GIO D-Bus + system Public Suffix List.

Security invariants:
  - Ephemeral P-256 keypair and 16-byte secret per attempt; zero disk writes.
  - Read-only BLE ServiceData scan (no GATT, no pairing).
  - Strictly wss:// (TLS 1.2+ verified) + public-IP SSRF checks on all hosts.
  - Noise_KNpsk0_P256_AESGCM_SHA256 end-to-end encryption to the phone.
  - Strict PSL + SSRF-safe Related Origin Request rpId validation.
  - Verifies authData[:32] == SHA-256(rpId) before returning any credential.
"""
from __future__ import annotations

import base64
import ctypes
from ctypes import POINTER, byref, c_char_p, c_int, c_long, c_size_t, c_ubyte, c_void_p, create_string_buffer
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Any
from urllib.parse import urljoin, urlparse
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import card  # noqa: E402  (CTAP2 over PC/SC, optional second transport)

VERSION = "1.1.0"
MAX_IN, MAX_OUT, MAX_CBOR, MAX_BLOB = 256 * 1024, 1024 * 1024, 1024 * 1024, 1024 * 1024
FIDO_UUIDS = ("0000fff9-0000-1000-8000-00805f9b34fb", "0000fde2-0000-1000-8000-00805f9b34fb")
TUNNEL_DOMAINS = ("cable.ua5v.com", "cable.auth.com")
PSL_PATH = "/usr/share/publicsuffix/public_suffix_list.dat"

SPKI_P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
SPKI_P384 = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200")
SPKI_P521 = bytes.fromhex("30819b301006072a8648ce3d020106052b8104002303818600")
SPKI_ED25519 = bytes.fromhex("302a300506032b6570032100")


class ProtocolError(Exception):
    def __init__(self, name: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.name, self.message, self.retryable = name, message, retryable


class _SwitchToCard(Exception):
    """Raised when the user asks to leave the phone path for the card."""


# ============================================================ OpenSSL 3 crypto

_lc = ctypes.CDLL("libcrypto.so.3")
for _fn, _args, _res in (
    ("EVP_CIPHER_CTX_new", [], c_void_p),
    ("EVP_CIPHER_CTX_free", [c_void_p], None),
    ("EVP_aes_256_ecb", [], c_void_p),
    ("EVP_aes_256_gcm", [], c_void_p),
    ("EVP_aes_256_cbc", [], c_void_p),
    ("EVP_CipherInit_ex", [c_void_p, c_void_p, c_void_p, c_void_p, c_void_p, c_int], c_int),
    ("EVP_CipherUpdate", [c_void_p, c_void_p, POINTER(c_int), c_void_p, c_int], c_int),
    ("EVP_CipherFinal_ex", [c_void_p, c_void_p, POINTER(c_int)], c_int),
    ("EVP_CIPHER_CTX_set_padding", [c_void_p, c_int], c_int),
    ("EVP_CIPHER_CTX_ctrl", [c_void_p, c_int, c_int, c_void_p], c_int),
    ("EVP_PKEY_CTX_new_id", [c_int, c_void_p], c_void_p),
    ("EVP_PKEY_CTX_new", [c_void_p, c_void_p], c_void_p),
    ("EVP_PKEY_CTX_free", [c_void_p], None),
    ("EVP_PKEY_free", [c_void_p], None),
    ("EVP_PKEY_keygen_init", [c_void_p], c_int),
    ("EVP_PKEY_CTX_ctrl", [c_void_p, c_int, c_int, c_int, c_int, c_void_p], c_int),
    ("EVP_PKEY_keygen", [c_void_p, POINTER(c_void_p)], c_int),
    ("EVP_PKEY_get_octet_string_param", [c_void_p, c_char_p, c_void_p, c_size_t, POINTER(c_size_t)], c_int),
    ("d2i_PUBKEY", [c_void_p, POINTER(POINTER(c_ubyte)), c_long], c_void_p),
    ("d2i_AutoPrivateKey", [c_void_p, POINTER(POINTER(c_ubyte)), c_long], c_void_p),
    ("EVP_PKEY_derive_init", [c_void_p], c_int),
    ("EVP_PKEY_derive_set_peer", [c_void_p, c_void_p], c_int),
    ("EVP_PKEY_derive", [c_void_p, c_void_p, POINTER(c_size_t)], c_int),
):
    f = getattr(_lc, _fn)
    f.argtypes, f.restype = _args, _res


def _chk(ok: int, what: str) -> None:
    if ok != 1:
        raise RuntimeError(f"OpenSSL {what} failed")


def aes256_ecb_decrypt(key: bytes, block: bytes) -> bytes:
    if len(key) != 32 or len(block) != 16:
        raise ValueError("invalid AES-256 block size")
    ctx = _lc.EVP_CIPHER_CTX_new()
    try:
        _chk(_lc.EVP_CipherInit_ex(ctx, _lc.EVP_aes_256_ecb(), None, key, None, 0), "ecb")
        _chk(_lc.EVP_CIPHER_CTX_set_padding(ctx, 0), "ecb nopad")
        out, n1, n2 = create_string_buffer(32), c_int(0), c_int(0)
        _chk(_lc.EVP_CipherUpdate(ctx, out, byref(n1), block, 16), "ecb upd")
        _chk(_lc.EVP_CipherFinal_ex(ctx, byref(out, n1.value), byref(n2)), "ecb fin")
        return out.raw[: n1.value + n2.value]
    finally:
        _lc.EVP_CIPHER_CTX_free(ctx)


def aes256_gcm(key: bytes, nonce: bytes, aad: bytes, data: bytes, encrypt: bool) -> bytes:
    if len(key) != 32 or len(nonce) != 12 or (not encrypt and len(data) < 16):
        raise ValueError("invalid AES-256-GCM input")
    body, tag = (data, b"") if encrypt else (data[:-16], data[-16:])
    ctx = _lc.EVP_CIPHER_CTX_new()
    try:
        enc = 1 if encrypt else 0
        _chk(_lc.EVP_CipherInit_ex(ctx, _lc.EVP_aes_256_gcm(), None, None, None, enc), "gcm init")
        _chk(_lc.EVP_CIPHER_CTX_ctrl(ctx, 0x09, 12, None), "gcm ivlen")
        _chk(_lc.EVP_CipherInit_ex(ctx, None, None, key, nonce, enc), "gcm key")
        n = c_int(0)
        if aad:
            _chk(_lc.EVP_CipherUpdate(ctx, None, byref(n), aad, len(aad)), "gcm aad")
        out, n1, n2 = create_string_buffer(len(body) + 16), c_int(0), c_int(0)
        if body:
            _chk(_lc.EVP_CipherUpdate(ctx, out, byref(n1), body, len(body)), "gcm upd")
        if not encrypt:
            tbuf = create_string_buffer(tag, 16)
            _chk(_lc.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tbuf), "gcm set tag")
            if _lc.EVP_CipherFinal_ex(ctx, byref(out, n1.value), byref(n2)) != 1:
                raise ValueError("AES-GCM authentication failed")
            return out.raw[: n1.value + n2.value]
        _chk(_lc.EVP_CipherFinal_ex(ctx, byref(out, n1.value), byref(n2)), "gcm fin")
        tbuf = create_string_buffer(16)
        _chk(_lc.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tbuf), "gcm get tag")
        return out.raw[: n1.value + n2.value] + tbuf.raw
    finally:
        _lc.EVP_CIPHER_CTX_free(ctx)


class P256Key:
    def __init__(self, pkey: int | None = None):
        if pkey is None:
            ctx = _lc.EVP_PKEY_CTX_new_id(408, None)  # EVP_PKEY_EC
            try:
                _chk(_lc.EVP_PKEY_keygen_init(ctx), "keygen_init")
                _chk(_lc.EVP_PKEY_CTX_ctrl(ctx, 408, -1, 0x1001, 415, None), "curve P-256")
                kp = c_void_p()
                _chk(_lc.EVP_PKEY_keygen(ctx, byref(kp)), "keygen")
                pkey = kp.value
            finally:
                _lc.EVP_PKEY_CTX_free(ctx)
        self._pkey = pkey
        buf, outlen = create_string_buffer(65), c_size_t(0)
        _chk(_lc.EVP_PKEY_get_octet_string_param(self._pkey, b"encoded-pub-key", buf, 65, byref(outlen)), "pub")
        if outlen.value != 65 or buf.raw[0] != 4:
            raise RuntimeError("unexpected P-256 public key")
        self.pub65 = buf.raw
        self.pub33 = bytes([0x02 | (self.pub65[64] & 1)]) + self.pub65[1:33]

    @classmethod
    def from_raw_private(cls, priv32: bytes) -> "P256Key":
        der = bytes.fromhex("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420") + priv32
        arr = (c_ubyte * len(der)).from_buffer_copy(der)
        ptr = ctypes.cast(arr, POINTER(c_ubyte))
        pkey = _lc.d2i_AutoPrivateKey(None, byref(ptr), len(der))
        if not pkey:
            raise ValueError("invalid P-256 private scalar")
        return cls(pkey)

    def ecdh(self, peer_pub65: bytes) -> bytes:
        if len(peer_pub65) != 65 or peer_pub65[0] != 4:
            raise ValueError("invalid peer P-256 public key")
        spki = SPKI_P256 + peer_pub65
        arr = (c_ubyte * len(spki)).from_buffer_copy(spki)
        ptr = ctypes.cast(arr, POINTER(c_ubyte))
        peer = _lc.d2i_PUBKEY(None, byref(ptr), len(spki))
        if not peer:
            raise ValueError("peer point not on P-256")
        ctx = _lc.EVP_PKEY_CTX_new(self._pkey, None)
        try:
            _chk(_lc.EVP_PKEY_derive_init(ctx), "derive_init")
            _chk(_lc.EVP_PKEY_derive_set_peer(ctx, peer), "derive_peer")
            out, n = create_string_buffer(32), c_size_t(32)
            _chk(_lc.EVP_PKEY_derive(ctx, out, byref(n)), "derive")
            return out.raw[: n.value]
        finally:
            _lc.EVP_PKEY_CTX_free(ctx)
            _lc.EVP_PKEY_free(peer)

    def close(self) -> None:
        if self._pkey:
            _lc.EVP_PKEY_free(self._pkey)
            self._pkey = 0

    def __del__(self) -> None:
        self.close()


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.digest(salt or b"\x00" * 32, ikm, "sha256")
    out, prev, ctr = bytearray(), b"", 1
    while len(out) < length:
        prev = hmac.digest(prk, prev + info + bytes([ctr]), "sha256")
        out.extend(prev)
        ctr += 1
    return bytes(out[:length])


def cable_derive(secret: bytes, salt: bytes, purpose: int) -> bytes:
    return hkdf_sha256(secret, salt, struct.pack("<I", purpose), 64)


# ============================================================ Canonical CBOR

def _cbor_head(major: int, n: int) -> bytes:
    b = major << 5
    if n < 24:
        return bytes([b | n])
    for lim, ai, fmt in ((256, 24, "!BB"), (65536, 25, "!BH"), (2**32, 26, "!BI"), (2**64, 27, "!BQ")):
        if n < lim:
            return struct.pack(fmt, b | ai, n)
    raise ValueError("CBOR integer too large")


def cbor_encode(obj: Any) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        return _cbor_head(0, obj) if obj >= 0 else _cbor_head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        return _cbor_head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(obj, (list, tuple)):
        return _cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        items = sorted(((cbor_encode(k), cbor_encode(v)) for k, v in obj.items()), key=lambda kv: (len(kv[0]), kv[0]))
        return _cbor_head(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(f"unsupported CBOR type: {type(obj).__name__}")


def cbor_decode_one(data: bytes, pos: int = 0, depth: int = 0) -> tuple[Any, int]:
    if depth > 32 or pos >= len(data):
        raise ValueError("malformed CBOR")
    b = data[pos]
    major, ai, pos = b >> 5, b & 0x1F, pos + 1
    if major == 7:
        if ai in (20, 21, 22, 23):
            return (False, True, None, None)[ai - 20], pos
        if ai in (25, 26, 27):
            fmt, sz = {25: ("!e", 2), 26: ("!f", 4), 27: ("!d", 8)}[ai]
            return struct.unpack_from(fmt, data, pos)[0], pos + sz
        raise ValueError("unsupported CBOR simple value")
    if ai < 24:
        val = ai
    elif ai in (24, 25, 26, 27):
        fmt, sz = {24: ("!B", 1), 25: ("!H", 2), 26: ("!I", 4), 27: ("!Q", 8)}[ai]
        val, pos = struct.unpack_from(fmt, data, pos)[0], pos + sz
    else:
        raise ValueError("indefinite/invalid CBOR length")
    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major in (2, 3):
        end = pos + val
        if end > len(data):
            raise ValueError("CBOR truncated")
        return (data[pos:end] if major == 2 else data[pos:end].decode("utf-8")), end
    if major == 4:
        if val > len(data) - pos:
            raise ValueError("CBOR array too large")
        arr = []
        for _ in range(val):
            item, pos = cbor_decode_one(data, pos, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        if val > (len(data) - pos) // 2:
            raise ValueError("CBOR map too large")
        m: dict[Any, Any] = {}
        for _ in range(val):
            k, pos = cbor_decode_one(data, pos, depth + 1)
            v, pos = cbor_decode_one(data, pos, depth + 1)
            m[k] = v
        return m, pos
    return cbor_decode_one(data, pos, depth + 1)  # tag


def cbor_decode(data: bytes) -> Any:
    if len(data) > MAX_CBOR:
        raise ValueError("CBOR exceeds limit")
    val, end = cbor_decode_one(data, 0, 0)
    if end != len(data):
        raise ValueError("trailing CBOR bytes")
    return val


# ============================================================ caBLE QR, Advert, Noise KNpsk0

def b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_dec(s: str) -> bytes:
    if not isinstance(s, str):
        raise ProtocolError("EncodingError", "Expected base64url string.")
    try:
        return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
    except Exception:
        raise ProtocolError("EncodingError", "Invalid base64url encoding.")


def digit_encode(data: bytes) -> str:
    widths = (0, 3, 5, 8, 10, 13, 15, 17)
    return "".join(f"{int.from_bytes(data[i:i+7], 'little'):0{widths[len(data[i:i+7])]}d}" for i in range(0, len(data), 7))


def build_fido_qr(pub33: bytes, qr_secret: bytes, is_create: bool) -> str:
    payload = cbor_encode({0: pub33, 1: qr_secret, 2: len(TUNNEL_DOMAINS), 3: int(time.time()), 5: "mc" if is_create else "ga"})
    return "FIDO:/" + digit_encode(payload)


def decode_tunnel_domain(encoded: int) -> str:
    if encoded < 256:
        if encoded < len(TUNNEL_DOMAINS):
            return TUNNEL_DOMAINS[encoded]
        raise ProtocolError("NotAllowedError", f"unknown tunnel domain index {encoded}", retryable=True)
    digest = hashlib.sha256(b"caBLEv2 tunnel server domain" + struct.pack("<HB", encoded, 0)).digest()
    v = int.from_bytes(digest[:8], "little")
    tld, v, chars = (".com", ".org", ".net", ".info")[v & 3], v >> 2, []
    while v:
        chars.append("abcdefghijklmnopqrstuvwxyz234567"[v & 31])
        v >>= 5
    return "cable." + "".join(chars) + tld


def trial_decrypt_advert(eid_key: bytes, candidate: bytes) -> bytes | None:
    if len(eid_key) != 64 or len(candidate) < 20:
        return None
    if not hmac.compare_digest(hmac.digest(eid_key[32:64], candidate[:16], "sha256")[:4], candidate[16:20]):
        return None
    plain = aes256_ecb_decrypt(eid_key[:32], candidate[:16])
    return plain if plain[0] == 0 else None


class NoiseCipher:
    def __init__(self, key: bytes):
        self.key, self.n = key, 0

    def _step(self, ad: bytes, data: bytes, enc: bool) -> bytes:
        if self.n >= (1 << 64) - 1:
            raise RuntimeError("Noise nonce exhausted")
        nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", self.n)
        self.n += 1
        return aes256_gcm(self.key, nonce, ad, data, enc)

    def encrypt(self, ad: bytes, pt: bytes) -> bytes:
        return self._step(ad, pt, True)

    def decrypt(self, ad: bytes, ct: bytes) -> bytes:
        return self._step(ad, ct, False)


class NoiseKNpsk0Initiator:
    PROTO = b"Noise_KNpsk0_P256_AESGCM_SHA256\x00"

    def __init__(self, static_key: P256Key, psk: bytes, prologue: bytes = b"\x01"):
        self.s, self.e, self.psk = static_key, P256Key(), psk
        self.ck = self.h = self.PROTO
        self.cipher: NoiseCipher | None = None
        self._mix_hash(prologue)
        self._mix_hash(self.s.pub65)

    def _mix_hash(self, data: bytes) -> None:
        self.h = hashlib.sha256(self.h + data).digest()

    def _hkdf(self, ikm: bytes, n: int) -> list[bytes]:
        tmp = hmac.digest(self.ck, ikm, "sha256")
        o1 = hmac.digest(tmp, b"\x01", "sha256")
        o2 = hmac.digest(tmp, o1 + b"\x02", "sha256")
        return [o1, o2] if n == 2 else [o1, o2, hmac.digest(tmp, o2 + b"\x03", "sha256")]

    def _mix_key(self, ikm: bytes) -> None:
        self.ck, k = self._hkdf(ikm, 2)
        self.cipher = NoiseCipher(k)

    def write_message_1(self) -> bytes:
        self.ck, th, k = self._hkdf(self.psk, 3)
        self._mix_hash(th)
        self.cipher = NoiseCipher(k)
        self._mix_hash(self.e.pub65)
        self._mix_key(self.e.pub65)
        ct = self.cipher.encrypt(self.h, b"")
        self._mix_hash(ct)
        return self.e.pub65 + ct

    def read_message_2(self, msg: bytes) -> tuple[NoiseCipher, NoiseCipher]:
        if len(msg) < 81:
            raise ProtocolError("NotAllowedError", "handshake response too short", retryable=True)
        re_pub, payload_ct = msg[:65], msg[65:]
        try:
            self._mix_hash(re_pub)
            self._mix_key(re_pub)
            self._mix_key(self.e.ecdh(re_pub))
            self._mix_key(self.s.ecdh(re_pub))
            assert self.cipher is not None
            self.cipher.decrypt(self.h, payload_ct)
            self._mix_hash(payload_ct)
        except ValueError:
            raise ProtocolError("NotAllowedError", "handshake authentication failed", retryable=True)
        finally:
            self.e.close()
        k1, k2 = self._hkdf(b"", 2)
        return NoiseCipher(k1), NoiseCipher(k2)


# ============================================================ SSRF-safe TLS & WebSocket

def _connect_public_tls(host: str, port: int, timeout: float) -> ssl.SSLSocket:
    ips = []
    for fam, _, _, _, sa in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(sa[0]).is_global:
            raise ProtocolError("SecurityError", f"blocked non-public IP for {host}")
        ips.append((fam, sa[0]))
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    err: Exception | None = None
    for fam, ip in ips:
        raw = socket.socket(fam, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        try:
            raw.connect((ip, port))
            return ctx.wrap_socket(raw, server_hostname=host)
        except OSError as e:
            raw.close()
            err = e
    raise ProtocolError("NotAllowedError", f"TLS connect to {host} failed: {err}", retryable=True)


class WssClient:
    def __init__(self, sock: ssl.SSLSocket, initial: bytes = b""):
        self.sock, self._buf = sock, bytearray(initial)

    @classmethod
    def connect(cls, url: str, cancel: threading.Event, deadline: float) -> "WssClient":
        for _ in range(6):
            if cancel.is_set():
                raise ProtocolError("AbortError", "The operation was cancelled.")
            p = urlparse(url)
            if p.scheme != "wss" or not p.hostname:
                raise ProtocolError("SecurityError", "tunnel URL must use wss://")
            host, port = p.hostname, p.port or 443
            path = (p.path or "/") + (f"?{p.query}" if p.query else "")
            sock = _connect_public_tls(host, port, min(10.0, max(1.0, deadline - time.monotonic())))
            ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
            try:
                sock.sendall((
                    f"GET {path} HTTP/1.1\r\nHost: {host}{f':{port}' if port != 443 else ''}\r\n"
                    f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\n"
                    f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: fido.cable\r\n\r\n"
                ).encode("ascii"))
                raw = bytearray()
                while b"\r\n\r\n" not in raw:
                    chunk = sock.recv(4096)
                    if not chunk or len(raw) > 16384:
                        raise OSError("truncated HTTP upgrade response")
                    raw.extend(chunk)
            except OSError as e:
                sock.close()
                raise ProtocolError("NotAllowedError", f"tunnel handshake failed: {e}", retryable=True)
            sep = raw.index(b"\r\n\r\n")
            lines = raw[:sep].decode("latin-1").split("\r\n")
            try:
                status = int(lines[0].split(" ", 2)[1])
            except (IndexError, ValueError):
                sock.close()
                raise ProtocolError("NotAllowedError", "malformed tunnel HTTP response", retryable=True)
            hdrs = {k.strip().lower(): v.strip() for l in lines[1:] if ":" in l for k, v in [l.split(":", 1)]}
            if status in (301, 302, 303, 307, 308) and "location" in hdrs:
                sock.close()
                url = urljoin(url, hdrs["location"])
                continue
            accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            if status != 101 or not hmac.compare_digest(hdrs.get("sec-websocket-accept", ""), accept):
                sock.close()
                raise ProtocolError("NotAllowedError", f"tunnel rejected upgrade (HTTP {status})", retryable=True)
            return cls(sock, bytes(raw[sep + 4 :]))
        raise ProtocolError("NotAllowedError", "too many tunnel redirects", retryable=True)

    def _read_exact(self, n: int, cancel: threading.Event, deadline: float) -> bytes:
        while len(self._buf) < n:
            if cancel.is_set():
                raise ProtocolError("AbortError", "The operation was cancelled.")
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise ProtocolError("NotAllowedError", "The operation timed out.")
            self.sock.settimeout(min(0.5, rem))
            try:
                chunk = self.sock.recv(max(4096, n - len(self._buf)))
            except socket.timeout:
                continue
            if not chunk:
                raise EOFError
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send_frame(self, opcode: int, payload: bytes) -> None:
        hdr, ln = bytearray([0x80 | opcode]), len(payload)
        if ln < 126:
            hdr.append(0x80 | ln)
        elif ln < 65536:
            hdr += struct.pack("!BH", 0x80 | 126, ln)
        else:
            hdr += struct.pack("!BQ", 0x80 | 127, ln)
        mask = secrets.token_bytes(4)
        self.sock.sendall(bytes(hdr) + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(payload)))

    def recv_binary(self, cancel: threading.Event, deadline: float) -> bytes | None:
        chunks = bytearray()
        while True:
            try:
                b0, b1 = self._read_exact(2, cancel, deadline)
            except EOFError:
                return None
            fin, op, masked, ln = (b0 & 0x80) != 0, b0 & 0x0F, (b1 & 0x80) != 0, b1 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._read_exact(2, cancel, deadline))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._read_exact(8, cancel, deadline))[0]
            if ln > MAX_CBOR + 1024 or len(chunks) + ln > MAX_CBOR + 1024:
                raise ProtocolError("NotAllowedError", "tunnel frame too large", retryable=True)
            mask = self._read_exact(4, cancel, deadline) if masked else None
            data = self._read_exact(ln, cancel, deadline) if ln else b""
            if mask:
                data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            if op == 0x08:
                try:
                    self.send_frame(0x08, b"")
                except OSError:
                    pass
                return None
            if op == 0x09:
                self.send_frame(0x0A, data)
            elif op in (0x00, 0x02):
                chunks.extend(data)
                if fin:
                    return bytes(chunks)
            elif op != 0x0A:
                raise ProtocolError("NotAllowedError", f"unexpected WebSocket opcode {op}", retryable=True)

    def close(self) -> None:
        for fn in (lambda: self.send_frame(0x08, b""), self.sock.close):
            try:
                fn()
            except OSError:
                pass


# ============================================================ BlueZ D-Bus BLE scanner

def _bluez_adapter() -> tuple[Any, str] | None:
    try:
        from gi.repository import Gio
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        objs = bus.call_sync(
            "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
            None, None, Gio.DBusCallFlags.NONE, 3000, None,
        ).unpack()[0]
        return next(((bus, p) for p, ifs in objs.items() if ifs.get("org.bluez.Adapter1", {}).get("Powered")), None)
    except Exception:
        return None


def await_ble_advert(eid_key: bytes, cancel: threading.Event, deadline: float, switch: Any = None) -> bytes:
    from gi.repository import Gio, GLib

    found = _bluez_adapter()
    if not found:
        raise ProtocolError("NotSupportedError", "No powered Bluetooth adapter found. Turn Bluetooth on first.")
    bus, adapter_path = found
    loop, matched, switched = GLib.MainLoop(), [], []

    def check_svc(svc: Any) -> None:
        if matched or switched or not isinstance(svc, dict):
            return
        for uuid, val in svc.items():
            if uuid.lower() in FIDO_UUIDS:
                plain = trial_decrypt_advert(eid_key, bytes(val))
                if plain is not None:
                    matched.append(plain)
                    loop.quit()
                    return

    def on_props(*args: Any) -> None:
        iface, changed, _ = args[5].unpack()
        if iface == "org.bluez.Device1" and "ServiceData" in changed:
            check_svc(changed["ServiceData"])

    def on_ifaces(*args: Any) -> None:
        _, ifs = args[5].unpack()
        if "ServiceData" in ifs.get("org.bluez.Device1", {}):
            check_svc(ifs["org.bluez.Device1"]["ServiceData"])

    def on_timeout() -> bool:
        if switch is not None and switch.is_set():
            switched.append(True)
            loop.quit()
            return False
        if matched or cancel.is_set() or time.monotonic() >= deadline:
            loop.quit()
            return False
        return True

    s1 = bus.signal_subscribe("org.bluez", "org.freedesktop.DBus.Properties", "PropertiesChanged", None, None, Gio.DBusSignalFlags.NONE, on_props)
    s2 = bus.signal_subscribe("org.bluez", "org.freedesktop.DBus.ObjectManager", "InterfacesAdded", "/", None, Gio.DBusSignalFlags.NONE, on_ifaces)
    tid = GLib.timeout_add(150, on_timeout)
    started = False
    try:
        try:
            bus.call_sync("org.bluez", adapter_path, "org.bluez.Adapter1", "SetDiscoveryFilter",
                          GLib.Variant("(a{sv})", ({"Transport": GLib.Variant("s", "le"), "DuplicateData": GLib.Variant("b", True)},)),
                          None, Gio.DBusCallFlags.NONE, 3000, None)
        except Exception:
            pass
        try:
            bus.call_sync("org.bluez", adapter_path, "org.bluez.Adapter1", "StartDiscovery", None, None, Gio.DBusCallFlags.NONE, 3000, None)
            started = True
        except Exception as e:
            if "InProgress" not in str(e):
                raise ProtocolError("NotSupportedError", f"Could not start Bluetooth scan: {e}")
        loop.run()
    finally:
        GLib.source_remove(tid)
        bus.signal_unsubscribe(s1)
        bus.signal_unsubscribe(s2)
        if started:
            try:
                bus.call_sync("org.bluez", adapter_path, "org.bluez.Adapter1", "StopDiscovery", None, None, Gio.DBusCallFlags.NONE, 3000, None)
            except Exception:
                pass
    if matched:
        return matched[0]
    if switched:
        raise _SwitchToCard()
    raise ProtocolError("AbortError", "The operation was cancelled.") if cancel.is_set() else ProtocolError("NotAllowedError", "Timed out waiting for phone Bluetooth proximity.")


# ============================================================ PSL & Origin / Related Origins

class PublicSuffixMatcher:
    def __init__(self, path: str = PSL_PATH):
        self.exact: set[str] = set()
        self.wild: set[str] = set()
        self.exc: set[str] = set()
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                for line in f:
                    r = line.strip()
                    if not r or r.startswith("//"):
                        continue
                    r = r.split()[0].lower()
                    target, key = (self.exc, r[1:]) if r.startswith("!") else (self.wild, r[2:]) if r.startswith("*.") else (self.exact, r)
                    if not key.isascii():
                        try:
                            key = key.encode("idna").decode("ascii")
                        except UnicodeError:
                            continue
                    target.add(key)

    def registrable_domain(self, host: str) -> str | None:
        host = host.lower().rstrip(".")
        if not host or "." not in host:
            return None
        try:
            ipaddress.ip_address(host.strip("[]"))
            return None
        except ValueError:
            pass
        labels = host.split(".")
        if any(not l for l in labels):
            return None
        suf = 1
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exc:
                suf = len(labels) - i - 1
                break
            if cand in self.exact or (i + 1 < len(labels) and ".".join(labels[i + 1 :]) in self.wild):
                suf = len(labels) - i
                break
        return ".".join(labels[-(suf + 1) :]) if len(labels) > suf else None


def _norm_origin(origin: str) -> tuple[str, str, int]:
    p = urlparse(origin)
    if p.scheme == "https" and p.hostname:
        return "https", p.hostname.lower(), p.port or 443
    if p.scheme == "http" and p.hostname and p.hostname.lower() == "localhost":
        return "http", "localhost", p.port or 80
    raise ProtocolError("SecurityError", "Only https:// or http://localhost origins are allowed.")


def _fetch_related_origins(rp_id: str) -> list[str]:
    url = f"https://{rp_id}/.well-known/webauthn"
    for _ in range(3):
        p = urlparse(url)
        if p.scheme != "https" or not p.hostname:
            return []
        host, port, path = p.hostname.lower(), p.port or 443, (p.path or "/") + (f"?{p.query}" if p.query else "")
        try:
            sock = _connect_public_tls(host, port, 3.0)
        except Exception:
            return []
        try:
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n".encode("ascii"))
            data = bytearray()
            while len(data) < 65536 and (chunk := sock.recv(4096)):
                data.extend(chunk)
        except OSError:
            return []
        finally:
            sock.close()
        if b"\r\n\r\n" not in data:
            return []
        try:
            sep = data.index(b"\r\n\r\n")
            lines = data[:sep].decode("latin-1").split("\r\n")
            status, body = int(lines[0].split(" ", 2)[1]), bytes(data[sep + 4 :])
            hdrs = {k.strip().lower(): v.strip() for l in lines[1:] if ":" in l for k, v in [l.split(":", 1)]}
            if status in (301, 302, 303, 307, 308) and "location" in hdrs:
                url = urljoin(url, hdrs["location"])
                continue
            if status != 200 or hdrs.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
                return []
            if hdrs.get("transfer-encoding", "").lower() == "chunked":
                dec, i = bytearray(), 0
                while i < len(body) and (crlf := body.find(b"\r\n", i)) >= 0:
                    sz = int(body[i:crlf].split(b";", 1)[0], 16)
                    if sz == 0:
                        break
                    dec.extend(body[crlf + 2 : crlf + 2 + sz])
                    i = crlf + 4 + sz
                body = bytes(dec)
            doc = json.loads(body.decode("utf-8"))
        except (IndexError, ValueError, UnicodeDecodeError):
            return []
        return doc["origins"] if isinstance(doc, dict) and isinstance(doc.get("origins"), list) and all(isinstance(x, str) for x in doc["origins"]) else []
    return []


def validate_rp_id(origin: str, raw_rp_id: str | None, psl: PublicSuffixMatcher) -> str:
    scheme, host, port = _norm_origin(origin)
    rp_id = (raw_rp_id or host).strip().lower()
    if not rp_id or any(c in rp_id for c in "/: \t\r\n") or len(rp_id) > 253:
        raise ProtocolError("SecurityError", f"Invalid relying party ID: {rp_id}")
    try:
        ipaddress.ip_address(rp_id.strip("[]"))
        raise ProtocolError("SecurityError", "IP addresses cannot be relying party IDs.")
    except ValueError:
        pass
    if rp_id == host or (host.endswith("." + rp_id) and psl.registrable_domain(rp_id) is not None):
        return rp_id
    if scheme == "https" and psl.registrable_domain(rp_id) is not None:
        seen: set[str] = set()
        for item in _fetch_related_origins(rp_id):
            p = urlparse(item)
            reg = psl.registrable_domain(p.hostname.lower()) if p.scheme == "https" and p.hostname else None
            if not reg:
                continue
            label = reg.split(".", 1)[0]
            if len(seen) >= 5 and label not in seen:
                continue
            if p.hostname.lower() == host and (p.port or 443) == port:
                return rp_id
            seen.add(label)
    raise ProtocolError("SecurityError", f"rpId '{rp_id}' is not authorized for '{origin}'.")


# ============================================================ CTAP2 & WebAuthn formatting

def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(nb)]) + nb
    return bytes([tag]) + ln + body


def _der_uint(raw: bytes) -> bytes:
    b = raw.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(0x02, b)


def cose_to_spki(cose: dict[Any, Any]) -> tuple[bytes | None, int]:
    kty, alg = cose.get(1), int(cose.get(3, -7))
    if kty == 2:
        crv, x, y = cose.get(-1), cose.get(-2), cose.get(-3)
        spec = {1: (SPKI_P256, 32), 2: (SPKI_P384, 48), 3: (SPKI_P521, 66)}.get(crv)
        if spec and isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == spec[1]:
            return spec[0] + b"\x04" + x + y, alg
    elif kty == 1 and cose.get(-1) == 6 and isinstance(cose.get(-2), bytes) and len(cose[-2]) == 32:
        return SPKI_ED25519 + cose[-2], alg
    elif kty == 3 and isinstance(cose.get(-1), bytes) and isinstance(cose.get(-2), bytes):
        rsa = _der_tlv(0x30, _der_uint(cose[-1]) + _der_uint(cose[-2]))
        return _der_tlv(0x30, bytes.fromhex("300d06092a864886f70d0101010500") + _der_tlv(0x03, b"\x00" + rsa)), alg
    return None, alg


def _prf_salts(obj: Any) -> dict[str, bytes] | None:
    if not isinstance(obj, dict) or not isinstance(obj.get("first"), str):
        return None
    h = lambda s: hashlib.sha256(b"WebAuthn PRF\x00" + b64u_dec(s)).digest()
    out = {"first": h(obj["first"])}
    if isinstance(obj.get("second"), str):
        out["second"] = h(obj["second"])
    return out


def _deflate(data: bytes) -> bytes:
    co = zlib.compressobj(wbits=-15)
    return co.compress(data) + co.flush()


def _inflate(compressed: bytes, orig_size: int | None) -> bytes | None:
    cap = min(orig_size, MAX_BLOB) if isinstance(orig_size, int) and orig_size >= 0 else MAX_BLOB
    do = zlib.decompressobj(wbits=-15)
    try:
        out = do.decompress(compressed, cap + 1) + do.flush()
    except zlib.error:
        return None
    if len(out) > cap or do.unconsumed_tail or (orig_size is not None and len(out) != orig_size):
        return None
    return out


def _ctap_error(code: int) -> ProtocolError:
    err = {
        0x2E: ("NotAllowedError", "Your phone has no passkey for this site."),
        0x19: ("InvalidStateError", "A passkey for this account already exists on your phone."),
        0x22: ("NotAllowedError", "The request was declined on your phone."),
        0x27: ("NotAllowedError", "The request was declined on your phone."),
        0x2D: ("NotAllowedError", "The request was cancelled on your phone."),
        0x2F: ("NotAllowedError", "Your phone did not respond in time."),
        0x3A: ("NotAllowedError", "Your phone did not respond in time."),
        0x26: ("NotSupportedError", "Your phone does not support this algorithm."),
        0x2B: ("NotSupportedError", "Your phone does not support this option."),
        0x16: ("NotSupportedError", "Your phone does not support this extension."),
    }.get(code, ("NotAllowedError", f"Your phone returned CTAP error 0x{code:02x}."))
    return ProtocolError(*err)


def build_client_data(cmd: str, challenge_b64u: str, origin: str, top_origin: str | None) -> bytes:
    obj: dict[str, Any] = {
        "type": "webauthn.create" if cmd == "create" else "webauthn.get",
        "challenge": b64u_enc(b64u_dec(challenge_b64u)),
        "origin": origin,
        "crossOrigin": top_origin is not None,
    }
    if top_origin is not None:
        obj["topOrigin"] = top_origin
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_ctap_request(cmd: str, rp_id: str, cd_hash: bytes, opts: dict[str, Any], info: dict[Any, Any]) -> tuple[int, dict[int, Any]]:
    info_exts, info_opts = set(info.get(2) or ()), info.get(4) or {}
    can_uv = bool(info_opts.get("uv")) and not bool(info_opts.get("pinUvAuthToken"))
    req_exts = opts.get("extensions") if isinstance(opts.get("extensions"), dict) else {}

    if cmd == "create":
        rp_in = opts.get("rp") if isinstance(opts.get("rp"), dict) else {}
        u_in = opts.get("user")
        if not isinstance(u_in, dict) or not isinstance(u_in.get("id"), str):
            raise ProtocolError("TypeError", "Missing user.id in create options.")
        user: dict[str, Any] = {"id": b64u_dec(u_in["id"])}
        for k in ("name", "displayName"):
            if k in u_in:
                user[k] = str(u_in[k])
        params_in = opts.get("pubKeyCredParams") or [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}]
        params = [{"type": "public-key", "alg": int(p["alg"])} for p in params_in if isinstance(p, dict) and p.get("type") == "public-key" and "alg" in p]
        if not params:
            raise ProtocolError("NotSupportedError", "No supported public key algorithm requested.")
        req: dict[int, Any] = {1: cd_hash, 2: {"id": rp_id, "name": str(rp_in.get("name") or rp_id)}, 3: user, 4: params}
        if isinstance(opts.get("excludeCredentials"), list) and opts["excludeCredentials"]:
            req[5] = [{"type": "public-key", "id": b64u_dec(c["id"])} for c in opts["excludeCredentials"] if isinstance(c, dict) and isinstance(c.get("id"), str)]
        exts: dict[str, Any] = {}
        if "prf" in req_exts and "prf" in info_exts:
            s = _prf_salts(req_exts["prf"].get("eval")) if isinstance(req_exts["prf"], dict) else None
            exts["prf"] = {"eval": s} if s else {}
        if isinstance(req_exts.get("largeBlob"), dict) and "largeBlob" in info_exts and req_exts["largeBlob"].get("support") in ("preferred", "required"):
            exts["largeBlob"] = {"support": req_exts["largeBlob"]["support"]}
        if exts:
            req[6] = exts
        sel = opts.get("authenticatorSelection") if isinstance(opts.get("authenticatorSelection"), dict) else {}
        rk_req = sel.get("residentKey") or ("required" if sel.get("requireResidentKey") else None)
        copts: dict[str, bool] = {}
        if rk_req == "required" or (rk_req == "preferred" and info_opts.get("rk")):
            copts["rk"] = True
        elif rk_req == "discouraged":
            copts["rk"] = False
        if sel.get("userVerification", "preferred") in ("required", "preferred") and can_uv:
            copts["uv"] = True
        if copts:
            req[7] = copts
        if opts.get("attestation") == "none" and 16 in info:
            req[11] = ["none"]
        return 0x01, req

    req = {1: rp_id, 2: cd_hash}
    if isinstance(opts.get("allowCredentials"), list) and opts["allowCredentials"]:
        req[3] = [{"type": "public-key", "id": b64u_dec(c["id"])} for c in opts["allowCredentials"] if isinstance(c, dict) and isinstance(c.get("id"), str)]
    exts = {}
    if isinstance(req_exts.get("prf"), dict) and "prf" in info_exts:
        prf_out: dict[str, Any] = {}
        if s := _prf_salts(req_exts["prf"].get("eval")):
            prf_out["eval"] = s
        if isinstance(req_exts["prf"].get("evalByCredential"), dict):
            bc = {b64u_dec(k): s for k, v in req_exts["prf"]["evalByCredential"].items() if (s := _prf_salts(v))}
            if bc:
                prf_out["evalByCredential"] = bc
        if prf_out:
            exts["prf"] = prf_out
    if isinstance(req_exts.get("largeBlob"), dict) and "largeBlob" in info_exts:
        lb = req_exts["largeBlob"]
        if lb.get("read") is True:
            exts["largeBlob"] = {"read": True}
        elif isinstance(lb.get("write"), str):
            raw = b64u_dec(lb["write"])
            exts["largeBlob"] = {"write": _deflate(raw), "originalSize": len(raw)}
    if exts:
        req[4] = exts
    copts = {"up": True}
    if opts.get("userVerification", "preferred") in ("required", "preferred") and can_uv:
        copts["uv"] = True
    req[5] = copts
    return 0x02, req


def format_ctap_response(cmd: str, rp_id: str, cd_json: bytes, opts: dict[str, Any], info: dict[Any, Any], resp: dict[Any, Any]) -> dict[str, Any]:
    ad = resp.get(2)
    if not isinstance(ad, bytes) or len(ad) < 37:
        raise ProtocolError("UnknownError", "Invalid authenticatorData from phone.")
    if not hmac.compare_digest(ad[:32], hashlib.sha256(rp_id.encode("utf-8")).digest()):
        raise ProtocolError("SecurityError", "Authenticator rpIdHash mismatch.")
    req_exts = opts.get("extensions") if isinstance(opts.get("extensions"), dict) else {}
    ext_out: dict[str, Any] = {}

    if cmd == "create":
        if not (ad[32] & 0x40) or len(ad) < 55:
            raise ProtocolError("UnknownError", "Missing attested credential data.")
        clen = struct.unpack_from("!H", ad, 53)[0]
        cid_raw = ad[55 : 55 + clen]
        cose, _ = cbor_decode_one(ad, 55 + clen, 0)
        spki, alg = cose_to_spki(cose if isinstance(cose, dict) else {})
        att_obj = cbor_encode({"fmt": str(resp.get(1, "none")), "attStmt": resp.get(3) if isinstance(resp.get(3), dict) else {}, "authData": ad})
        transports = [t for t in (info.get(9) or []) if isinstance(t, str)]
        if "hybrid" not in transports:
            transports.append("hybrid")
        uext = resp.get(6) if isinstance(resp.get(6), dict) else {}
        if isinstance(uext.get("prf"), dict):
            po: dict[str, Any] = {}
            if "enabled" in uext["prf"]:
                po["enabled"] = bool(uext["prf"]["enabled"])
            if isinstance(uext["prf"].get("results"), dict) and isinstance(uext["prf"]["results"].get("first"), bytes):
                r = uext["prf"]["results"]
                po["results"] = {"first": b64u_enc(r["first"]), **({"second": b64u_enc(r["second"])} if isinstance(r.get("second"), bytes) else {})}
            ext_out["prf"] = po
        if isinstance(req_exts.get("largeBlob"), dict) and isinstance(uext.get("largeBlob"), dict) and "supported" in uext["largeBlob"]:
            ext_out["largeBlob"] = {"supported": bool(uext["largeBlob"]["supported"])}
        if req_exts.get("credProps"):
            sel = opts.get("authenticatorSelection") if isinstance(opts.get("authenticatorSelection"), dict) else {}
            ext_out["credProps"] = {"rk": sel.get("residentKey") in ("required", "preferred") or bool(sel.get("requireResidentKey"))}
        cid = b64u_enc(cid_raw)
        out_r: dict[str, Any] = {
            "clientDataJSON": b64u_enc(cd_json), "authenticatorData": b64u_enc(ad),
            "attestationObject": b64u_enc(att_obj), "transports": transports, "publicKeyAlgorithm": alg,
            **({"publicKey": b64u_enc(spki)} if spki is not None else {}),
        }
        return {"id": cid, "rawId": cid, "type": "public-key", "authenticatorAttachment": "cross-platform", "response": out_r, "clientExtensionResults": ext_out}

    cdesc, allow = resp.get(1), opts.get("allowCredentials")
    if isinstance(cdesc, dict) and isinstance(cdesc.get("id"), bytes):
        cid_raw = cdesc["id"]
    elif isinstance(allow, list) and len(allow) == 1 and isinstance(allow[0], dict) and isinstance(allow[0].get("id"), str):
        cid_raw = b64u_dec(allow[0]["id"])
    else:
        raise ProtocolError("UnknownError", "Authenticator omitted credential ID.")
    sig = resp.get(3)
    if not isinstance(sig, bytes):
        raise ProtocolError("UnknownError", "Authenticator omitted signature.")
    user = resp.get(4)
    uhandle = user.get("id") if isinstance(user, dict) and isinstance(user.get("id"), bytes) else None
    uext = resp.get(8) if isinstance(resp.get(8), dict) else {}
    if isinstance(uext.get("prf"), dict) and isinstance(uext["prf"].get("results"), dict) and isinstance(uext["prf"]["results"].get("first"), bytes):
        r = uext["prf"]["results"]
        ext_out["prf"] = {"results": {"first": b64u_enc(r["first"]), **({"second": b64u_enc(r["second"])} if isinstance(r.get("second"), bytes) else {})}}
    if isinstance(req_exts.get("largeBlob"), dict):
        lb_req, lb_out = req_exts["largeBlob"], uext.get("largeBlob") if isinstance(uext.get("largeBlob"), dict) else {}
        if lb_req.get("read") is True:
            plain = _inflate(lb_out["blob"], lb_out.get("originalSize")) if isinstance(lb_out.get("blob"), bytes) else None
            ext_out["largeBlob"] = {"blob": b64u_enc(plain)} if plain is not None else {}
        elif "write" in lb_req:
            ext_out["largeBlob"] = {"written": bool(lb_out.get("written", False))}
    cid = b64u_enc(cid_raw)
    out_r = {
        "clientDataJSON": b64u_enc(cd_json), "authenticatorData": b64u_enc(ad), "signature": b64u_enc(sig),
        **({"userHandle": b64u_enc(uhandle)} if uhandle is not None else {}),
    }
    return {"id": cid, "rawId": cid, "type": "public-key", "authenticatorAttachment": "cross-platform", "response": out_r, "clientExtensionResults": ext_out}


def _card_prf_results(blob: Any, session: Any) -> dict[str, str] | None:
    if session is None or not isinstance(blob, bytes):
        return None
    out: dict[str, str] = {}
    for name, value in zip(("first", "second"), card.decrypt_hmac_secret(session.k, blob)):
        out[name] = b64u_enc(value)
    return out


def format_card_response(
    cmd: Any, rp_id: str, cd_json: bytes, opts: dict[str, Any], info: dict[str, Any], resp: dict[str, Any],
    session: Any = None, prf_results: dict[str, str] | None = None,
) -> dict[str, Any]:
    ad = resp.get(2)
    if not isinstance(ad, bytes):
        raise ProtocolError("UnknownError", "The card returned no authenticator data.")
    parsed = card.parse_auth_data(ad, rp_id)
    req_exts = opts.get("extensions") if isinstance(opts.get("extensions"), dict) else {}
    ext_out: dict[str, Any] = {}

    if cmd == "create":
        if not parsed["flags"] & 0x40:
            raise ProtocolError("UnknownError", "Missing attested credential data.")
        cid_raw = parsed["cred_id"]
        if opts.get("attestation") in ("direct", "enterprise"):
            att_obj = cbor_encode({"fmt": str(resp.get(1, "none")), "attStmt": resp.get(3) if isinstance(resp.get(3), dict) else {}, "authData": ad})
        else:
            att_obj = cbor_encode({"fmt": "none", "attStmt": {}, "authData": ad})
        cose = parsed["cose"] if isinstance(parsed["cose"], dict) else {}
        spki, alg = cose_to_spki(cose)
        transports = ["smart-card"] + [t for t in (info.get(9) or []) if isinstance(t, str) and t not in ("hybrid", "internal")]
        if "hmac-secret" in (info.get(2) or []) and isinstance(req_exts.get("prf"), dict):
            ext_out["prf"] = {"enabled": True}
            if prf_results:
                ext_out["prf"]["results"] = prf_results
        if req_exts.get("credProps"):
            sel = opts.get("authenticatorSelection") if isinstance(opts.get("authenticatorSelection"), dict) else {}
            ext_out["credProps"] = {"rk": sel.get("residentKey") in ("required", "preferred") or bool(sel.get("requireResidentKey"))}
        cid = b64u_enc(cid_raw)
        out_r = {
            "clientDataJSON": b64u_enc(cd_json), "authenticatorData": b64u_enc(ad), "attestationObject": b64u_enc(att_obj),
            "transports": transports, "publicKeyAlgorithm": alg,
            **({"publicKey": b64u_enc(spki)} if spki else {}),
        }
        return {"id": cid, "rawId": cid, "type": "public-key", "authenticatorAttachment": "cross-platform", "response": out_r, "clientExtensionResults": ext_out}

    cred = resp.get(1)
    cid_raw = cred.get("id") if isinstance(cred, dict) and isinstance(cred.get("id"), bytes) else None
    if cid_raw is None:
        allow = opts.get("allowCredentials")
        if isinstance(allow, list) and len(allow) == 1 and isinstance(allow[0], dict):
            cid_raw = b64u_dec(allow[0].get("id", ""))
        if cid_raw is None:
            raise ProtocolError("UnknownError", "Authenticator omitted credential ID.")
    sig = resp.get(3)
    if not isinstance(sig, bytes):
        raise ProtocolError("UnknownError", "Authenticator omitted signature.")
    user = resp.get(4)
    uhandle = user.get("id") if isinstance(user, dict) and isinstance(user.get("id"), bytes) else None
    if isinstance(req_exts.get("prf"), dict):
        results = _card_prf_results(card.find_hmac_secret(parsed["extensions"]), session)
        if results:
            ext_out["prf"] = {"results": results}
    cid = b64u_enc(cid_raw)
    out_r = {
        "clientDataJSON": b64u_enc(cd_json), "authenticatorData": b64u_enc(ad), "signature": b64u_enc(sig),
        **({"userHandle": b64u_enc(uhandle)} if uhandle is not None else {}),
    }
    return {"id": cid, "rawId": cid, "type": "public-key", "authenticatorAttachment": "cross-platform", "response": out_r, "clientExtensionResults": ext_out}


def _card_allow_list(opts: dict[str, Any]) -> list[dict[str, Any]] | None:
    allow = opts.get("allowCredentials")
    if not isinstance(allow, list) or not allow:
        return None
    keep: list[dict[str, Any]] = []
    for c in allow:
        if not isinstance(c, dict):
            continue
        try:
            cid = b64u_dec(c.get("id", ""))
        except Exception:
            continue
        if len(cid) == card.CRED_ID_LEN:
            keep.append({"id": cid, "type": str(c.get("type") or "public-key")})
        if len(keep) == card.MAX_CREDENTIALS_IN_LIST:
            break
    if not keep:
        raise ProtocolError("NotAllowedError", "None of the listed credentials is stored on this card.")
    return keep


def _card_check_cancel(cancel: threading.Event) -> None:
    if cancel is not None and cancel.is_set():
        raise ProtocolError("AbortError", "The operation was cancelled.")


def run_card_ceremony(
    req_id: str, cmd: Any, rp_id: str, cd_json: bytes, cd_hash: bytes, opts: dict[str, Any], send: Any, cancel: threading.Event,
) -> None:
    try:
        req_exts = opts.get("extensions") if isinstance(opts.get("extensions"), dict) else {}
        want_prf = isinstance(req_exts.get("prf"), dict)
        send({"type": "state", "id": req_id, "state": "card-waiting", "detail": "Touch the card and enter your PIN."})
        try:
            reader = card.open_reader()
        except card.CardError as e:
            raise ProtocolError("NotAllowedError", e.message or "The card could not be reached.")
        with reader:
            info = card.get_info(reader)
            send({"type": "state", "id": req_id, "state": "card-reading", "detail": "Talking to the card."})
            _card_check_cancel(cancel)

            if cmd == "create":
                sel = opts.get("authenticatorSelection") if isinstance(opts.get("authenticatorSelection"), dict) else {}
                rk = sel.get("residentKey") in ("required", "preferred") or bool(sel.get("requireResidentKey"))
                if rk and info.get(20) == 0:
                    raise ProtocolError(
                        "NotAllowedError",
                        "The card has no free memory for another discoverable passkey. Use a non-resident security-key login on this site instead.",
                    )
                user = opts.get("user") if isinstance(opts.get("user"), dict) else {}
                if not user.get("id"):
                    raise ProtocolError("UnknownError", "Missing user.id in create options.")
                user_id = b64u_dec(user["id"])
                exclude = []
                for c in opts.get("excludeCredentials") or []:
                    if isinstance(c, dict) and c.get("id"):
                        exclude.append({"id": b64u_dec(c["id"]), "type": "public-key"})
                session = card.get_pin_token(reader, card.prompt_pin(), card.PERM_MAKE_CREDENTIAL, rp_id)
                pin_auth_bytes = card.pin_auth(session.token, cd_hash)
                _card_check_cancel(cancel)
                payload = card.build_make_credential(cd_hash, rp_id, user_id, None, rk, pin_auth_bytes, want_prf, None, exclude)
                resp = card.send_ctap(reader, card.CTAP_MAKE_CREDENTIAL, payload)

                prf_results = None
                salts = _prf_salts(req_exts["prf"].get("eval")) if want_prf else None
                if salts is not None:
                    try:
                        _card_check_cancel(cancel)
                        new_id = card.parse_auth_data(resp.get(2), rp_id)["cred_id"]
                        follow = card.build_get_assertion(
                            cd_hash, rp_id, allow=[{"id": new_id, "type": "public-key"}], pin_auth_bytes=pin_auth_bytes,
                            hmac_secret=card.hmac_secret_params(session.cose, session.kh, session.k, list(salts.values())), up=False,
                        )
                        f_resp = card.send_ctap(reader, card.CTAP_GET_ASSERTION, follow)
                        prf_results = _card_prf_results(card.find_hmac_secret(card.parse_auth_data(f_resp.get(2), rp_id)["extensions"]), session)
                    except ProtocolError:
                        prf_results = None
                send({"type": "result", "id": req_id, "credential": format_card_response(cmd, rp_id, cd_json, opts, info, resp, session, prf_results)})
                return

            uv_mode = opts.get("userVerification")
            allow = _card_allow_list(opts)
            session = None
            pin_auth_bytes = None
            if uv_mode != "discouraged":
                session = card.get_pin_token(reader, card.prompt_pin(), card.PERM_GET_ASSERTION, rp_id)
                pin_auth_bytes = card.pin_auth(session.token, cd_hash)
            _card_check_cancel(cancel)
            hmac_secret = None
            salts = _prf_salts(req_exts["prf"].get("eval")) if want_prf else None
            if salts is not None and session is not None:
                hmac_secret = card.hmac_secret_params(session.cose, session.kh, session.k, list(salts.values()))
            payload = card.build_get_assertion(cd_hash, rp_id, allow=allow, pin_auth_bytes=pin_auth_bytes, hmac_secret=hmac_secret, up=True)
            resp = card.send_ctap(reader, card.CTAP_GET_ASSERTION, payload)
            send({"type": "result", "id": req_id, "credential": format_card_response(cmd, rp_id, cd_json, opts, info, resp, session)})
    except card.CardError as e:
        raise ProtocolError("NotAllowedError", e.message or "The card could not be reached.")


# ============================================================ Ceremony & stdio loop

def _pad_frame(mtype: int, payload: bytes) -> bytes:
    extra = 32 - (len(payload) % 32)
    return bytes([mtype]) + payload + b"\x00" * (extra - 1) + bytes([extra - 1])


def _unpad_frame(data: bytes) -> bytes:
    if not data or data[-1] + 1 > len(data):
        raise ProtocolError("NotAllowedError", "invalid tunnel padding", retryable=True)
    return data[: len(data) - data[-1] - 1]


def _card_mode() -> str:
    mode = os.environ.get("MINIPASSKEY_CARD", "auto").strip().lower()
    return mode if mode in ("auto", "off", "only") else "auto"


def run_ceremony(req: dict[str, Any], psl: PublicSuffixMatcher, send: Any, cancel: threading.Event, switch: threading.Event | None = None) -> None:
    req_id = str(req.get("id", ""))
    try:
        cmd, origin, top_origin, opts = req.get("cmd"), str(req.get("origin", "")), req.get("topOrigin"), req.get("options")
        if cmd not in ("get", "create"):
            raise ProtocolError("NotSupportedError", "Unknown WebAuthn command.")
        if top_origin is not None:
            top_origin = str(top_origin)
            _norm_origin(top_origin)
        if not isinstance(opts, dict) or not isinstance(opts.get("challenge"), str):
            raise ProtocolError("TypeError", "Missing WebAuthn challenge.")
        raw_rp = opts.get("rpId") if cmd == "get" else (opts.get("rp") or {}).get("id")
        rp_id = validate_rp_id(origin, raw_rp if isinstance(raw_rp, str) else None, psl)
        card_mode = _card_mode()
        card_state = card.probe() if card_mode != "off" else {"available": False, "detail": "card transport disabled"}
        send({"type": "card", "id": req_id, "available": bool(card_state.get("available")), "reader": card_state.get("reader"), "detail": card_state.get("detail", ""), "remainingDiscoverableCredentials": card_state.get("remainingDiscoverableCredentials")})
        use_card = bool(card_state.get("available")) and (card_mode == "only" or _bluez_adapter() is None or (switch is not None and switch.is_set()))
        if card_mode == "only" and not use_card:
            raise ProtocolError("NotSupportedError", card_state.get("detail") or "No card found.")
        if not use_card and _bluez_adapter() is None:
            raise ProtocolError("NotSupportedError", "No powered Bluetooth adapter found. Turn Bluetooth on first.")

        cd_json = build_client_data(cmd, opts["challenge"], origin, top_origin)
        cd_hash = hashlib.sha256(cd_json).digest()
        t_ms = opts.get("timeout", 120000)
        deadline = time.monotonic() + max(120.0, min(300.0, (float(t_ms) if isinstance(t_ms, (int, float)) else 120000.0) / 1000.0))

        if use_card:
            run_card_ceremony(req_id, cmd, rp_id, cd_json, cd_hash, opts, send, cancel)
            return

        for attempt in range(1, 4):
            static_key, ws, c_send = P256Key(), None, None
            try:
                qr_secret = secrets.token_bytes(16)
                send({"type": "qr", "id": req_id, "fido": build_fido_qr(static_key.pub33, qr_secret, cmd == "create"), "rpId": rp_id, "origin": origin})
                send({"type": "state", "id": req_id, "state": "waiting"})
                advert = await_ble_advert(cable_derive(qr_secret, b"", 1), cancel, deadline, switch)
                send({"type": "state", "id": req_id, "state": "connecting"})

                domain = decode_tunnel_domain(struct.unpack_from("<H", advert, 14)[0])
                url = f"wss://{domain}/cable/connect/{advert[11:14].hex()}/{cable_derive(qr_secret, b'', 2)[:16].hex()}"
                ws = WssClient.connect(url, cancel, deadline)
                hs = NoiseKNpsk0Initiator(static_key, cable_derive(qr_secret, advert, 3)[:32])
                ws.send_frame(0x02, hs.write_message_1())
                hs_resp = ws.recv_binary(cancel, deadline)
                if hs_resp is None:
                    raise ProtocolError("NotAllowedError", "tunnel closed during handshake", retryable=True)
                c_send, c_recv = hs.read_message_2(hs_resp)
                send({"type": "state", "id": req_id, "state": "connected"})

                init_enc = ws.recv_binary(cancel, deadline)
                if init_enc is None:
                    raise ProtocolError("NotAllowedError", "tunnel closed before initial message", retryable=True)
                try:
                    init_msg = cbor_decode(_unpad_frame(c_recv.decrypt(b"", init_enc)))
                    get_info = cbor_decode(init_msg[1]) if isinstance(init_msg, dict) and isinstance(init_msg.get(1), bytes) else None
                except ValueError:
                    raise ProtocolError("NotAllowedError", "failed to decrypt/parse initial message", retryable=True)
                if not isinstance(get_info, dict):
                    raise ProtocolError("NotAllowedError", "invalid getInfo from phone", retryable=True)

                ctap_cmd, ctap_map = build_ctap_request(cmd, rp_id, cd_hash, opts, get_info)
                ws.send_frame(0x02, c_send.encrypt(b"", _pad_frame(1, bytes([ctap_cmd]) + cbor_encode(ctap_map))))

                while True:
                    enc = ws.recv_binary(cancel, deadline)
                    if enc is None:
                        raise ProtocolError("NotAllowedError", "Phone disconnected before finishing.")
                    try:
                        frame = _unpad_frame(c_recv.decrypt(b"", enc))
                    except ValueError:
                        raise ProtocolError("NotAllowedError", "failed to decrypt phone message", retryable=True)
                    if not frame:
                        raise ProtocolError("NotAllowedError", "empty tunnel frame", retryable=True)
                    if frame[0] == 0:
                        raise ProtocolError("NotAllowedError", "The operation was cancelled on your phone.")
                    if frame[0] == 2:  # linking update: intentionally ignored (zero persistence)
                        continue
                    if frame[0] == 1:
                        if len(frame) < 2:
                            raise ProtocolError("UnknownError", "Empty CTAP response from phone.")
                        if frame[1] != 0x00:
                            raise _ctap_error(frame[1])
                        resp = cbor_decode(frame[2:])
                        if not isinstance(resp, dict):
                            raise ProtocolError("UnknownError", "Malformed CTAP response from phone.")
                        send({"type": "result", "id": req_id, "credential": format_ctap_response(cmd, rp_id, cd_json, opts, get_info, resp)})
                        return
            except ProtocolError as e:
                if e.retryable and attempt < 3 and not cancel.is_set() and time.monotonic() < deadline:
                    send({"type": "state", "id": req_id, "state": "restarting", "detail": e.message})
                    cancel.wait(1.0)
                    continue
                raise
            except _SwitchToCard:
                run_card_ceremony(req_id, cmd, rp_id, cd_json, cd_hash, opts, send, cancel)
                return
            finally:
                if ws is not None:
                    if c_send is not None:
                        try:
                            ws.send_frame(0x02, c_send.encrypt(b"", _pad_frame(0, b"")))
                            ws.sock.settimeout(1.0)
                            ws.sock.recv(256)
                        except OSError:
                            pass
                    ws.close()
                static_key.close()
    except ProtocolError as e:
        send({"type": "error", "id": req_id, "name": e.name, "message": e.message})
    except Exception as e:
        send({"type": "error", "id": req_id, "name": "NotAllowedError", "message": f"Host error: {e}"})


def main() -> None:
    lock, stdin, stdout, psl = threading.Lock(), sys.stdin.buffer, sys.stdout.buffer, PublicSuffixMatcher()
    active_t: threading.Thread | None = None
    active_c: threading.Event | None = None
    active_s: threading.Event | None = None
    active_id = ""

    def send(msg: dict[str, Any]) -> None:
        raw = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        if len(raw) <= MAX_OUT:
            with lock:
                try:
                    stdout.write(struct.pack("@I", len(raw)) + raw)
                    stdout.flush()
                except OSError:
                    pass

    while len(hdr := stdin.read(4)) == 4:
        (ln,) = struct.unpack("@I", hdr)
        if ln == 0 or ln > MAX_IN or len(body := stdin.read(ln)) < ln:
            break
        try:
            msg = json.loads(body.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(msg, dict):
            continue
        kind = msg.get("type")
        if kind == "ping":
            send({"type": "pong", "version": VERSION, "bluetooth": _bluez_adapter() is not None, "card": _card_mode() != "off"})
        elif kind == "start":
            if active_t is not None and active_t.is_alive():
                send({"type": "error", "id": str(msg.get("id", "")), "name": "NotAllowedError", "message": "Another passkey request is already in progress."})
                continue
            active_id, active_c, active_s = str(msg.get("id", "")), threading.Event(), threading.Event()
            active_t = threading.Thread(target=run_ceremony, args=(msg, psl, send, active_c, active_s), daemon=True)
            active_t.start()
        elif kind == "transport":
            if active_c is not None and str(msg.get("id", "")) == active_id and msg.get("transport") == "card":
                active_s.set()
        elif kind == "cancel":
            cid = str(msg.get("id", ""))
            if active_c is not None and (not cid or cid == active_id):
                active_c.set()

    if active_c is not None:
        active_c.set()
    if active_s is not None:
        active_s.set()
    if active_t is not None:
        active_t.join(timeout=2.5)


if __name__ == "__main__":
    main()
