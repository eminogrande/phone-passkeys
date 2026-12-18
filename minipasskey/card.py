#!/usr/bin/env python3
"""CTAP2 over PC/SC for the FIDO2 applet on a Nuri card.

Read-only probe, no PIN involved:

    python3 minipasskey/card.py --probe

Everything else is driven by minipasskey/host.py. No third-party packages:
pcsc-lite and OpenSSL are reached through ctypes.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import fcntl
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
from ctypes import POINTER, byref, c_int, c_long, c_ubyte, c_ulong, c_void_p, create_string_buffer

FIDO_AID = bytes.fromhex("A0000006472F0001")
SELECT_APDU = b"\x00\xA4\x04\x00\x08" + FIDO_AID + b"\x00"
GET_RESPONSE = b"\x00\xC0\x00\x00\x00"

CTAP_MAKE_CREDENTIAL = 0x01
CTAP_GET_ASSERTION = 0x02
CTAP_GET_INFO = 0x04
CTAP_CLIENT_PIN = 0x06

CLIENT_PIN_GET_RETRIES = 0x01
CLIENT_PIN_GET_KEY_AGREEMENT = 0x02
CLIENT_PIN_GET_TOKEN_WITH_PERMISSIONS = 0x09

PERM_MAKE_CREDENTIAL = 0x01
PERM_GET_ASSERTION = 0x02

PIN_PROTOCOL = 2
CRED_ID_LEN = 112
MAX_USER_ID_LENGTH = 64
MAX_CREDENTIALS_IN_LIST = 23
MAX_CHUNK = 200
MAX_CTAP_REQUEST = 1024
RECV_BUFFER = 4096 + 2
READER_NAME_BUFFER = 256

SCARD_SCOPE_USER = 0x0000
SCARD_SHARE_SHARED = 2
SCARD_PROTOCOL_T0 = 0x0001
SCARD_PROTOCOL_T1 = 0x0002
SCARD_PROTOCOL_ANY = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1
SCARD_LEAVE_CARD = 0
MAX_ATR_SIZE = 33

_PCSC_ERRORS = {
    0x80100001: "SCARD_E_INTERNAL_ERROR", 0x80100002: "SCARD_E_CANCELLED",
    0x80100003: "SCARD_E_INVALID_HANDLE", 0x80100004: "SCARD_E_INVALID_PARAMETER",
    0x80100005: "SCARD_E_INVALID_TARGET", 0x80100006: "SCARD_E_NO_MEMORY",
    0x80100007: "SCARD_E_WAITED_TOO_LONG", 0x80100008: "SCARD_E_INSUFFICIENT_BUFFER",
    0x80100009: "SCARD_E_UNKNOWN_READER", 0x8010000A: "SCARD_E_TIMEOUT",
    0x8010000B: "SCARD_E_SHARING_VIOLATION", 0x8010000C: "SCARD_E_NO_SMARTCARD",
    0x8010000D: "SCARD_E_UNKNOWN_CARD", 0x8010000E: "SCARD_E_CANT_DISPOSE",
    0x8010000F: "SCARD_E_PROTO_MISMATCH", 0x80100010: "SCARD_E_NOT_READY",
    0x80100011: "SCARD_E_INVALID_VALUE", 0x80100012: "SCARD_E_SYSTEM_CANCELLED",
    0x80100013: "SCARD_E_COMM_ERROR", 0x80100014: "SCARD_F_UNKNOWN_ERROR",
    0x80100015: "SCARD_E_INVALID_ATR", 0x80100016: "SCARD_E_NOT_TRANSACTED",
    0x80100017: "SCARD_E_READER_UNAVAILABLE", 0x80100018: "SCARD_P_SHUTDOWN",
    0x80100019: "SCARD_E_PCI_TOO_SMALL", 0x8010001A: "SCARD_E_READER_UNSUPPORTED",
    0x8010001B: "SCARD_E_DUPLICATE_READER", 0x8010001C: "SCARD_E_CARD_UNSUPPORTED",
    0x8010001D: "SCARD_E_NO_SERVICE", 0x8010001E: "SCARD_E_SERVICE_STOPPED",
    0x8010001F: "SCARD_E_UNEXPECTED", 0x80100020: "SCARD_E_ICC_INSTALLATION",
    0x80100021: "SCARD_E_ICC_CREATEORDER", 0x8010002E: "SCARD_E_NO_READERS_AVAILABLE",
    0x8010002F: "SCARD_E_COMM_DATA_LOST", 0x80100065: "SCARD_W_UNSUPPORTED_CARD",
    0x80100066: "SCARD_W_UNRESPONSIVE_CARD", 0x80100067: "SCARD_W_UNPOWERED_CARD",
    0x80100068: "SCARD_W_RESET_CARD", 0x80100069: "SCARD_W_REMOVED_CARD",
    0x8010006A: "SCARD_W_SECURITY_VIOLATION", 0x8010006B: "SCARD_W_WRONG_CHV",
    0x8010006C: "SCARD_W_CHV_BLOCKED", 0x8010006D: "SCARD_W_EOF",
    0x8010006E: "SCARD_W_CANCELLED_BY_USER",
}
_NO_CARD = (0x8010000C, 0x8010000D, 0x80100067, 0x80100069)
_NO_READER = (0x80100009, 0x80100017, 0x8010002E)

# COSE_Key map header the applet expects: {1:2, 3:-25, -1:1, -2:x, -3:y}.
_COSE_PREAMBLE = bytes.fromhex("A5010203381820012158 20".replace(" ", ""))


class CardError(Exception):
    NO_READER = "no-reader"
    NO_CARD = "no-card"
    NO_APPLET = "no-applet"
    TRANSPORT = "transport"

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


_LIB = None
_HOST = None
_CBC = None


def _h():
    global _HOST
    if _HOST is None:
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        import host

        _HOST = host
    return _HOST


def _lib():
    global _LIB
    if _LIB is None:
        lib = ctypes.CDLL(ctypes.util.find_library("pcsclite") or "libpcsclite.so.1")
        for fn, args, res in (
            ("SCardEstablishContext", [c_ulong, c_void_p, c_void_p, POINTER(c_long)], c_long),
            ("SCardReleaseContext", [c_long], c_long),
            ("SCardListReaders", [c_long, c_void_p, c_void_p, POINTER(c_ulong)], c_long),
            ("SCardConnect", [c_long, c_void_p, c_ulong, c_ulong, POINTER(c_long), POINTER(c_ulong)], c_long),
            ("SCardTransmit", [c_long, c_void_p, c_void_p, c_ulong, c_void_p, c_void_p, POINTER(c_ulong)], c_long),
            ("SCardDisconnect", [c_long, c_ulong], c_long),
            ("SCardStatus", [c_long, c_void_p, POINTER(c_ulong), POINTER(c_ulong), POINTER(c_ulong), c_void_p, POINTER(c_ulong)], c_long),
        ):
            f = getattr(lib, fn)
            f.argtypes, f.restype = args, res
        _LIB = lib
    return _LIB


def _pci(proto: int):
    if proto == SCARD_PROTOCOL_T1:
        name = "g_rgSCardT1Pci"
    elif proto == SCARD_PROTOCOL_T0:
        name = "g_rgSCardT0Pci"
    else:
        raise CardError(CardError.TRANSPORT, f"the reader negotiated an unknown protocol (0x{proto:X})")
    return c_void_p(ctypes.addressof(ctypes.c_ulong.in_dll(_lib(), name)))


def _rc(rv: int) -> int:
    return rv & 0xFFFFFFFF


def _pcsc_name(rv: int) -> str:
    return _PCSC_ERRORS.get(_rc(rv), "unknown PC/SC status")


def _check(rv: int, what: str) -> None:
    if _rc(rv) != 0:
        raise CardError(CardError.TRANSPORT, f"{what} failed: {_pcsc_name(rv)} (0x{_rc(rv):08X})")


class PcscReader:
    def __init__(self, name: str) -> None:
        self.name = name
        self.atr = b""
        self._lib = _lib()
        self._ctx = c_long(0)
        self._card = None
        self._proto = 0
        self._lock_fd = None
        self._closed = False

    def __enter__(self) -> "PcscReader":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _lock(self) -> None:
        digest = hashlib.sha256(self.name.encode()).hexdigest()[:24]
        path = os.path.join(tempfile.gettempdir(), f"nuri-pcsc-{digest}.lock")
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            os.close(fd)
            raise CardError(CardError.TRANSPORT, "cannot take the reader lock")
        self._lock_fd = fd

    def _connect(self, proto: int) -> None:
        card, active = c_long(0), c_ulong(0)
        rv = _rc(self._lib.SCardConnect(self._ctx, self.name.encode(), SCARD_SHARE_SHARED, proto, byref(card), byref(active)))
        if rv != 0:
            code = CardError.NO_CARD if rv in _NO_CARD else CardError.NO_READER if rv in _NO_READER else CardError.TRANSPORT
            raise CardError(code, f"cannot connect to {self.name!r}: {_pcsc_name(rv)} (0x{rv:08X})")
        self._card, self._proto = card.value, active.value or proto

    def _disconnect(self) -> None:
        if self._card is not None:
            self._lib.SCardDisconnect(self._card, SCARD_LEAVE_CARD)
            self._card = None

    def _read_atr(self) -> None:
        name_len, state, proto, atr_len = c_ulong(READER_NAME_BUFFER), c_ulong(0), c_ulong(0), c_ulong(MAX_ATR_SIZE)
        atr = (c_ubyte * MAX_ATR_SIZE)()
        rv = self._lib.SCardStatus(self._card, create_string_buffer(READER_NAME_BUFFER), byref(name_len), byref(state), byref(proto), atr, byref(atr_len))
        if _rc(rv) == 0:
            self.atr = bytes(atr[: atr_len.value])

    def _raw(self, apdu: bytes) -> tuple[bytes, int]:
        send = (c_ubyte * len(apdu)).from_buffer_copy(apdu)
        recv = (c_ubyte * RECV_BUFFER)()
        n = c_ulong(RECV_BUFFER)
        rv = self._lib.SCardTransmit(self._card, _pci(self._proto), send, len(apdu), None, recv, byref(n))
        _check(rv, "SCardTransmit")
        data = bytes(recv[: n.value])
        if len(data) < 2:
            raise CardError(CardError.TRANSPORT, "the card returned a truncated response")
        return data[:-2], (data[-2] << 8) | data[-1]

    def transmit(self, apdu: bytes) -> tuple[bytes, int]:
        data, sw = self._raw(apdu)
        if sw & 0xFF00 == 0x6C00 and len(apdu) >= 5:
            data, sw = self._raw(apdu[:-1] + bytes([sw & 0xFF]))
        for _ in range(32):
            if sw & 0xFF00 != 0x6100:
                break
            more, sw = self._raw(GET_RESPONSE[:-1] + bytes([sw & 0xFF]))
            data += more
        return data, sw

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._disconnect()
        self._lib.SCardReleaseContext(self._ctx)
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None


def list_readers() -> list[str]:
    lib = _lib()
    ctx = c_long(0)
    _check(lib.SCardEstablishContext(SCARD_SCOPE_USER, None, None, byref(ctx)), "SCardEstablishContext")
    try:
        n = c_ulong(0)
        rv = _rc(lib.SCardListReaders(ctx, None, None, byref(n)))
        if rv == 0x8010002E or n.value == 0:
            return []
        _check(rv, "SCardListReaders")
        buf = (c_ubyte * n.value)()
        _check(lib.SCardListReaders(ctx, None, buf, byref(n)), "SCardListReaders")
        raw = bytes(buf[: n.value])
        return [s.decode("utf-8", "replace") for s in raw.split(b"\0") if s]
    finally:
        lib.SCardReleaseContext(ctx)


def open_reader(name: str | None = None) -> PcscReader:
    names = list_readers()
    if not names:
        raise CardError(CardError.NO_READER, "No smart-card reader found.")
    if name is None:
        name = names[0]
    elif name not in names:
        raise CardError(CardError.NO_READER, f"Smart-card reader {name!r} is not connected.")
    reader = PcscReader(name)
    try:
        reader._lock()
        _check(reader._lib.SCardEstablishContext(SCARD_SCOPE_USER, None, None, byref(reader._ctx)), "SCardEstablishContext")
        problems: list[str] = []
        card_seen = False
        for proto in (SCARD_PROTOCOL_ANY, SCARD_PROTOCOL_T0, SCARD_PROTOCOL_T1):
            try:
                reader._connect(proto)
            except CardError as exc:
                problems.append(exc.message)
                card_seen = card_seen or exc.code == CardError.NO_CARD
                continue
            try:
                _, sw = reader.transmit(SELECT_APDU)
            except CardError as exc:
                problems.append(exc.message)
                reader._disconnect()
                continue
            if sw == 0x9000 or sw & 0xFF00 == 0x6100:
                reader._read_atr()
                return reader
            problems.append(f"SELECT returned SW {sw:04X}")
            reader._disconnect()
        if card_seen and not problems:
            raise CardError(CardError.NO_CARD, "No card is inserted in the reader.")
        raise CardError(CardError.NO_APPLET, "The card does not answer as a FIDO2 security key: " + "; ".join(problems[-2:]))
    except BaseException:
        reader.close()
        raise


def frame_ctap(command: int, payload: bytes) -> list[bytes]:
    body = bytes([command]) + payload
    if len(body) > MAX_CTAP_REQUEST:
        raise CardError(CardError.TRANSPORT, "The request is too large for the card.")
    out: list[bytes] = []
    for start in range(0, len(body), MAX_CHUNK):
        part = body[start : start + MAX_CHUNK]
        cla = 0x80 if start + len(part) >= len(body) else 0x90
        out.append(bytes([cla, 0x10, 0x00, 0x00, len(part)]) + part + b"\x00")
    return out


def send_ctap(reader: PcscReader, command: int, payload: bytes = b"") -> dict:
    data, sw = b"", 0
    for apdu in frame_ctap(command, payload):
        data, sw = reader.transmit(apdu)
    if sw != 0x9000:
        raise CardError(CardError.TRANSPORT, f"the card returned SW {sw:04X}")
    if not data:
        raise CardError(CardError.TRANSPORT, "the card returned an empty CTAP response")
    if data[0] != 0x00:
        raise card_error(data[0], reader)
    return _h().cbor_decode(data[1:]) if len(data) > 1 else {}


def get_info(reader: PcscReader) -> dict:
    return send_ctap(reader, CTAP_GET_INFO)


def get_retries(reader: PcscReader) -> int | None:
    resp = send_ctap(reader, CTAP_CLIENT_PIN, bytes.fromhex("A201020201"))
    return resp.get(3) if isinstance(resp.get(3), int) else None


def _cbor_text(value: str) -> bytes:
    raw = value.encode("utf-8")
    if not raw:
        return b"\x60"
    if len(raw) <= 23:
        return bytes([0x60 + len(raw)]) + raw
    if len(raw) <= 255:
        return b"\x78" + bytes([len(raw)]) + raw
    raise CardError(CardError.TRANSPORT, "The relying-party ID is too long for the card.")


def _cose_bytes(pub65: bytes) -> bytes:
    return _COSE_PREAMBLE + pub65[1:33] + b"\x22\x58\x20" + pub65[33:65]


def _cose_dict(pub65: bytes) -> dict:
    return {1: 2, 3: -25, -1: 1, -2: pub65[1:33], -3: pub65[33:65]}


def aes256_cbc(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    global _CBC
    h = _h()
    lc = h._lc
    if _CBC is None:
        _CBC = lc.EVP_aes_256_cbc
        _CBC.restype, _CBC.argtypes = c_void_p, []
    if len(key) != 32 or len(iv) != 16 or len(data) % 16:
        raise ValueError("invalid AES-256-CBC input")
    ctx = lc.EVP_CIPHER_CTX_new()
    try:
        enc = 1 if encrypt else 0
        h._chk(lc.EVP_CipherInit_ex(ctx, _CBC(), None, key, iv, enc), "cbc")
        h._chk(lc.EVP_CIPHER_CTX_set_padding(ctx, 0), "cbc nopad")
        out, n1, n2 = create_string_buffer(len(data) + 16), c_int(0), c_int(0)
        h._chk(lc.EVP_CipherUpdate(ctx, out, byref(n1), data, len(data)), "cbc upd")
        h._chk(lc.EVP_CipherFinal_ex(ctx, byref(out, n1.value), byref(n2)), "cbc fin")
        return out.raw[: n1.value + n2.value]
    finally:
        lc.EVP_CIPHER_CTX_free(ctx)


def _derive(shared_x: bytes) -> tuple[bytes, bytes]:
    prk = hmac.digest(b"\x00" * 32, shared_x, "sha256")
    return hmac.digest(prk, b"CTAP2 AES key\x01", "sha256"), hmac.digest(prk, b"CTAP2 HMAC key\x01", "sha256")


class PinSession:
    def __init__(self, token: bytes, k: bytes, kh: bytes, cose: dict) -> None:
        self.token, self.k, self.kh, self.cose = token, k, kh, cose


def get_pin_token(reader: PcscReader, pin: str, permissions: int, rp_id: str) -> PinSession:
    h = _h()
    resp = send_ctap(reader, CTAP_CLIENT_PIN, bytes.fromhex("A201020202"))
    # Response is {1: COSE_Key}; the COSE_Key holds x (-2) and y (-3) as 32-byte strings.
    cose = resp.get(1) if isinstance(resp, dict) else None
    if not isinstance(cose, dict) or not isinstance(cose.get(-2), (bytes, bytearray)) or not isinstance(cose.get(-3), (bytes, bytearray)):
        raise CardError(CardError.TRANSPORT, "the card returned an unusable key-agreement key")
    card_pub = b"\x04" + bytes(cose[-2]) + bytes(cose[-3])
    if len(card_pub) != 65:
        raise CardError(CardError.TRANSPORT, "the card returned an unusable key-agreement key")
    platform = h.P256Key()
    try:
        k, kh = _derive(platform.ecdh(card_pub))
        iv = secrets.token_bytes(16)
        pin_hash = hashlib.sha256(pin.encode("utf-8")).digest()[:16]
        req = (
            b"\xA6\x01\x02\x02\x09\x03"
            + _cose_bytes(platform.pub65)
            + b"\x06\x58\x20"
            + iv
            + aes256_cbc(k, iv, pin_hash, True)
            + b"\x09"
            + bytes([permissions])
            + b"\x0A"
            + _cbor_text(rp_id)
        )
        token_enc = bytes(send_ctap(reader, CTAP_CLIENT_PIN, req)[1])
    finally:
        platform.close()
    return PinSession(aes256_cbc(k, token_enc[:16], token_enc[16:], False), k, kh, _cose_dict(platform.pub65))


def pin_auth(token: bytes, cd_hash: bytes) -> bytes:
    return hmac.digest(token, cd_hash, "sha256")


def hmac_secret_params(cose: dict, kh: bytes, k: bytes, salts: list[bytes]) -> dict:
    iv = secrets.token_bytes(16)
    salt_enc = iv + aes256_cbc(k, iv, b"".join(salts), True)
    return {1: cose, 2: salt_enc, 3: hmac.digest(kh, salt_enc, "sha256"), 4: PIN_PROTOCOL}


def decrypt_hmac_secret(k: bytes, blob: bytes) -> list[bytes]:
    plain = aes256_cbc(k, blob[:16], blob[16:], False)
    return [plain[i : i + 32] for i in range(0, len(plain) - len(plain) % 32, 32)]


def parse_auth_data(ad: bytes, rp_id: str) -> dict:
    h = _h()
    if len(ad) < 37:
        raise h.ProtocolError("SecurityError", "The card returned truncated authenticator data.")
    if not hmac.compare_digest(ad[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise h.ProtocolError("SecurityError", "The card signed for a different site.")
    flags = ad[32]
    out = {
        "flags": flags,
        "up": bool(flags & 0x01),
        "uv": bool(flags & 0x04),
        "counter": struct.unpack_from("!I", ad, 33)[0],
        "aaguid": b"",
        "cred_id": b"",
        "cose": None,
        "extensions": {},
    }
    pos = 37
    try:
        if flags & 0x40:
            if len(ad) < 55:
                raise h.ProtocolError("SecurityError", "The card returned truncated attested credential data.")
            clen = struct.unpack_from("!H", ad, 53)[0]
            out["aaguid"], out["cred_id"] = ad[37:53], ad[55 : 55 + clen]
            out["cose"], pos = h.cbor_decode_one(ad, 55 + clen, 0)
        if flags & 0x80:
            out["extensions"], _ = h.cbor_decode_one(ad, pos, 0)
    except ValueError:
        raise h.ProtocolError("SecurityError", "The card returned unreadable authenticator data.") from None
    return out


def find_hmac_secret(ext_map) -> bytes | None:
    if not isinstance(ext_map, dict):
        return None
    for key in ("hmac-secret", "prf"):
        value = ext_map.get(key)
        if isinstance(value, bytes):
            return value
    cands = [v for v in ext_map.values() if isinstance(v, bytes) and len(v) in (48, 80)]
    return cands[0] if len(cands) == 1 else None


def _credential_list(entries) -> list[dict]:
    out: list[dict] = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        cid, ctype = entry.get("id"), entry.get("type")
        if not isinstance(cid, bytes) or not isinstance(ctype, str) or len(cid) != CRED_ID_LEN:
            continue
        out.append({"id": cid, "type": ctype})
        if len(out) == MAX_CREDENTIALS_IN_LIST:
            break
    return out


def build_make_credential(
    cd_hash: bytes,
    rp_id: str,
    user_id: bytes,
    user_name: str | None = None,
    rk: bool = False,
    pin_auth_bytes: bytes | None = None,
    hmac_secret: bool = False,
    cred_protect: int | None = None,
    exclude=None,
) -> bytes:
    h = _h()
    if len(user_id) > MAX_USER_ID_LENGTH:
        raise h.ProtocolError("NotSupportedError", "The site's user handle is longer than the card accepts.")
    user: dict = {"id": user_id}
    if user_name:
        user["name"] = user_name
    req: dict = {
        1: cd_hash,
        2: {"id": rp_id},
        3: user,
        4: [{"alg": -7, "type": "public-key"}],
    }
    excluded = _credential_list(exclude)
    if excluded:
        req[5] = excluded
    exts: dict = {}
    if hmac_secret:
        exts["hmac-secret"] = True
    if cred_protect in (1, 2, 3):
        exts["credProtect"] = cred_protect
    if exts:
        req[6] = exts
    if rk:
        req[7] = {"rk": True}
    if pin_auth_bytes is not None:
        req[8], req[9] = pin_auth_bytes, PIN_PROTOCOL
    return h.cbor_encode(req)


def build_get_assertion(
    cd_hash: bytes,
    rp_id: str,
    allow=None,
    pin_auth_bytes: bytes | None = None,
    hmac_secret: dict | None = None,
    up: bool = True,
) -> bytes:
    h = _h()
    req: dict = {1: rp_id, 2: cd_hash, 3: _credential_list(allow)}
    if hmac_secret:
        req[4] = {"hmac-secret": hmac_secret}
    req[5] = {"up": up}
    if pin_auth_bytes is not None:
        req[6], req[7] = pin_auth_bytes, PIN_PROTOCOL
    return h.cbor_encode(req)


def prompt_pin() -> str:
    h = _h()
    try:
        proc = subprocess.run(
            ["zenity", "--password", "--title=Nuri card PIN"],
            capture_output=True, text=True, timeout=120,
        )
    except FileNotFoundError:
        raise h.ProtocolError("NotAllowedError", "zenity is not installed, so the card PIN cannot be requested.")
    except subprocess.TimeoutExpired:
        raise h.ProtocolError("NotAllowedError", "PIN entry cancelled.")
    pin = (proc.stdout or "").rstrip("\r\n")
    if proc.returncode != 0 or not pin:
        raise h.ProtocolError("NotAllowedError", "PIN entry cancelled.")
    return pin


def card_error(code: int, reader: PcscReader | None = None):
    P = _h().ProtocolError
    if code == 0x28:
        return P("NotAllowedError", "The card has no room for another passkey. Delete one from the card, or use a non-resident security-key login.")
    if code == 0x31:
        left = None
        if reader is not None:
            try:
                left = get_retries(reader)
            except Exception:
                left = None
        tail = f" {left} tries left." if isinstance(left, int) else ""
        return P("NotAllowedError", "The card PIN was not accepted." + tail)
    if code == 0x32:
        return P("NotAllowedError", "The card PIN is blocked. The card cannot be used until it is reset.")
    if code == 0x34:
        return P("NotAllowedError", "The card refused further PIN attempts. Unplug the reader, plug it back in and try again.")
    if code == 0x36:
        return P("NotAllowedError", "The card requires a PIN for this request.")
    if code == 0x2E:
        return P("NotAllowedError", "The card holds no passkey for this site.")
    if code == 0x19:
        return P("InvalidStateError", "The card already holds a passkey for this site.")
    if code == 0x33:
        return P("NotAllowedError", "The card rejected the PIN authorisation. Try again.")
    if code == 0x3B:
        return P("NotAllowedError", "The card needs a touch for this request.")
    if code in (0x2F, 0x3A):
        return P("NotAllowedError", "The card timed out waiting for a touch.")
    if code == 0x2B:
        return P("NotSupportedError", "The card does not support this option.")
    if code == 0x2C:
        return P("NotSupportedError", "The card rejected this combination of options.")
    if code == 0x02:
        return P("NotSupportedError", "The card rejected a request parameter.")
    if code == 0x03:
        return P("NotSupportedError", "The card rejected the request length.")
    if code == 0x39:
        return P("NotSupportedError", "The request is too large for the card.")
    if code in (0x11, 0x12):
        return P("UnknownError", "The card could not read the request.")
    if code == 0x3D:
        return P("SecurityError", "The card reported an integrity failure.")
    return P("NotAllowedError", f"The card refused the request (CTAP error 0x{code:02X}).")


def _jsonable(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def probe(timeout: float = 2.0) -> dict:
    out: dict = {
        "available": False, "reader": None, "readers": [], "detail": "", "atr": None,
        "pinRetries": None, "remainingDiscoverableCredentials": None, "info": None,
    }
    try:
        out["readers"] = list_readers()
    except (CardError, OSError) as exc:
        out["detail"] = getattr(exc, "message", None) or str(exc)
        return out
    if not out["readers"]:
        out["detail"] = "No smart-card reader found."
        return out
    out["reader"] = out["readers"][0]
    box: dict = {}

    def work() -> None:
        try:
            with open_reader(out["reader"]) as reader:
                box["atr"] = reader.atr.hex()
                box["info"] = get_info(reader)
                try:
                    box["retries"] = get_retries(reader)
                except Exception:
                    box["retries"] = None
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        out["detail"] = f"The card did not answer within {timeout:g} s."
        return out
    if "error" in box:
        out["detail"] = getattr(box["error"], "message", None) or str(box["error"])
        return out
    info = box.get("info") or {}
    out.update({
        "available": True,
        "atr": box.get("atr"),
        "pinRetries": box.get("retries"),
        "remainingDiscoverableCredentials": info.get(20),
        "detail": "the card answers as a FIDO2 security key",
        "info": _jsonable(info),
    })
    return out


if __name__ == "__main__":
    if "--probe" not in sys.argv[1:]:
        sys.stderr.write("usage: card.py --probe\n")
        sys.exit(2)
    print(json.dumps(probe(), indent=2, sort_keys=True))
