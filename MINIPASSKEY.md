# MiniPasskey fork implementation

This repository is a fork of `Victorohrn/phone-passkeys`.

## What changed

The original Rust/native implementation remains unchanged under `host/` and the original browser extension remains under `extension/`. The independently implemented minimal version is under `minipasskey/`:

- `minipasskey/host.py` — dependency-free Python host using only Python stdlib, system OpenSSL 3, and system BlueZ/GLib D-Bus.
- `minipasskey/card.py` — second transport: CTAP2 (CBOR) spoken directly to the FIDO2 applet of a contact smart card over PC/SC (`pcscd` + `libpcsclite`, loaded with `ctypes`). No `pyscard`, no `libfido2`, no PKCS#11.
- `minipasskey/extension/` — small Firefox extension with WebAuthn bridge, native messaging, QR dialog, and no third-party JavaScript dependencies.
- `minipasskey/test_minipasskey.py` — crypto, Noise, CTAP2, QR, native messaging, security-policy, JavaScript, and offline smart-card tests.

The minimal version intentionally does not replace the upstream implementation yet. This keeps the upstream baseline available for comparison and makes review/revert easy. It should be considered experimental until tested with a real Android/iPhone ceremony.

## Smart-card transport

The card path is an addition; the phone (caBLE) path is unchanged and remains the default when a phone is used.

- Firefox on Linux talks CTAP over USB HID, and Debian's `libfido2` has no PC/SC back end, so the browser cannot reach a contact FIDO2 card by itself. `minipasskey/card.py` reaches the applet itself: `SELECT` the FIDO2 AID `A0000006472F0001`, then send CTAP2 commands as chained APDUs (CLA `0x80`, INS `0x10`).
- Requirements: `pcscd` running, `libpcsclite` (present as `libpcsclite1`/`libpcsclite-dev`), a CCID driver (`libccid`), and `zenity` for the PIN prompt. The host never stores the PIN; it is read once per ceremony, hashed with SHA-256, truncated to 16 bytes and sent encrypted with the pinUvAuth protocol 2 shared secret.
- Selecting the card: the ceremony dialog shows a "use the card" button when the native host reports a readable card. The environment variable `MINIPASSKEY_CARD` controls the mode: `auto` (default, card offered when present), `off` (phone only), `only` (card only).
- `python3 minipasskey/card.py --probe` prints reader, ATR, `getInfo` and `getRetries` without asking for a PIN or changing anything on the card.
- Capacity: a new discoverable (resident) passkey needs 400 bytes of free persistent applet memory; the applet reports `remainingDiscoverableCredentials = min(100, availableMemory / 400)` in `getInfo` key 20. Non-resident credentials (server-stored keys, i.e. plain security-key logins) need no card memory, so the card stays usable as a security key when key 20 is 0. Freeing memory means deleting resident credentials, which is a PIN-authenticated write and is not automated here.

## Security boundaries

The minimal host still necessarily implements cryptography, CTAP2, WebAuthn, caBLE/Hybrid, Noise, WebSocket, QR, and Bluetooth integration. “Dependency-free” means no downloaded Python/Rust/JavaScript packages; it does **not** mean no system cryptographic or Bluetooth libraries. Removing those would increase security risk.

The host enforces HTTPS (or localhost), RP-ID and Public Suffix List checks, related-origin validation, public-IP SSRF checks, authenticated Noise/AES-GCM framing, and authenticator-data RP-ID hash verification.

## Verification

From the installed machine:

```sh
python3 minipasskey/test_minipasskey.py
```

The current test suite passes the local crypto/protocol, QR, native-messaging, Bluetooth-detection, extension, and offline smart-card tests. A real phone ceremony remains an integration test.

`UNVERIFIED` for the card path:

- No end-to-end WebAuthn ceremony in Firefox with the card (the extension and card code have not been exercised together in a browser).
- No `pinUvAuthToken`, `makeCredential` or `getAssertion` was sent to a real card; those request shapes are taken from the CTAP 2.1 specification and the applet source and are covered only by offline tests against a simulated authenticator.
- The PIN path is therefore verified only by offline tests and source reading.

## Remotes

- `origin`: `eminogrande/phone-passkeys` (this fork)
- `upstream`: `Victorohrn/phone-passkeys`
