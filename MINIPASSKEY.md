# MiniPasskey fork implementation

This repository is a fork of `Victorohrn/phone-passkeys`.

## What changed

The original Rust/native implementation remains unchanged under `host/` and the original browser extension remains under `extension/`. The independently implemented minimal version is under `minipasskey/`:

- `minipasskey/host.py` — dependency-free Python host using only Python stdlib, system OpenSSL 3, and system BlueZ/GLib D-Bus.
- `minipasskey/extension/` — small Firefox extension with WebAuthn bridge, native messaging, QR dialog, and no third-party JavaScript dependencies.
- `minipasskey/test_minipasskey.py` — crypto, Noise, CTAP2, QR, native messaging, security-policy, and JavaScript tests.

The minimal version intentionally does not replace the upstream implementation yet. This keeps the upstream baseline available for comparison and makes review/revert easy. It should be considered experimental until tested with a real Android/iPhone ceremony.

## Security boundaries

The minimal host still necessarily implements cryptography, CTAP2, WebAuthn, caBLE/Hybrid, Noise, WebSocket, QR, and Bluetooth integration. “Dependency-free” means no downloaded Python/Rust/JavaScript packages; it does **not** mean no system cryptographic or Bluetooth libraries. Removing those would increase security risk.

The host enforces HTTPS (or localhost), RP-ID and Public Suffix List checks, related-origin validation, public-IP SSRF checks, authenticated Noise/AES-GCM framing, and authenticator-data RP-ID hash verification.

## Verification

From the installed machine:

```sh
python3 minipasskey/test_minipasskey.py
```

The current test suite passes the local crypto/protocol, QR, native-messaging, Bluetooth-detection, and extension tests. A real phone ceremony remains an integration test.

## Remotes

- `origin`: `eminogrande/phone-passkeys` (this fork)
- `upstream`: `Victorohrn/phone-passkeys`
