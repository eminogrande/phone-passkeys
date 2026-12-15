# Changelog

All notable changes to this fork are recorded here.

## Unreleased — 2026-12-15

- Added the independently implemented `minipasskey/` Python native host and Firefox extension.
- Added local tests covering OpenSSL crypto, P-256 ECDH, caBLE/Noise, CBOR, CTAP2 formatting, PRF, largeBlob, RP-ID/PSL validation, SSRF checks, QR encoding, native messaging, and JavaScript bridge behavior.
- Added `MINIPASSKEY.md` documenting the fork relationship and security boundary.
- Verified the local test suite with `python3 -u /usr/local/lib/minipasskey/test_minipasskey.py`: all tests passed.
- Verified live native-host ping and Bluetooth adapter detection on the development machine.

### Safety and verification boundaries

- `UNVERIFIED`: a complete real Android/iPhone passkey ceremony has not been demonstrated.
- `UNVERIFIED`: the unsigned replacement XPI is not persistently enabled by the installed Firefox ESR build because signature enforcement disables it.
- The original Rust implementation remains available under `host/`; the Python implementation is additive and isolated under `minipasskey/`.
- The repository is public. No private credentials, native-messaging tokens, Firefox profile data, or local backups are committed.
