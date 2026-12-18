# Changelog

All notable changes to this fork are recorded here.

## Unreleased — 2026-12-18

- Added `minipasskey/card.py`: a second authenticator transport that speaks CTAP2 (CBOR) to the FIDO2 applet of a contact smart card over PC/SC (`pcscd` + `libpcsclite` via `ctypes`). No `pyscard`, `libfido2` or PKCS#11 dependency.
- Wired the card into `minipasskey/host.py`: card probe in the pong message, `run_card_ceremony`, `format_card_response`, PRF (`hmac-secret`) results, `MINIPASSKEY_CARD=auto|off|only`. The phone (caBLE) path is unchanged.
- Updated the Firefox extension (`minipasskey/extension/`, version 1.1.0, permissions unchanged) with a "use the card" choice in the ceremony dialog and `card-waiting` / `card-reading` states.
- A create request for a discoverable passkey is refused up front with `NotAllowedError` when the card reports no free memory (`getInfo` key 20 is 0), pointing the user at a non-resident security-key login instead.
- Added four offline tests (fake reader, no card touched): CTAP2 framing over PC/SC, authenticator-data parsing and `hmac-secret` parameters, a `pinUvAuthToken` request against a simulated authenticator, and create/get response formatting plus `run_card_ceremony`.
- Verified with `python3 minipasskey/test_minipasskey.py` (exit 0) on Debian 13 (trixie), kernel 6.12.121+deb13-amd64, Python 3.13.5: all six original tests and all four card tests passed (`ALL TESTS PASSED`).
- Verified read-only against a real card (`python3 minipasskey/card.py --probe`): reader `HID Global OMNIKEY 5422 Smartcard Reader [OMNIKEY 5422CL Smartcard Reader]`, ATR `3b8180018080`, `pinRetries 6`, `remainingDiscoverableCredentials 0`, algorithms `-7`, `maxCredentialIdLength 112`, `maxMsgSize 1024`, options `rk`, `clientPin`, `pinUvAuthToken`, extensions `hmac-secret`.

### Safety and verification boundaries (card path)

- `UNVERIFIED`: no end-to-end Firefox WebAuthn ceremony with the card; the extension and card code were never exercised together in a browser. Extension files were only syntax-checked with `node --check`.
- `UNVERIFIED`: no PIN, `pinUvAuthToken`, `makeCredential` or `getAssertion` was sent to a real card. Only read-only `getInfo` / `getRetries` were observed.
- `UNVERIFIED`: the unsigned XPI is not persistently enabled by the installed Firefox ESR 153.9.0 because signature enforcement disables it.
- Incident: during development one made-up PIN was sent to the card as a test, which is a mistake; the FIDO2 retry counter went from 8 to 6. A correct PIN resets it to 8; at 0 the applet re-randomises its wrapping keys and every credential on it is lost. No further PIN was sent afterwards.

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
