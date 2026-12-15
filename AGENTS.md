# AGENTS.md

## Project identity

- Repository: `eminogrande/phone-passkeys`
- This is a genuine GitHub fork of `Victorohrn/phone-passkeys`.
- `origin` points to the fork; `upstream` points to Victor's repository.
- The repository is public: never commit credentials, private hostnames, tokens, Firefox profiles, or local backups.

## Implementation boundaries

- Upstream implementation: `host/` and `extension/`. Do not silently replace it.
- Independent experimental implementation: `minipasskey/`.
- Keep the two implementations isolated so changes can be reviewed and reverted independently.
- Never claim end-to-end phone support until a real Android/iPhone ceremony has been tested.
- Treat unsigned Firefox extension behavior separately from native-host behavior; stock Firefox ESR may reject unsigned XPI files.

## Verification

Run:

```sh
python3 minipasskey/test_minipasskey.py
```

Record exact results in `CHANGELOG.md`. Mark real-phone, browser-signature, and other unavailable physical integration checks as `UNVERIFIED`.

## Safety

- Preserve origin derivation from browser sender metadata.
- Preserve RP-ID, Public Suffix List, related-origin, SSRF, authenticated encryption, and authenticator-data checks.
- Do not weaken extension permissions or native-host validation merely to make installation easier.
- Do not commit `/root/phone-passkeys-backup-*` or Firefox profile contents.
