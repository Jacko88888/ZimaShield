# v0.7.0 R5 — private review, 29 December 2026

## Verified on isolated test hardware
- R4 established private first-time setup via native ZimaOS cached-image import. Exact private manifest pull denied anonymous access and accepted scoped read-only credentials; the owner personally completed account setup in an isolated browser. Windows CurrentUser and LocalMachine root stores were unchanged.
- R5 local image correction: SHA-256 cfa89fe96c8401e7718f64e083c7475e172ca458f9fdfc8239f29f5b6b49e42c. 110 Linux regression tests passed, zero failures/skips. Dashboard JavaScript syntax passed.
- Unified SSH coverage warning; inactive only from fresh verified disabled-network-SSH evidence. Actual authentication failure alerts and unknown/stale coverage remain.
- Actual restore proof: independent restores of four SQLite snapshots and synthetic file matched SHA-256, SQLite integrity and table counts. HMAC-bound receipt plus exact schema/freshness checks; a bare timestamp is insufficient.
- Dynamic friendly names from installer-approved read-only storage mounts; device-neutral setup wording. Existing data identifiers remain stable for the tested native installation.
- Strict TLS CA/leaf extensions corrected and tested, including exact IP SAN. No validation bypass.
- Two live monitor cycles verified, account and policy unchanged, healthy scanner and seven read-only test mounts retained. Only test dashboard and monitor were recreated. Existing unrelated containers and prior lab preserved. One genuine coverage recovery notification accepted, no pending/uncertain publications.

## Packaging normalization
The tested source manifest is retained in evidence. The review copy neutralizes a legacy personalised optional-photo slot key in two files and aligns five Compose references and generator tag to R5; these are packaging changes, not modifications of the live device. Legacy arbitrary aliases require an explicitly reviewed migration mapping; never silently replace existing user paths. No passwords, tokens, certificates or live records are included. If the package is independently regression-tested, the separate receipt records the actual result.

## Known limitations and release gates
- Private native cold registry start failed; cached graphical install and developer authenticated cold pull passed. Genuine end-user graphical update and different-version rollback have not been certified.
- A true token-free App Store distribution needs separately authorized anonymously pullable release images or vendor-managed distribution. No public release approved.
- Native app-owner SSO and trusted private HTTPS origin are not established on ZimaOS 1.8.1. Current test used offline pairing and isolated trust. The fresh-certificate source fix is included.
- No broad browser-controlled arbitrary folder picker; select verified pre-mounted roots, additional remapping needs a scoped native integration.
- SSH evidence producer on the test device is transient; post-reboot coverage must fail closed until supported persistent integration. No host reboot or ZimaClient acceptance for R5.
- Restore sample is not full-device/offsite independent backup. No automatic deletion/quarantine. No real user data was imported.
- Phone QR credential import and trust automation require separate actual-device testing. Browser visual mockups are illustrative only; no claim of live feature.
- Open-source licence/dependency distribution review and IceWhale App Store review remain required before public publication. Do not label this ZIP a production installer.
