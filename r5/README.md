# ZimaShield v0.7.0 R5 — private GitHub review candidate

**Review only — not published or certified for end-user deployment.**

ZimaShield is a private security dashboard for ZimaOS devices. It combines detection-only ClamAV scanning, incoming-file monitoring, scheduler, Docker inventory, incident-only notifications, owner authentication and offline recovery. No automatic deletion/quarantine, public exposure or default account.

## Package layout

- `ZimaShield/`: full application source, native ZimaOS Compose definition, Docker build recipes, all 110 regression tests, browser acceptance harnesses and prior verification notes.
- `fixtures/legacy/ZimaShield/`: sanitised v0.6 source used solely by migration regression fixtures.
- `docs/`: install, security, recovery, Android ntfy, troubleshooting, release notes, and onboarding proposal.
- `screenshots/`: screenshot review assets from synthetic fixtures; never live data or valid credentials.
- `evidence/`: sanitized test and runtime acceptance records, original tested source hashes and packaging normalization record.
- `scripts/`: local package checksum verification and isolated Linux regression runner.

## Review steps

1. Verify the package: `python3 scripts/verify-package.py`.
2. Read [installation review](docs/INSTALLATION.md) and [release notes](docs/RELEASE-NOTES.md) before running anything.
3. Run tests in a disposable Linux environment. The normal source build is `ZimaShield/Dockerfile.native`; `Dockerfile.r5` reproduces the tested overlay when the verified R4 base image is already local. Never use an unverified image or floating tag.
4. Install only on an authorised test device with separate persistent directories, explicit read-only mounts, private HTTPS and secure owner pairing. The developer-only graphical import route uses a prebuilt local image today.

A true one-click public store installation is **not yet ready**. The authenticated ZimaOS launch assertion, managed private TLS origin, arbitrary-folder broker, token-free image distribution, graphical update and rollback, and reboot acceptance remain gates. Do not change package visibility, publish the repository, or ship publicly without owner approval.

The verified R5 live correction passed 110 Linux tests and two monitor cycles. The review ZIP neutralizes inherited folder aliases and aligns local image references with R5; the packaging evidence explicitly distinguishes the original device test from any independent rerun. Prior verification files inside the source tree are historical, not current release claims.
