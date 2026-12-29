# ZimaShield v0.7.0 private review

This source-only candidate builds on the verified v0.6 full-stream scanning and incident-only alert corrections. Source changes are limited to account lifecycle, installer/staging, authenticated gateway/scheduler/monitor integration and dynamic protection settings, associated tests and documentation. The original scan-stream worker, 512 MiB limit, signature epoch, exclusions, journal, quarantine policy, and scanner image pin remain.

No terminal is needed for the branded browser owner setup, login, account management or recovery after the host is provisioned. The local graphical installer is included but the native headless ZimaOS app-store install has not passed a disposable real-host test. It is intentionally not labelled as a finished public app-store package.

The source tree contains no production account records, private path mapping, certificates, recovery codes, subscriber credentials, tokens, scan journals, database snapshots, malware files or rollback archive. Synthetic test values in tests are fixture-only. Screenshots are supplied separately from the source ZIP; recovery code images show disposable synthetic codes generated in a closed test environment. No valid user recovery code is included.

No GitHub publication, live Cube modifications, real ntfy publication, or real host service installation occurred in v0.7 development. See VERIFICATION.md for exact outcomes and remaining gates.
