# ZimaShield 0.7.0 - private review candidate

**Native ZimaOS review:** Read NATIVE-ARCHITECTURE.md first. This source contains a new native Compose candidate in Apps/ZimaShield; the former standalone host installer below is legacy review material, not the normal native GUI route. Subsequent R4/R5 cached-image native GUI acceptance passed in the isolated lab; private cold GUI installation, independent graphical rollback and reboot acceptance remain unverified. See the package-level installation guide and release notes.

A private security dashboard and detection-only ClamAV scanner for Linux/ZimaOS. Version 0.7 introduces browser-based owner setup, account management and offline recovery while preserving the 0.6 corrected scanner, incident-only alerts, dashboard and journal. No public exposure, automatic deletion, or default dashboard account.

## What the owner sees

1. Open the private HTTPS dashboard using the installation's trusted public CA.
2. Verify ownership with the single-use setup code supplied locally by the installer (or the existing username/password during migration).
3. Create a custom username/password, review approved storage mounts, choose schedules, optionally request private ntfy alerts, and save the one-time recovery code offline.
4. Sign in through the branded login page. Settings -> Account & Security provides username/password changes, recovery regeneration, sign-out-all and protection settings. Each sensitive change requires the current password.
5. Forgot password uses the saved recovery code; it is consumed, the password is reset, all sessions are revoked, and a replacement code is shown once.

No terminal is needed for those browser workflows. The account store uses salted PBKDF2-HMAC-SHA256 (600,000 iterations), random hashed session identifiers, secure HttpOnly SameSite=Strict cookies, CSRF validation, 30-minute inactivity and 12-hour absolute expiry, and persistent attempt throttling. Recovery codes have 256 bits of random entropy and are stored only as digests. Passwords must contain at least eight characters; a unique long passphrase is recommended. The original gateway Basic authentication is removed only for the dashboard, not for the separate private ntfy subscriber.

## Installation boundary

**This is a source review candidate, not an installer certified on a clean ZimaOS device.** The normal account workflows are implemented and browser-tested. The included local graphical installer is designed for a desktop Linux administrator, using the OS privilege dialog and building the source image from pinned dependencies. It generates the owner code locally and shows the public CA without exposing the private key. It has not yet been run on a clean graphical Linux host with Docker; do not treat the source-only ZIP as a one-click ZimaOS App Store release.

- Open `Install-ZimaShield.pyw` using a Linux graphical file manager/Python 3 with Tkinter and PolicyKit. Choose a *new* persistent application data location, actual source folders and explicit private interface/CIDR. Save the setup code before installing. Existing projects are rejected. Optional private phone provisioning creates independent enrollment. The installer never mounts Docker into the web container.
- After the private install finishes, save only the public CA certificate and verify its fingerprint with the installer before trusting it. Open the selected IP and port 8099. Never bypass a browser certificate error.
- A headless ZimaOS browser-only installation still needs a verified App Store/Portainer packaging workflow for the host bootstrap, restricted mounts and startup services. Docker Compose import alone does not create the required host-side monitoring and owner-proof state. Do not import a fabricated Compose or install a guessed image tag. See INSTALLATION-GATES.md.
- For an administrator-only fallback, `install.sh` stages a new candidate using validated actual paths; see INSTALLATION-GATES.md. This fallback is not represented as a normal end-user browser workflow.

## Storage and notifications

The installer makes explicit read-only, individually verified mounts. The browser may select or omit only those mounted roots; it cannot add arbitrary host paths or grant itself permissions. Downloads and Incoming remain required for the existing continuous watcher. Nightly and weekly scans use the selected groups and configured local times. The 512 MiB stream/file limit, full-stream correction, incremental cache epoch, signature checks and exclusion reporting are retained. An empty folder or a skipped file is not evidence of protection.

The separate optional ntfy service uses the existing deny-all authorization and scoped publisher/subscriber. Browser setting controls whether alerts are requested; an unprovisioned service stays pending, not magically enabled. Normal scan results remain dashboard-only; no anonymous or public endpoint is created. See PRIVATE-ALERTS.md.

## Upgrade and rollback

Use the quiesced, verified snapshot staging tool in MIGRATION.md, not the new installer over an existing state path. It preserves old data, history, quarantine, folder selection, cache, TLS, notification database and configuration. Existing owner must prove possession of the legacy SHA-512 crypt credentials. The original snapshot remains unchanged. Custom live gateway layouts and ZimaClient tunnel integration require independent isolated acceptance before rollout.

## Verification and review

See NATIVE-VERIFICATION.json and NATIVE-ARCHITECTURE.md; see BASELINE-v0.7.0-VERIFICATION.md for the previous standalone review for exact executed tests and blockers. The separate v0.6 baseline receipt is historical only. Run the included regression suite and Docker acceptance harness on a disposable Linux/ZimaOS host; the browser harness uses real Chromium and trusted fixture-only TLS, but scanner and gateway transport are simulated for that harness. Nothing in this package accesses a particular live Cube, user, certificate, token or repository. Do not publish until the remaining gates pass and the owner approves licensing/publication.
