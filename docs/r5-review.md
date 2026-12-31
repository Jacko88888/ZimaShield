# R5 review and test results

## R5.2 fresh installation

The [Linux build](https://github.com/Jacko88888/ZimaShield/actions/runs/52887998219) passed 123 regression tests and six dashboard assertions. The [installer and recovery run](https://github.com/Jacko88888/ZimaShield/actions/runs/52888274367) checked anonymous downloads, 17 installer tests, browser exports with two and seven folders, and separate engine and protection status messages.

The isolated Docker test used port 8443. The monitor restricted a test reports directory from 0777 to 0700. The test created a disposable owner and checked the authenticated engine, health, scan status, history and report endpoints. It also verified queue recovery and EICAR detection. The gateway accepted the selected client and rejected another client on an isolated bridge simulating Tailscale addresses. This test did not join a live tailnet.

The [fresh-install helper](../install/ZimaShield-Setup.html) pins `ghcr.io/jacko88888/zimashield-r5@sha256:5247ac1e3b7838dd37e6cf9d51ab0666df9bf56cd490bb7a8bcda34edc77a182`. Previous installers retain their older images. The new helper uses separate AppData and does not migrate existing accounts. Native ZimaOS import, physical reboot, direct Tailscale and handset delivery still require device testing.

## R5.1 startup and recovery

[GitHub Actions run 52691473898](https://github.com/Jacko88888/ZimaShield/actions/runs/52691473898) passed 17 installer and storage tests, Chrome export with two and seven folders, Compose validation and anonymous downloads of all four images. The installer and pinned image are unchanged.

The [initial outage test](https://github.com/Jacko88888/ZimaShield/actions/runs/52691174386) confirmed that Docker cannot start the dashboard while its scanner container is stopped. They share a network namespace. The builder now checks that relationship, startup dependencies and restart policies. The successful test explicitly started the scanner first, then started the dashboard during scanner warmup. It verified the shared network, trusted HTTPS setup page, fresh ntfy permission checks, unchanged folder identities, queue recovery and ClamAV detection of the EICAR test file.

This was an ordered restart on a disposable Docker runner. Automatic recovery after a physical ZimaOS reboot and phone delivery still need testing on the public build. See the [reboot checklist](install-r5.md#after-a-zimaos-restart).

## R5.1 installer validation

The [public download and restart run](https://github.com/Jacko88888/ZimaShield/actions/runs/52666574241) passed all 11 new socket and storage checks. The builder now validates both Compose templates before writing the helper. It rejects missing services, unexpected socket writers, duplicate or nested mounts and ambiguous paths. The generated HTML stayed byte-for-byte identical and the image digest stayed the same. Existing R5.1 testers can keep their current setup.

Chrome produced two-folder and seven-folder configurations. Both passed Compose validation. All four images downloaded anonymously. The isolated Docker test verified HTTPS before and after service restart, fresh private ntfy permission checks, unchanged folder identities and ClamAV test detection. See the [storage guide](install-r5.md#optional-administrator-checks) for checks on a physical device.

## ZimaOS 1.8.1 compatibility and service restart

The [fresh installation and restart test](https://github.com/Jacko88888/ZimaShield/actions/runs/52659072480) passed on a disposable Ubuntu Docker runner with the public R5.1 image. For a new installation, use the [current helper and storage checklist](install-r5.md). Existing R5.1 installs with the correct mappings can keep their configuration. The image digest is unchanged.

A legacy installation kept live Unix sockets inside the host's `/etc` tree. ZimaOS 1.8.1 stopped during configuration preparation when it encountered one. The public helper already used separate AppData directories. The updated helper rejects direct boot and overlay folder selections and checks socket paths and access before generating Compose.

- Chrome generated both two-folder and seven-folder configurations. The tests checked the socket writers and readers, read-only scan mounts and anonymous image downloads.
- The two-folder stack started with both socket files under AppData. After restarting the dashboard, gateway and ntfy, the HTTPS owner page responded again, private ntfy permissions passed a fresh check and the saved folder identities were unchanged.
- The scanner recovered from a simulated unavailable endpoint, rejected incomplete reads and detected the harmless EICAR test fixture.
- Separate mount tests simulated a device number change while retaining the approved filesystem and source. They rejected changes to the filesystem identity or host source. Never clear the saved identities to force a start.

This tests container restarts. A physical ZimaOS 1.8.1 reboot, native graphical import and update, storage aliases on each device and delivery to a physical phone still need independent verification.

## R5.1 startup fix

The [R5.1 build](https://github.com/Jacko88888/ZimaShield/actions/runs/52643787898) verified 186 manifest entries and passed 120 Python tests without skips plus six dashboard assertions. This supersedes the environment limitations in the [pre-build review](../r5/docs/READINESS-REVIEW.md). The [installer](install-r5.md) pins `ghcr.io/jacko88888/zimashield-r5@sha256:12531ed9856e9376a0e0c46c8b7fd140a7ad30da89457d02d6b646ef31735d25` (tag `0.7.0-r5.1`).

The [R5.1 fresh download and runtime check](https://github.com/Jacko88888/ZimaShield/actions/runs/52644011116) passed. Chrome generated two-folder and seven-folder imports. Both passed Compose validation and all four images downloaded without credentials. The two-folder stack started on a disposable Ubuntu runner with an isolated gateway. It passed the private ntfy permission check and HTTPS owner form check. The scanner test simulated an unavailable endpoint, verified queue recovery and retained evidence, rejected an incomplete stream and detected the harmless EICAR fixture with real ClamAV.

The original review notes under `r5/` describe earlier builds and test counts. Use the [current setup instructions](install-r5.md) for fresh installations. Existing installations need a separate upgrade plan.

## Original R5 image verification

The [R5 build](https://github.com/Jacko88888/ZimaShield/actions/runs/52511282868) ran all 110 tests successfully in a disposable Linux container. The [anonymous download test](https://github.com/Jacko88888/ZimaShield/actions/runs/52511467913) pulled the new image without credentials. The [Chrome and Compose checks](https://github.com/Jacko88888/ZimaShield/actions/runs/52511805532) generated two-folder and seven-folder configurations and pulled all four images. Use the [new installer](install-r5.md) for the published build.

Previous R5 image: `ghcr.io/jacko88888/zimashield-r5@sha256:1d6ce834a5c00f57bacf305599cb467e658ee637cb4f7418467d89f3544fd888`

The older restricted run below is retained for reproducibility. Its missing kernel capabilities were available on the subsequent GitHub runner.

## Original R5 Docker start

The [isolated stack test](https://github.com/Jacko88888/ZimaShield/actions/runs/52512016953) passed on a disposable Ubuntu runner. It used the two-folder configuration generated in Chrome. The bootstrap and gateway ran on an internal Docker network instead of the device LAN. The test required mount pins, the private ntfy permission marker, a trusted HTTPS owner form and a healthy ClamAV container. It did not create an owner account, test delivery to a physical phone or exercise the ZimaOS graphical importer.

## Original archive integrity

The archive `ZimaShield-v0.7.0-R5-GitHub-Review.zip` matched the supplied SHA-256 digest `6293a7604496cf97d939041325b043812e3b4ecb91419a5820ced603a7c5ff6b`. The [original manifest](https://github.com/Jacko88888/ZimaShield/blob/58db9253b9bbc9cbfd3afaecacbcf338dcf390de/r5/SHA256SUMS) verified 183 files. Including the manifest, the package contains 184 files.

## Original test history

| Environment | Result | Scope |
| --- | --- | --- |
| Original Board2 build | 110 passed, zero skips | [Original test receipt](../r5/evidence/BOARD2-R5-110-TESTS.txt) before packaging. Read the [packaging notes](../r5/evidence/README.md). |
| Sanitised package in restricted Linux workspace | 99 passed, 10 errors, 1 failed assertion, zero skips | Eight socket creation errors, two SSH fixture errors and one restore receipt assertion. |

The workspace denied Unix socket creation. The SSH and restore tests created files as an unprivileged user. The [SSH reader](../r5/ZimaShield/native/ssh_feed.py) and [restore verifier](../r5/ZimaShield/native/recovery_evidence.py) require root-owned evidence. Keep those checks intact. Reproduce the full run in a disposable Linux environment supporting Unix sockets and root-owned test fixtures before release.

Run `sh r5/scripts/run-tests.sh` from the repository root in that isolated environment with the required Python dependencies installed. Use synthetic data only.

## Before wider testing

- Verify a fresh install, graphical update and rollback using the exact R5 build without a preloaded image or maintainer credentials.
- Check private HTTPS, certificate trust and owner pairing on a clean client. Verify Android delivery on a physical phone.
- Verify mount identity and monitoring after reboot, including whether the SSH evidence source persists. Test ZimaClient separately.
- Treat the database and sample-file restore as partial evidence. Document the remaining recovery scope.
- Review [release limitations](../r5/docs/RELEASE-NOTES.md), licensing, dependencies and [the distribution checklist](release.md) before sharing.
