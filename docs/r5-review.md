# R5 review and test results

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
