# R5 review and test results

## Package integrity

The archive `ZimaShield-v0.7.0-R5-GitHub-Review.zip` matched the supplied SHA-256 digest `6293a7604496cf97d939041325b043812e3b4ecb91419a5820ced603a7c5ff6b`. The [manifest](../r5/SHA256SUMS) verified 183 files. Including the manifest, the package contains 184 files.

## Test results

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
