# ZimaShield for ZimaOS

ZimaShield shows which files ClamAV checked, what it skipped and which incidents need attention. It supports scheduled scans, incoming-file checks, Docker monitoring and optional private ntfy phone alerts. It reports detections without automatically moving or deleting files.

**v0.7.0 R5 · Private review**  
The candidate requires a local build and a prepared test device. The existing private registry image is R4. A fresh one-click App Store install and update remain unverified.

[Browse the R5 source](r5/ZimaShield/) · [Read the installation guide](r5/docs/INSTALLATION.md) · [See all nine setup previews](r5/screenshots/)

![First-time owner verification with synthetic example data](r5/screenshots/01-welcome-owner.png)

## Choose a starting point

| Goal | Where to start |
| --- | --- |
| Explore the interface offline | Open [demo/index.html](demo/index.html) from the downloaded repository. This earlier v0.6 preview uses sample data and never scans your files. |
| Review setup and storage | [Installation](r5/docs/INSTALLATION.md) and [offline pairing helper](r5/ZimaShield/Pair-ZimaShield.html). The wizard selects folders already mounted read-only. |
| Set up phone alerts | [Android ntfy guide](r5/docs/ANDROID-NTFY.md) and [enrolment preview](r5/screenshots/08-phone-enrolment.png). Keep subscriber credentials private. |
| Reset a password or check a backup | [Account and backup recovery](r5/docs/RECOVERY.md). Save the single-use recovery code when prompted. |
| Investigate an issue | [Troubleshooting](r5/docs/TROUBLESHOOTING.md) and [private security reporting](SECURITY.md). |
| Assess release readiness | [Test results](docs/r5-review.md), [known limitations](r5/docs/RELEASE-NOTES.md) and [proposed onboarding](r5/docs/ONBOARDING-PROPOSAL.md). |

## Review the package

The [r5 directory](r5/) preserves the exact review package. The application lives under [r5/ZimaShield](r5/ZimaShield/). The legacy source in [fixtures](r5/fixtures/) exists for migration tests only.

From the repository root, verify the packaged files with `python3 r5/scripts/verify-package.py`. See the [review notes](docs/r5-review.md) before running the regression suite.

A clean scan applies only to the files successfully checked. Review skipped files, inaccessible folders and missing monitoring sources separately.
