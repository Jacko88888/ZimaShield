# ZimaShield for ZimaOS

ZimaShield helps you see which files ClamAV scanned, which files it skipped and which incidents need attention. It checks incoming files, runs scheduled scans and can send private phone alerts through **ntfy**. It reports detections without automatically moving or deleting files.

**v0.7.0 R5 · Community source preview · amd64**

[Try the offline demo](#try-the-offline-demo) · [Review the source](r5/ZimaShield/) · [Build for a test device](docs/test-device.md) · [Check test results](docs/r5-review.md)

> **Installation status**  
> R5 currently requires a local image build, private HTTPS trust and a one-time owner code. The ZimaOS App Store installer and graphical update path are still under test. The private R4 image is a different build.

![ZimaShield first-time setup showing owner verification](r5/screenshots/01-welcome-owner.png)

## Try the offline demo

1. [Download the repository ZIP](https://github.com/Jacko88888/ZimaShield/archive/refs/heads/main.zip) and extract it.
2. Open `demo/index.html` in your browser.
3. Select **Scan history** to see a sample result, then **Notifications** to compare a detection with a file skipped because of its size.

This standalone v0.6 preview uses sample data. It does not scan your device, require a login or send alerts. To see the newer R5 account screens, [browse the nine illustrated examples](r5/screenshots/).

## Explore R5

| Goal | Start here |
| --- | --- |
| Test on an isolated device | [Build and test guide](docs/test-device.md) · [Installation walkthrough](r5/docs/INSTALLATION.md) |
| Set up an owner account | [Offline pairing utility](r5/ZimaShield/Pair-ZimaShield.html) · [Account setup preview](r5/screenshots/02-create-account.png) |
| Choose folders and schedules | [Protection settings preview](r5/screenshots/03-protection.png). Select from storage already mounted read-only. |
| Receive private phone alerts | [Android ntfy guide](r5/docs/ANDROID-NTFY.md) · [Phone enrolment preview](r5/screenshots/08-phone-enrolment.png) |
| Reset a password or verify a restore | [Recovery guide](r5/docs/RECOVERY.md). Save your single-use recovery code offline. |
| Understand a warning | [Troubleshooting](r5/docs/TROUBLESHOOTING.md) · [Security and reporting](SECURITY.md) |
| Review the implementation | [Native Dockerfile](r5/ZimaShield/Dockerfile.native) · [Compose template](r5/ZimaShield/Apps/ZimaShield/docker-compose.yml) · [Regression tests](r5/ZimaShield/tests/) |

## What a clean result means

A clean scan covers only the files successfully checked. Review exclusions, skipped files and unavailable folders separately. Incoming monitoring does not block file access. SSH coverage depends on a separate host integration. A successful sample restore does not establish that your entire device can be recovered.

## Project status

This independent community project is under review. See the [R5 release notes](r5/docs/RELEASE-NOTES.md), [verification record](docs/r5-review.md) and [remaining release checks](docs/release.md). The [onboarding proposal](r5/docs/ONBOARDING-PROPOSAL.md) describes planned features.

The [R5 package](r5/) is preserved as supplied, including historical review notes and migration fixtures. No project licence has been selected. Third-party components retain their own terms.
