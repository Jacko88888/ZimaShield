# ZimaShield for ZimaOS

ZimaShield helps you see which files ClamAV scanned, which files it skipped and which incidents need attention. It checks incoming files, runs scheduled scans and can send private phone alerts through **ntfy**. It reports detections without automatically moving or deleting files.

**v0.7.0 R5.2 · Community test build · amd64**

R5.2 lets you choose a free HTTPS port, optionally connect one Tailscale client and see separate scanner and protection warnings. The monitor sets private permissions on its own reports directory.

ZimaShield waits for ClamAV before scanning incoming files, retries failed scans and combines duplicate file-size warnings. A verified clean rescan can resolve an earlier scan error while keeping its history. Malware detections still require review.

For a fresh install, download the current helper again. Previously downloaded copies stay pinned to their original image. This installer does not upgrade existing devices.

[Try the offline demo](#try-the-offline-demo) · [Review the source](r5/ZimaShield/) · [Developer build](docs/test-device.md) · [Check test results](docs/r5-review.md)

## Install on a fresh ZimaOS test device

**[Download ZimaShield Setup](https://github.com/Jacko88888/ZimaShield/raw/refs/heads/main/install/ZimaShield-Setup.html)** · [Step-by-step installation](docs/install-r5.md) · [Android ntfy setup](r5/docs/ANDROID-NTFY.md)

For ZimaOS 1.8.1, [check the socket mappings](docs/install-r5.md#zimaos-181-storage-check) before confirming the import. Keep both socket folders in AppData. Using host `/etc` for runtime sockets can block startup on an OS upgrade.

1. Open the downloaded HTML file locally. Choose a free port (try 8443 if 8099 is busy). Enter your ZimaOS LAN IP and the full paths to two separate test folders. The helper runs offline.
2. Choose **Prepare installation file** and keep the tab open. Use **Copy Compose** to import into ZimaOS **Install Custom App → Import → Docker Compose**. The four images download automatically, including the [public R5.2 image](https://github.com/Jacko88888/ZimaShield/actions/runs/52887998219). No local build, GitHub account or registry token is needed.
3. Verify the private certificate as described in the [guide](docs/install-r5.md). Open ZimaShield and enter your one-time owner code. Save your separate recovery code.

Use a disposable amd64 test device. This is a Custom App import. A clean native ZimaOS install and graphical update still need independent testing. The Docker collector has privileged socket access. See [security notes](SECURITY.md).

If your browser shows the file as text, [download the ZIP](https://github.com/Jacko88888/ZimaShield/archive/refs/heads/main.zip), extract it and open `install/ZimaShield-Setup.html`. The older instructions and local image references inside `r5/` are preserved as the original test record. Use the helper above for this build.

![ZimaShield first-time setup showing owner verification](r5/screenshots/01-welcome-owner.png)

[Check automatic startup after a restart](docs/install-r5.md#after-a-zimaos-restart) · Includes expected service states and troubleshooting for missing tiles or delayed scanning.

## Try the offline demo

1. [Download the repository ZIP](https://github.com/Jacko88888/ZimaShield/archive/refs/heads/main.zip) and extract it.
2. Open `demo/index.html` in your browser.
3. Select **Scan history** to see a sample result, then **Notifications** to compare a detection with a file skipped because of its size.

This standalone v0.6 preview uses sample data. It does not scan your device, require a login or send alerts. To see the newer R5 account screens, [browse the nine illustrated examples](r5/screenshots/).

## Explore R5

| Goal | Start here |
| --- | --- |
| Test on an isolated device | [Install the prebuilt image](docs/install-r5.md) |
| Set up an owner account | [Setup and pairing](docs/install-r5.md) · [Account setup preview](r5/screenshots/02-create-account.png) |
| Choose folders and schedules | [Protection settings preview](r5/screenshots/03-protection.png). Select from storage already mounted read-only. |
| Receive private phone alerts | [Android ntfy guide](r5/docs/ANDROID-NTFY.md) · [Phone enrolment preview](r5/screenshots/08-phone-enrolment.png) |
| Reset a password or verify a restore | [Recovery guide](r5/docs/RECOVERY.md). Save your single-use recovery code offline. |
| Understand a warning | [Troubleshooting](r5/docs/TROUBLESHOOTING.md) · [Security and reporting](SECURITY.md) |
| Review the implementation | [Native Dockerfile](r5/ZimaShield/Dockerfile.native) · [Historical lab template](r5/ZimaShield/Apps/ZimaShield/docker-compose.yml) · [Regression tests](r5/ZimaShield/tests/) |

## What a clean result means

A clean scan covers only the files successfully checked. Review exclusions, skipped files and unavailable folders separately. Incoming monitoring does not block file access. SSH coverage depends on a separate host integration. A successful sample restore does not establish that your entire device can be recovered.

## Project status

This independent community project is under review. See the [Original R5 release notes](r5/docs/RELEASE-NOTES.md), [verification record](docs/r5-review.md) and [remaining release checks](docs/release.md). The [onboarding proposal](r5/docs/ONBOARDING-PROPOSAL.md) describes planned features.

The [R5 package](r5/) includes the startup fix alongside historical review notes and migration fixtures. No project licence has been selected. Third-party components retain their own terms.
