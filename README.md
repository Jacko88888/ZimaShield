# ZimaShield for ZimaOS

An independent community project for checking what a home server has scanned, which files it skipped and which events need attention.

**Interactive preview** · This snapshot uses sample data from a modified 0.6.0 staging interface. The scanner, server, installer and live notification service are separate and are not included.

## Try it locally

[Download the preview ZIP](https://github.com/Jacko88888/ZimaShield/archive/refs/heads/main.zip), extract it and open [demo/index.html](demo/index.html) in a browser. No Docker, server, login or network connection is required. The demo cannot inspect or change your files.

1. Open **Scan folders** to see an example scan in progress.
2. Check **Notifications** to compare a simulated detection with a file skipped because of its size.
3. Open **Scan history** and expand a run to see what was checked.
4. Explore **Docker access** and **Schedule** to see the sample container and folder groups.

The demo uses a fixed snapshot. All alerts, counts and times are examples. A skipped file has an unknown result.

## What the live project does

The private installation combines scheduled ClamAV scans, incoming file checks, Docker and SSH monitoring, and optional ntfy alerts. Event monitoring does not block file access. Scan coverage depends on readable folders, exclusions and engine limits.

## Feedback

Which view helped you decide what to check next? If something was confusing, include your browser, screen size and the steps you took. Use only the sample data when sharing screenshots.

[Maintenance checklist](docs/release.md) · [Security](SECURITY.md)
