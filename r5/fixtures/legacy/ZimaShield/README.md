# ZimaShield 0.6.0 — private review candidate

Security monitoring and detection-only ClamAV scanning for ZimaOS/Linux. The dashboard, watcher, SQLite journal, incremental scanner and incident-only notifier are derived from the deployed application. This branch/package is a review candidate, not a supported public installer.

## Security boundaries
- No bundled personal data, live keys, certificates, tokens, passwords, state, logs or database snapshots.
- Choose only specific non-overlapping data folders, never the host root, Docker internals or AppData. Scan roots are read-only. No automatic deletion or quarantine; manual destructive endpoints are disabled by default in this distribution.
- The scanner is not published; it uses loopback inside the dashboard/scanner namespace. The dashboard backend is a private Unix socket. The gateway needs an exact host private IPv4 address, a narrow trusted client subnet, authentication and locally generated TLS.
- Private phone alert provisioning is optional, disabled by default; never use an anonymous server. Host monitoring uses the host Docker API with read-only requests, not a socket mounted into a web container. Root service installation requires review.
- Ransomware checks are heuristic rapid-change detection, not prevention; ClamAV detections do not guarantee complete coverage. Size limits and exclusions appear as skips.

## Requirements
Linux amd64, Docker Engine and Compose v2, Python 3.11+ on host, OpenSSL (or the pinned nginx image), iproute2, util-linux, systemd for host services. Reserve at least 8 GiB available memory when testing alongside other workloads. Official Python, ClamAV, nginx and ntfy image digests are pinned; transitive Python dependency versions are pinned. Initial malware definitions need network access from the scanner to official ClamAV update servers. No credentials are included.

## Staging a new installation
1. Copy folders.example.json outside the release and fill in actual canonical existing data folders. Downloads and incoming are required; other listed groups are optional.
2. Run install.sh with explicit arguments, e.g. `sudo sh install.sh --state /var/lib/zimashield-new --folders /path/to/approved-folders.json --ip PRIVATE_LAN_IP --allow TRUSTED_PRIVATE_CIDR --timezone IANA_TIME_ZONE --confirm-folders`. Substitute real values, not placeholders. Choose a fresh persistent path and project name. The script prompts for a new local dashboard password and creates a new CA/leaf certificate. It stages only, never updates system services.
3. Build the dashboard using the included Dockerfile; review generated compose.json and verify port availability before starting (no deployment if port conflicts). Use `docker compose -f /var/lib/zimashield-new/compose.json config` then `docker compose -f /var/lib/zimashield-new/compose.json up -d scanner dashboard gateway`. Wait for ClamAV PONG, verify anonymous rejection, import only your generated CA public certificate, then open https://PRIVATE_LAN_IP:8099/static/zimashield/index.html. Never bypass certificate verification.
4. Review generated systemd units in config/ and install only those generated units using your distro-supported persistent service directory. Start the monitor/service and schedule timer only after verification. Docker restart policies handle application containers; the schedule revalidates UUID/mount/inode before submitting.
5. For phone alerts, review the separate private provisioning guide. No public/tunnel access is automatically created.

## Rollback
This is a new installation only. Stop the specifically named project using its generated compose file; disable its two generated systemd units/timer if installed. Retain the state directory, including history and quarantine. Do not use compose down -v or remove other containers. Existing deployments are not migrated or overwritten.

## Tests
The included isolated test harness uses separate fixture folders, history, sockets and generated TLS. It never modifies an existing scanner, notification subscription or service. See verification report for which tests actually ran. Community release requires review, licensing and any outstanding live-environment validation.
