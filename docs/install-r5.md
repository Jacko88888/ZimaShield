# Install ZimaShield R5.2 on a ZimaOS test device

**Community beta for amd64.** Use a fresh test device and sample files. This is a ZimaOS Custom App import. It has no local build step, GitHub sign-in or registry token. Leave existing installations and production storage alone.

If you removed R5.1, leave the previous app data alone. This build uses a new directory and requires a new pairing code. Do not install alongside another ZimaShield project.

## 1. Prepare the file on your computer

1. [Download ZimaShield Setup](https://github.com/Jacko88888/ZimaShield/raw/refs/heads/main/install/ZimaShield-Setup.html). If the browser shows text, use [Download ZIP](https://github.com/Jacko88888/ZimaShield/archive/refs/heads/main.zip), extract it and open `install/ZimaShield-Setup.html` in a browser.
2. Enter the device's private LAN IPv4 address. Use a computer on the same subnet. Choose a free HTTPS port. If IP Blocklist uses 8099, keep it running and choose 8443 if available. Confirm `/DATA/AppData/zimashield-r52` is unused. The setup page works offline and cannot check the server for you.
3. In ZimaOS Files, create two separate test folders. Enter their full server paths under Downloads and Incoming. Do not enter mapped Windows drives or network share URLs. Optional slots allow two nightly and three weekly folders. Avoid system folders, aliases and nested folders.
4. For Tailscale, complete the optional fields below first. Select **Prepare installation file**. Keep this tab open. **Copy Compose** copies the configuration. **Copy owner code** copies a different value for the welcome screen only. Do not share either.

### Optional Tailscale dashboard

Skip this section for LAN only. For direct access the ZimaOS host must have its own active `tailscale0` interface. Tailscale running only inside a separate container or in userspace mode does not provide this interface to the host. In that case leave both fields blank and use LAN access. Keep the host interface available when ZimaShield starts.

In the helper, expand **Access from one Tailscale device**. Copy the ZimaOS host’s Tailscale IPv4 and the connecting phone or computer’s Tailscale IPv4 from your device list **before** preparing the file. Your existing Tailscale policy must permit that connection to the selected TCP port. Use the exact second HTTPS URL shown by the helper from that client. Verify certificate trust on that client too. Other peers are denied. The LAN URL remains available locally. Private ntfy uses the LAN address and selected port.

## 2. Install through ZimaOS

Open **Apps → Install Custom App → Import → Docker Compose**. Paste the generated configuration or import the downloaded file. [Check the two socket paths](#zimaos-181-storage-check), the selected port, the nine services and read-only test folders before selecting Install. Allow time for the first downloads and ClamAV signatures.

The template pulls ZimaShield, ClamAV, nginx and ntfy at fixed digests. Only the dedicated collector mounts the Docker socket. It reports on this project only. The socket gives powerful host access even when mounted read-only. Review [security notes](../SECURITY.md) first. The gateway uses the specified private interface. Do not forward ports.

## 3. Verify and sign in

From the trusted ZimaOS administration interface, obtain the public file `/DATA/AppData/zimashield-r52/public/ZimaShield-LAN-CA.crt`. Compare its SHA-256 certificate fingerprint with the bootstrap log through a trusted channel. Only trust a match, preferably in a separate test browser profile. Never bypass a warning or share any private key.

Open the ZimaShield tile or the HTTPS address printed by the helper. Enter your private owner code within two hours of first start. Create your account, confirm the folder selection and timezone, choose a schedule and save your recovery code offline. Close the helper and clear the clipboard.

## 4. Confirm protection

Check the scanner comes online, the expected folders appear, and a scan of a harmless sample file appears in history. Check skipped files separately. If alerts are enabled, use the [Android ntfy guide](../r5/docs/ANDROID-NTFY.md) to enrol the phone and confirm delivery. [Account recovery](../r5/docs/RECOVERY.md) and [troubleshooting](../r5/docs/TROUBLESHOOTING.md) are available separately.

## If setup stops

- **Address already in use** — confirm the chosen port is free on the relevant interfaces before installing. Leave existing services running. Do not change only the tile port.
- **Tailscale 403** — check the connecting device IP, exact HTTPS address and port. A MagicDNS alias, another peer or a proxy can change the host or source address. Do not widen access to the whole Tailscale range.
- **Report permissions** — the monitor automatically restricts its own reports directory to mode 0700. Wrong ownership, unexpected contents during repair or a filesystem that ignores permissions require review. Check the reports mapping under the new app directory. Never recursively change permissions on your storage.
- **ClamAV online but protection needs attention** — read the specific dashboard warning for a folder, worker, scan status or history issue. A healthy engine alone cannot prove that files were scanned.

- **Image pull error** — Verify the generated file uses `ghcr.io/jacko88888/zimashield-r5@sha256:…`. The Compose file under `r5/ZimaShield/Apps` is a historical lab template. Never enter GitHub tokens or use the private R4 image.
- **Gateway 502 or missing private phone alerts** — Check that ZimaOS kept the [socket mappings](#zimaos-181-storage-check) and their permissions. If the problem persists, see the [optional administrator checks](#optional-administrator-checks). Leave live sockets in place.
- **Waiting for storage** — Verify each source folder exists, is on a supported filesystem and is mounted read-only. Keep all paths separate. Do not broaden access or reset stored mount identities.
- **Pairing expired or code lost** — Keep the state directory intact. Generating another file does not replace an existing claim. Stop and report the issue privately.
- **Rollback** — Stop only the new test project and restore your pre-test snapshot if needed. Preserve app state and original folder contents. Upgrades over a previous installation and automatic updates are outside this beta.

For feedback, include ZimaOS version, CPU architecture, step and a redacted error. Keep codes, paths, server addresses, credentials, raw logs and generated files private.

## Verify the download

The offline setup file for this build has SHA-256 `bce6fc1c54681a711a4d6fe056962a98a7e6a6b6b146e295820fc10f12be205f`. It creates a different private pairing code for every installation. The Compose file uses the [tested R5 manifest](r5-review.md) by digest so future tag changes cannot silently change the image. Do not use this fresh-install wizard to update existing state.

## ZimaOS 1.8.1 storage check

Use the fresh installer below. In the ZimaOS import preview, check that the host sources for `/s` and `/n` are respectively `/DATA/AppData/zimashield-r52/app-io` and `/DATA/AppData/zimashield-r52/ntfy-io`. Keep the generated access permissions. The gateway reads both sockets. Only the dashboard writes to `/s`, and only ntfy and its initialisation service write to `/n`.

Stop if AppData redirects into host `/etc` or `/mnt/overlay`, or if the importer changes those mappings. The offline helper cannot inspect host links or verify the imported result. The **container** path `/etc/ntfy` is expected for read-only configuration. It is separate from the host socket directories.

A legacy deployment with sockets under host `/etc` blocked ZimaOS 1.8.1 during startup. Leave any existing installation intact and plan a separate migration. Do not delete live sockets or reset stored folder identities.

## Optional administrator checks

The installer build checks both the original Compose template and the public version for matching socket directories and permissions. Those checks run before distribution. They cannot see what the target device mounts after import.

| Host directory under `/DATA/AppData/zimashield-r52` | Container path | Writers | Read-only consumers |
| --- | --- | --- | --- |
| `app-io` | `/s` | dashboard | gateway, scheduler, monitor |
| `ntfy-io` | `/n` | ntfy-init, then ntfy | gateway, monitor |

On a test device with `findmnt` installed, these optional read-only commands identify the backing filesystems.

```sh
findmnt -T /DATA/AppData/zimashield-r52/app-io -no TARGET,SOURCE,FSTYPE,OPTIONS
findmnt -T /DATA/AppData/zimashield-r52/ntfy-io -no TARGET,SOURCE,FSTYPE,OPTIONS
```

Compare each service’s actual Docker mounts with the table. If they differ, stop setup and report the redacted mismatch. Keep socket directories separate from scan folders. Verify HTTPS sign-in, a scheduled scan and delivery of a private test notification. A socket file alone cannot confirm communication.

If startup reports a protected folder change, check the original drive, mount location and read-only permissions. The dashboard checks the filesystem identity, folder inode, mount root and Docker source. Restore the approved storage before retrying. Keep the saved identities, accounts, certificates and scan history intact.

See the [verification report](r5-review.md) for the scope of automated testing and the remaining native ZimaOS checks.

## After a ZimaOS restart

For a fresh R5.2 Custom App install, let ZimaOS finish starting before using the tile. Check that other apps are visible, open ZimaShield over trusted HTTPS and sign in. Confirm the scanner becomes healthy and the next scheduled scan appears with a new timestamp. If you use private alerts, confirm delivery on your phone. Previous scan history alone does not establish current protection.

If something stays offline, use these checks before changing the installation.

- **Many tiles missing** — check ZimaOS App Management, Docker and the disk holding Docker data first. Record the boot journal before another reboot. Avoid starting every stopped container or changing restart policies globally.
- **Dashboard fails to join the scanner network** — the dashboard shares the scanner container’s network. Start the existing scanner container first, then start the dashboard once the scanner container is running. ClamAV may still be loading signatures. If you use the ZimaOS tile, restart the ZimaShield app as a group after checking storage. Avoid publishing port 3310.
- **Dashboard online, scanner unavailable** — inspect the scanner status and logs. Treat scan coverage as incomplete until ClamAV is healthy and queued work has cleared.
- **Folder verification failed** — confirm the original disk is mounted at its approved path. Do not create an empty replacement directory or reset the saved folder identities.

The current helper sets `unless-stopped` for scanner, dashboard, gateway, ntfy, scheduler, docker-collector and monitor. Bootstrap and ntfy-init use `on-failure:3` and normally exit successfully. Compare the actual imported settings with the generated Compose file. Report any changes introduced during import or reboot.

R5.2 uses Compose and adds no host MCP shutdown guard or systemd startup service. Do not copy host startup scripts from older installations. A physical ZimaOS reboot of the public build still needs independent verification.
