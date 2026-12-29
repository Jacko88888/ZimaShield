# Installation gates (v0.7.0)
## Local graphical host installer
The graphical launcher `Install-ZimaShield.pyw` accepts actual folders, an explicit private address, a narrow trusted CIDR, timezone and a fresh persistent state location. It generates a 256-bit owner setup code locally, passes only its digest to the root installer, and asks the operating system for administrator approval. The optional independent subscriber password is passed through the local process's stdin, never a command-line argument. Save the setup and optional enrollment documents privately. On success it returns only the public CA certificate; compare its SHA-256 fingerprint with the host's original public certificate before installing trust on clients.

The host helper refuses a reused project, existing state path, conflicting port, unverified storage UUID, unsafe paths or nonpersistent state filesystem. It stages the pinned Compose, builds the dashboard from source (no unpublished project image required), verifies the private HTTPS owner setup page and installs only the new service names. If readiness fails, the named candidate is retained for inspection, not automatically removed. It never restarts the user's other applications. A graphical Linux desktop with Python 3, Tkinter, PolicyKit, Docker Engine, Compose v2, systemd, OpenSSL (or the existing pinned fallback), iproute2 and util-linux is required.

**Native headless ZimaOS gate:** the current review has no running Docker daemon or disposable ZimaOS device. ZimaOS supports a graphical custom Compose import and Portainer supports uploaded build contexts; those facts alone do not prove the host service bootstrap, read-only mount handling, CA enrollment or reboot behavior. The native no-terminal installation remains unverified; do not publish a ready-to-install app-store definition or route around this with a web container given the host Docker socket. A clean second-host demonstration must include only the source package, owner-verification handoff, trusted HTTPS, actual scan roots, private ntfy, host monitor, scheduler and post-reboot recovery.

Sources: [ZimaOS custom Docker import](https://shop.zimaspace.com/pages/zimaos-install-custom-docker-compose) and [Portainer image build](https://docs.portainer.io/user/docker/images/build). These describe their own workflows, not ZimaShield acceptance.

## Administrator fallback (staging only)
For a disposable Linux test host, copy folders.example.json outside the package, set canonical existing folders, and run the included install.sh with explicit arguments:
```sh
sudo sh install.sh --state /persistent/path/zimashield-review --folders /private/approved-folders.json --ip PRIVATE_LAN_IP --allow TRUSTED_PRIVATE_CIDR --timezone IANA_TIME_ZONE --confirm-folders
```
The script stages only; inspect compose.json, certificates, mounts and service units before any start. This command path is deliberately not a claimed terminal-free ZimaOS installation. Use the generated owner setup code only in the local HTTPS wizard. The source ZIP contains no state, certificates or credentials.

## Gates prior to release
- Build the actual pinned image on a disposable Docker host and run isolated_acceptance.py with an independent official signature set.
- Verify exact private IPv4 binding, no wildcard IPv4/IPv6, real nginx auth_request protection for the monitor JSON, machine-header stripping, dashboard logout and anonymous rejection. Verify dashboard and ntfy use separate credentials.
- Complete fresh install entirely from the reviewed artifact via the intended ZimaOS GUI, complete owner setup, verify scheduler and watch coverage, then reboot the disposable host and validate automatic startup.
- Stage a quiesced v0.6 snapshot, validate mount records and preserve database, quarantine, TLS and private notification enrollment. Test actual ZimaClient tunnel with both address SANs and trusted CA, revocation across routes and rollback.
- Confirm license/assets rights and reviewer approval before publication. No live Cube rollout is included.
