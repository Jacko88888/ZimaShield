# Security and privacy

Please report suspected vulnerabilities privately to the maintainer. Use GitHub private vulnerability reporting if enabled. If no private channel is available, request one without posting sensitive details. Include the affected version, expected behaviour, impact and a minimal reproduction using synthetic data.

Keep passwords, tokens, pairing and recovery codes, notification topics, enrolment QR codes, certificates, keys, generated Compose files, databases and raw logs out of issues and pull requests.

## Review scope

R5 is a source candidate for isolated testing. Use a disposable host and synthetic files. Keep HTTPS on a private interface and verify certificate trust before entering credentials. Never expose the dashboard or scanner to the public internet.

- The Docker collector can reach the daemon through its socket. A read-only bind does not restrict which API operations the daemon accepts. Review the [collector](r5/ZimaShield/native/collector.py) and [Docker security guidance](https://docs.docker.com/engine/security/) before running it.
- Keep the dashboard login, phone subscriber account and publisher credential separate.
- Monitor unavailable folders and missing evidence. Detection-only scanning does not prevent access to a file or replace independent backups.
- The offline demo contains sample records. Use the [review notes](docs/r5-review.md) to distinguish lab results from verification of this package.

## R5.2 network and storage limits

Direct Tailscale access is optional. The installer verifies the exact server address on the host's tailscale0 interface and adds one client IPv4 /32 to that listener. Source matching complements the tailnet access policy and dashboard sign-in. Use the exact HTTPS URL and verify the CA. Subscriber routes remain LAN only. Never forward the dashboard port from the internet.

The monitor only tightens permissions on its own reports mount. It rejects symlinks and foreign ownership. Keep protected data read-only and never map personal directories to the reports mount.
