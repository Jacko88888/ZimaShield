# Release review: source provenance and critical scan fix

This candidate is derived from the running ZimaShield dashboard, scan planner, incoming-file watcher, scheduler and monitor source, not the old offline preview. The source export was verified with SHA-256 before extraction. Machine-specific paths, interface addresses, hostnames, folder labels, recipient topic configuration and timezone assumptions were replaced with installation-time configuration. No production environment files, certificates, credentials, scan records, file paths, tokens, logs, signature databases or rollback archives are included.

## New high-priority correction
In the original scheduled scan path, a buffered file header check followed by a logical seek to zero could leave the *kernel* file descriptor offset advanced. The parallel scan duplicated the underlying descriptor and opened a branch reader at that offset, so bytes could be omitted. A 68-byte standard EICAR test fixture was incorrectly reported clean in the original application path, while direct ClamAV and isolated clamd streaming detected it. A controlled reproduction showed the original logical offset 0, underlying offset 68, duplicated reader 0 bytes.

The candidate now opens scheduled source handles unbuffered, explicitly rewinds the duplicated scan reader and rejects a stream shorter than its verified length. The signature/cache policy epoch is changed to `full-stream-v2`, forcing previous clean cache entries to be rechecked. Regression tests exercise small files and files with a nontrivial leading buffer, complete stream length and rejected short reads. This correction is present in this review candidate only; it does not automatically change an existing installation.

Existing versions using the affected parallel reader should be treated as having incomplete or unverified historical scan coverage. Preserve historical records as observations, do not relabel them as trustworthy clean results. A separately approved, tested maintenance change must update the affected worker, invalidate the old cache epoch, verify a complete test stream and perform a full rescan.

## Release boundaries
- Detection and reporting only by default. Historical manual quarantine code remains in the source but is disabled by default and source mounts are read-only.
- The package generates new local credentials, a CA and server certificate when staged; never share private keys.
- Read-only Docker and SSH monitoring run as the explicitly enabled host service, not as a web container with Docker socket access.
- Fresh definitions and wider real-world tests require network access to official registries/update services; the isolated harness uses copied official signatures.
- Remote ZimaClient tile/HTTPS configuration and real handset enrollment vary by installation and require separate verification. No automatic tunnel setup or public exposure.
- This is a private review candidate. The owner must choose a license and verify third-party source/assets rights before public redistribution.
