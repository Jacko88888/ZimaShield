# Preparing the live application for testers

The demo directory contains the standalone v0.6 interface preview. See [R5 review results](r5-review.md) for the application candidate. Run the offline checks with `node tests/demo.cjs`. They exercise the view logic using a minimal document stub. Check layout separately in desktop and mobile browsers.

Before distributing an installable build, use a clean working directory and review each file before the first commit.

- Compare the current dashboard, scanner adapter, scheduler, monitoring and notification code with the running versions. Include the backend and dependency versions. Exclude deployment history and machine-specific configuration.
- Supply example settings and generate credentials and certificates per installation. Verify authentication, certificate trust and private bindings on an isolated test host.
- Confirm the startup process works on a clean ZimaOS installation. Document required mounts, permissions, upgrade steps and rollback. Avoid exposing the Docker socket to the dashboard.
- Demonstrate detection using a standard antivirus test file, verify skipped-file reasons and test notification deduplication across a restart. Check recovery alerts and queue catch-up.
- Test restoring sample files and scan records separately. Document exclusions and large-file limits.
- Review licensing, third-party notices, secrets, personal paths and all Git history before sharing. Only publish a release after testing the exact archive.
