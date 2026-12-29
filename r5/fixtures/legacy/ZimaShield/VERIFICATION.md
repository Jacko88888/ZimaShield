# Isolated installation verification

Date: 29 December 2026. Test candidate archive SHA-256: bf7144b5c200ae012f2c7bab301e669588665f42e22348c9308ae73c91e49cb1.

All final isolated runtime gates in the included receipt passed. The final source archive adds documentation and checksums only to the exact tested candidate.

- Official local Python image digest verified; full dashboard image built from pinned dependencies. Compose validation passed.
- 44 Linux regression tests passed (20.416 seconds), including the new complete-stream integrity tests and original incident, watcher, journal, skip and incremental planner regressions.
- Real isolated ClamAV initialized with an independent copy of the official definition set and answered PONG.
- Eight API/dashboard resource routes returned HTTP 200.
- New private HTTPS certificate validated for loopback; anonymous dashboard request returned 401 and authenticated request returned 200. No public or host network ports were exposed.
- Fresh deny-all ntfy database and scoped publisher/subscriber created. Anonymous and publisher read rejected; subscriber publish rejected; publisher accepted; subscriber received the exact isolated test message. No existing user notification was sent.
- One clean fixture scanned; three policy/size exclusions retained. The standard 68-byte EICAR fixture was detected in a scheduled scan and preserved on disk (detection-only mode).
- Incremental second scan reused one verified clean result and actually streamed the new file; its verdict was infected. No signature epoch change.
- Incoming watcher detected the new isolated test file without deleting or moving it.
- Restart of the isolated dashboard retained both scan records. SQLite integrity check passed.
- Only isolated test containers were stopped; the live deployment source hashes and active services were unchanged.

## Still to validate before public release
A second machine with freshly downloaded official signatures and runtime dependencies, permanent host service installation/boot recovery, actual mobile/browser acceptance and ZimaOS tile/remote tunnel integration on a different installation. The private ntfy endpoint was tested locally, not on a real phone. Real-host service installation was intentionally not performed on the original Cube. This package is prepared for owner review, not publication.

## Security correction
See RELEASE-REVIEW.md. Existing deployments with the old parallel scanner must invalidate the old clean-cache epoch and re-scan after a separately authorised maintenance patch. Historical clean verdicts from the affected path are not evidence of complete content inspection.
