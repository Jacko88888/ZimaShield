# Candidate: startup readiness and verified warning recovery

Private review only. Baseline repository commit: `58db9253b9bbc9cbfd3afaecacbcf338dcf390de`. The previously published R5 image and download helper remain unmodified. This source change requires a separately built and tested image before users can receive it.

## Changes

- Incoming worker uses the ClamAV PING protocol to establish readiness before streaming. An unavailable engine leaves queued entries untouched and reports unavailable coverage; the probe is bounded, and no per-file error or file attempt is manufactured from a failed PING.
- Temporary incoming scan failures remain recorded and receive exponential short retries. Exhausted failures are recovered in bounded pages from the durable unresolved incident journal, including following a worker restart. Missing, excluded, changed or still inaccessible files are not declared clean.
- Both actual incoming full-stream OK and successful scheduled clean rescans can resolve the exact prior error/retry record. The file is reopened through pinned, no-symlink descriptors and compared using seven identity fields. Scheduled reconciliation bypasses the cache for affected exact paths and requires a completed clean run with an unchanged signature epoch. A maximum incident-id cutoff prevents clearing a newer error. An incomplete, cancelled, limited, infected, changed or unverified result cannot resolve it.
- Resolved events retain their original timestamp, event ID, detail and evidence; only the resolution timestamp and evidence are added. Detection events, limit skips, unrelated paths and other security warnings are never automatically resolved. Authorised test detections require a separately reviewed, device-specific action.
- A coverage notification combines identical incoming and scheduled file-limit evidence only for the same folder-relative path and reason. Unmatched limit files are grouped and retained; absent or truncated scan detail is not evidence for suppression. Other warnings remain unchanged.

## Independent test evidence

Isolated Linux cloud checkout, synthetic files only:
- 34 focused unittest cases passed, including 10 new regression cases for exact PING, empty inbox startup, pending-work preservation, periodic retry, restart recovery, clean evidence, changed paths, scheduled forced fresh scans, non-clean outcomes and later event preservation.
- 6 notification grouping assertions passed against the exact dashboard JavaScript.
- Whole-suite baseline comparison: untouched R5, 99 passes and 11 environmental failures out of 110 tests; candidate, 109 passes and the identical 11 environmental failures out of 120. Eight listener fixtures cannot create a Unix socket in the execution environment (EPERM); three host evidence fixtures require files owned by UID 0, while this isolated process is UID 1000. No new failing test identities. These 11 must pass in an appropriate isolated root-owned Linux Docker test before release.
- Python source compilation and exact patch application/checksum verification are separate build gates. No actual scanner container/image build, native ZimaOS installation, handset notification or host reboot acceptance was performed in this cloud checkout.

## Required next release gates

1. Apply the private candidate patch only to its exact baseline and verify package checksums.
2. Build a uniquely tagged candidate in a disposable isolated environment. Run all 120 Python tests and the standalone JavaScript grouping assertions; require zero failures. Do not rely on the prior R5 receipt for this candidate.
3. Verify actual ClamAV startup/unavailable/healthy/recovery, a stable synthetic file, rejected incomplete stream and harmless EICAR detection; verify genuine alerts and original history remain intact.
4. Verify native setup and update/rollback on a disposable installation with a trusted HTTPS certificate and private phone delivery; retain rollback. Keep image digest and helper pin consistent. Do not push, publish or change either user's device before separate permission.
