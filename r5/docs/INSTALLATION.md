# Private installation and developer review

## Status
A prebuilt pinned image was installed via native ZimaOS Custom App import on a dedicated test device. Native cold private-registry startup failed without credential support; an independently authenticated read-only pull succeeded, then graphical installation used the cached digest. R5 is a local review image. Do not publish or distribute an owner token.

## Reviewer-only prerequisites
- Disposable amd64 ZimaOS test device or Linux Docker Engine with Compose.
- Enough RAM/disk for ClamAV signatures and the isolated nine-service application; verify on the actual device. Avoid existing app data and system/Docker paths.
- Trusted private HTTPS, distinct approved storage paths, sufficient free port and non-overlapping subnet.
- Build exact source using the pinned Python base and requirements in Dockerfile.native. Test the resulting image before import. The historical overlay Dockerfile is for reproduction only from the exact verified R4 image; no Registry token is included.
- This reviewer package uses the local tag zimashield-native:0.7.0-lab-r5. Do not expect it to resolve online. Use the local build or an explicitly approved verified private registry distribution.
- Use the included native/lab_compose.py and composegen.py only for isolated reviews: generate a unique app identity and private bind, approved mounts and owner digest. Do not copy an existing deployment's generated Compose or silently repin a changed mount.

## Graphical import (current private pilot, not final novice workflow)
1. In ZimaOS, sign in as the owner, select Apps + > Install Custom App > Import > Docker Compose.
2. Import the reviewer-generated validated Compose (never a live machine-specific definition). Check image identity, exact private bind, all selected mounts read-only, separate state, no broad host mount and no published scanner/ntfy ports.
3. Install from the verified cached local image. Wait for bootstrap, scanner database and dashboard readiness. Open using the installed tile.
4. Trust the freshly generated public CA only after verifying SHA-256 from the trusted installation source. Never bypass a browser warning. In a dedicated isolated Firefox profile, trust can be scoped to the browser without changing Windows roots. No actual certificates or keys are supplied here.
5. Complete owner pairing with the one-time code generated in the offline helper. Create your own username and long password. Select only the intended existing read-only mounts, recommended schedules or custom times, and optional private phone notifications. Save the recovery code offline.
6. Open the dashboard; verify ClamAV health, selected folder coverage, scheduler, incoming monitoring, alert source freshness and history. Missing coverage must be visible.

Normal users should not need GitHub, Docker CLI or pairing utilities in the future release. See ONBOARDING-PROPOSAL.md for the architecture and gates.

## R5 optional host evidence
The host-only evidence adapter is intentionally not granted raw host logs or Docker socket access by default. An authorised administrator must provide a root-owned dedicated evidence directory belonging to the installation, a scoped read-only mount at /host-evidence in the monitor, and set ZIMASHIELD_HOST_EVIDENCE=/host-evidence. The one-shot/loop and genuine restore producer are in native/host_evidence.py. Use an ephemeral approved observer on a test device only. When a fresh disabled SSH proof is present, monitoring shows inactive; absent or stale proof remains a single coverage warning. Reboot persistence and production native host integration are unverified. Never mount raw journal, broad system folders or credentials into the web process.
