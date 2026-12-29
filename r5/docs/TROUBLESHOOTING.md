# Troubleshooting without weakening security

| Symptom | Correct response |
|---|---|
| Native install reports an unavailable private image | Check the exact digest and actual image cache. Current ZimaOS native installer lacks a verified private registry auth field; do not paste a token into an untrusted HTTP form, publish the image or substitute a tag. |
| Browser certificate warning | Confirm the exact private address, CA fingerprint, certificate SAN/chain and validity. R5 fixes missing authority/subject key identifiers and key usage for fresh generated certificates. Do not bypass. |
| Owner setup unavailable | Confirm authorized installation pairing and expiry. No unclaimed account registration from arbitrary LAN clients. Never delete the owner DB or set a default password. |
| Folder absent/writable or identity changed | Correct the selected read-only source using the authorized graphical storage path. Existing pin checks fail closed; changed mounts require deliberate revalidation. Do not widen to all host storage. |
| Scanner offline | Confirm actual ClamAV PONG and IPv4 loopback healthcheck, signature database readiness and resource limits. Check the exact failed service only. |
| SSH monitoring inactive | A fresh root-owned host observation confirms the network service disabled and no TCP SSH listener. A local Unix socket may exist. This is not verified zero failures. |
| SSH monitoring unavailable | Observation missing/stale, enabled or ambiguous SSH state, or journal coverage inadequate. One clear coverage warning remains. Do not change SSH configuration merely to clear it. |
| No verified restore test | A valid installation-specific genuine recovery receipt is missing/stale. Run an isolated review, not a forced acknowledgement. |
| Recent Docker changes | This is a real event during update/restart; review it. Do not hide valid warnings. |
| Phone alerts absent | Verify private topic ACLs, monitor freshness, subscriber credentials, certificate, device permissions and reachability. Keep publisher credentials private; do not send repeated tests. |
| Larger files skipped | The approved stream limit is 512 MiB. Report size limits, exclusions and errors accurately; skipped does not mean clean. |

Never change firewall, SSH, trust or unrelated containers as a workaround. Document exact evidence and use a controlled rollback.
