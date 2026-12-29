# Proposed five-minute onboarding (design review, not implementation)

## Recommended user journey
1. Install verified ZimaShield from the official ZimaOS App Store.
2. Open its native tile using a trusted private HTTPS origin.
3. Verify that the authenticated ZimaOS device owner is authorised to claim this exact app instance; if supported, one platform approval without a second secret. Never trust LAN proximity, referrer, IP alone or a reusable administrator token.
4. Create username/password, select actual folders from a least-privilege storage picker, leaving Downloads/incoming as distinct protected roles. Accept recommended scheduled scans or customise.
5. Optional private phone enrolment QR opens ntfy topic; independently authorise read-only subscriber and verify a lock-screen test. No publisher token in QR.
6. Save single-use recovery code, click Finish. Dashboard clearly distinguishes scanner ready, first scan queued and folders whose protection is not yet verified.

Target: under five minutes from Install to recovery code saved and dashboard entered on representative clean hardware/network. Record cold pull/signature download and warm-cache separately; measure owner setup and optional phone enrolment separately. No five-minute claim until observed with novice testers.

## Platform findings and limitations
- Native v2 store supports Compose, stable app ID, icon, version and release metadata; this does not document secure app-specific ownership assertions. ZimaOS OpenAPI lists user, file, and app management APIs, but does not prove SSO/delegated owner assertion or safe narrow mount grant in stable 1.8.1. The raw schemas linked by the official guide could not be retrieved during the research. IceWhale previews OAuth, user services and native zpkg in ZimaOS 2.0; this is a vendor lead, not verified stable functionality.
- Prefer a vendor-supported authenticated approval with a short-lived, one-time, signed or server-validated assertion tied to device, app identity, audience, instance and nonce; verify administrator role, expiry and replay. Never scrape session tokens/passwords or embed a shared secret. If unsupported, keep first-time registration locked and offer an explicit secure ZimaOS-owner graphical approval fallback. The current offline pairing helper remains private-test fallback, not the desired consumer experience.
- Browser-trusted public CAs prohibit internal names/reserved LAN IP certificates. A local self-signed CA cannot be trusted silently on arbitrary client devices. Prefer vendor-managed private hostname/TLS with locally held keys, automatic renewal, narrow private access and a trusted origin. DNS-01 can validate a domain without publicly exposing the webserver, but needs controlled real DNS and provisioning; no universal zero-setup claim. No publicly exposed app, port forwarding, certificate bypass or silent trust-store writes.
- Native store updates depend on a fetchable verified release image. Public GHCR images can be pulled anonymously, independent of source repo visibility; this requires separate publication approval. Private pilot uses preloaded verified images; no user GHCR credentials in final experience. Stable app IDs, immutable digests, pre-update backup, health gate and rollback; verify across two authorized candidate versions before promising.
- Browser folder picker requires scoped vendor-mediated mount grants, canonical path checks, distinct read-only bindings, alias/symlink/submount exclusions, stable pin validation and safe mount-change transaction. Never grant raw Docker socket or broad host filesystem to the public-facing dashboard. Existing slot selector operates only on approved mounts.
- Android ntfy deep links can open topic. No documented universal secure auth/certificate import via QR; use one-time pairing and independent subscriber with real background test. No cloud/public anonymous server.

## Acceptance sequence
Test a clean disposable installation and migration with all 110 regressions plus new owner assertion, TLS expiry/renewal, LAN/tunnel identity, unauthorized and non-admin denial, claim replay, path selection and mount rebind, missing folders, restart, signed updates and rollback, sample restore, genuine incident/duplicate/recovery notification, optional Android enrolment, and end-to-end novice timing. Preserve existing data. No implementation or release before review/approval.

Primary references:
- https://www.zimaspace.com/docs/developer/app-store-compose-x-casaos
- https://www.zimaspace.com/docs/developer/openapi-developer-guide
- https://community.zimaspace.com/t/the-next-chapter-of-zimaos-2-0-an-open-source-future-for-your-personal-agent-os/9752
- https://cabforum.org/working-groups/server/baseline-requirements/requirements/
- https://letsencrypt.org/docs/challenge-types/
- https://docs.github.com/en/packages/learn-github-packages/about-permissions-for-github-packages
- https://docs.ntfy.sh/subscribe/phone/
