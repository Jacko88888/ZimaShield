# Android private ntfy enrolment

Optional; the scanner and dashboard operate without phone alerts.

1. Install the official ntfy app on Android from its trusted distribution.
2. Sign in to ZimaShield, open Settings > Account & Security > Private phone enrollment. Authenticate with your current password. The private subscriber account is distinct from the dashboard login and the publish-only server credential.
3. Use the exact private HTTPS server/topic displayed. Validate the certificate fingerprint from the trusted installation source; import the public CA into ntfy's certificate manager if it is needed (never export a private key or ignore a mismatch). Connect while on the intended private network or an explicitly approved private tunnel.
4. In ntfy, subscribe to the private topic with the read-only subscriber account. Do not use a public/anonymous ntfy server. Do not enter the publisher token. Enable Android instant delivery/background permissions as applicable. A phone outside its permitted private network cannot be assumed to receive alerts.
5. Send one clearly labelled test using the owner-approved private mechanism and lock the phone; confirm receipt. Server publication alone is not handset delivery.
6. Alerts are for genuine new security incidents, including malware, suspected ransomware and failed/unauthorised access, plus one recovery when an alerted episode clears. Routine scans/skips remain on the dashboard. Duplicate/unchanged warnings and ambiguous-delivery retries are suppressed.

Proposed QR workflow: ntfy documents Android deep links using ntfy://host/topic; a QR can open the topic. The current client docs do not establish automatic credential or trust import through a QR. Use a short-lived authorised enrolment flow, never embed a persistent publisher secret. Phone setup is optional, with a separate measured acceptance gate.

Source: https://docs.ntfy.sh/subscribe/phone/
