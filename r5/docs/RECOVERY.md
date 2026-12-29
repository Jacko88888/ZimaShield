# Account and backup recovery

## Forgot password
Use the branded login page > Forgot password. Enter the account username, previously downloaded single-use recovery code, new unique password and confirmation. The code is consumed only on valid reset, all sessions revoked and a replacement code displayed once. Save it offline. Do not share it or include it in screenshots. No default account, hidden recovery route or bypass exists.

From Settings > Account & Security, the owner can change credentials, regenerate a recovery code and sign out all sessions; the existing password is required. If both password and code are lost, do not reset the database. A separately authorized, independently verified offline migration/recovery procedure is required.

## Genuine backup recovery sample
The R5 live test used SQLite online backups of four individual application databases (dashboard, account, notification authentication and incident ledger), restored copies in a distinct private location, and independently compared SHA-256, integrity_check, table counts and an isolated synthetic file. Nothing was restored over live state. native/backup_review.py and native/host_evidence.py implement the test. All four files and the synthetic sample must pass before the installation-specific authenticated, root-owned receipt is created. An absent, malformed, tampered, wrong-installation or older-than-30-days receipt does not satisfy the dashboard check. A bare timestamp never passes.

This is an individually consistent sample check, NOT a full-system, media, offsite, encrypted or ransomware-isolated restore certification. The backup contains sensitive application state; store and restore only privately with restricted permissions. Keep application data, settings, history/quarantine and certificate/private keys separate from source releases.

## Upgrade rollback
Create and verify a quiesced application-state backup, retain the exact old image and original native Compose definition. Check storage identity, authentication and scanner health before updates. Apply only the intended project. If acceptance fails, restore the original definition/revision with the same persistent data; never delete or recreate unrelated containers. Graphical rollback of a different private remote image remains unverified; the controlled R5 local dashboard/monitor update retained rollback and original services.
