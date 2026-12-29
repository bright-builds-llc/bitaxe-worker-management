# Management recovery for a private regtest rehearsal

Use a disposable owner with a virtual passkey, fake Gate outcomes, synthetic device keys and a local provider double. Keep the invitation closed. The offline helpers never start a listener or a mail worker. The tests start local services on loopback.

## Reproduce the checks

Run from this repository with Bun 1.4.2, Node 24, Chrome, Git and tar. The rollback check needs commit `6c1ddf1ac43b41ebd0671557c47a5c784b127378` available locally.

```bash
bun install --frozen-lockfile
bun run verify
node scripts/browser-check.mjs
node scripts/browser-check.mjs --rollback
```

[The SQLite drill](test/recovery.test.ts) removes its original database and sidecars before restoring from two encrypted files. It compares the fleet, history, expiry and receipts, retries the original callbacks and checks the old session, verification code and revoked device. It prints elapsed restore time and retained points for this fixture. The controlled clock advances one minute between images and stops at the final cutoff. These timings do not establish an availability target.

## Coordinate both checkpoints

1. Choose a unique window shared with the Authority, adapter and relying service. Record each role's transaction boundary, time, schema, release, configuration reference, passkey origin and key version privately. Pause writers and delivery across the participating stores at each cutoff. Keep ordinary mining independent.
1. Call [checkpoint](src/recovery.ts) on the management SQLite path with a separate random 32-byte recovery key and the window's `RecoveryScope`. The helper serializes committed SQLite state including WAL pages and encrypts a complete image with AES-256-GCM. Keep the image and its digest outside the service volume. Keep key material separate from both.
1. Resume only the controlled exercise. Preserve a separate private record of new consumed signup references and claimant thumbprints, redemption identities and acceptance times, revoked device IDs, removed passkey handles, closed owner IDs and provider attempts. Never record raw passkeys or verification codes in the operator record.
1. Before the final cutoff, stop starts, settle outstanding actions on a compatible receiver and stop delivery and writes again. Keep a provider ledger covering the entire interval, including attempts that might disappear between images. Any unresolved event blocks reopening. Capture a second **full** image under the same scope with the first digest as the fourth argument. Keep its digest in an independent trusted record. Do not derive the expected digest from files offered for recovery.
1. Use [restore](src/recovery.ts) in isolation with a private, encrypted parent volume, the matching recovery key, both images and [reconciliation evidence](src/recovery-checks.ts). Supply the trusted final digest, exact commitments since the first cutoff and provider confirmations for attempted outbox rows at either cutoff. A confirmation must match both the event ID and recipient. Unresolved outcomes, incompatible schemas, lost bindings, changed commitments or unexpected expiry block release. Investigate the discrepancy with the named operator.
1. Inspect the returned fresh database offline. Compare it with the independent inventory and other stores before enabling any transport. Confirmed sends are removed from the retry queue. Retained notifications remain visible. All sessions and pending challenges are cleared. Require a fresh sign-in with a retained passkey on any open account. Keep callbacks, starts and outbound mail closed until independent reconciliation succeeds.

The two full images must fit in memory. The final checkpoint is the last recoverable state. Loss before sealing, writes after the cutoff or a missing external ledger require operator intervention. The helper cannot discover events absent from both images and the independent records. It does not automate key custody, coordinate PostgreSQL transactions or establish an account recovery path for a lost passkey.

## Upgrade accounts

Freeze starts and writes, take a verified pre-upgrade checkpoint with the matching previous tooling and test migration in isolation. The new service moves each legacy credential and its signature counter into a row named **Original passkey**. It clears the legacy public key and keeps a non-login enrollment marker. Old sessions on migrated accounts expire. Have the existing passkey ready for the first login. A subsequent restart preserves key bindings and the original trial expiry.

The two images for a recovery drill must use the same schema. Establish a new baseline after migration. Preserve the independent `removedKeys` and `closedAccounts` lists in addition to consumed grants, redemptions and device revocations. Include every removed handle when closing an account. Use empty arrays when no key or account was removed. A mismatched ledger or reopened account blocks restore.

## Roll back a compatible receiver

The optional Chrome drill starts the pinned predecessor on an empty disposable database with the current browser bundle. A virtual authenticator enrolls one key. The candidate migrates the account, denies the original session and signs back in with the same key. A second virtual authenticator replaces the first. The drill checks the removed key and its sessions cannot access the fleet.

After a renewal is issued the candidate disables starts and verifies HTTP 503. With the candidate stopped, the test calls only the pinned predecessor's receipt handler in a separate process on the same database, with no listener, migration, mail or login routes. It compares credential and session records, then restarts the candidate with starts still disabled. Replaying the callback preserves one receipt, one notification, two remaining devices and the revoked device. The browser finally checks a private export and disposable closure.

Do not serve a migrated database with the previous public application. It cannot enforce multiple keys and closure. For a coordinated rehearsal, stop upstream starts as well, end outstanding leases safely and keep compatible callback and delivery workers available until all pending actions reconcile. The local test covers one management receiver and a simulated Gate. Verify Gate delivery and ordinary pool continuity separately. Never replace current state with an earlier database to roll back application code.
