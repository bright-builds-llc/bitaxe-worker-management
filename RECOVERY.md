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
1. Resume only the controlled exercise. Preserve a separate private record of new consumed signup references and claimant thumbprints, redemption identities and acceptance times, revoked device IDs and provider attempts. Never record raw passkeys or verification codes in the operator record.
1. Before the final cutoff, stop starts, settle outstanding actions on a compatible receiver and stop delivery and writes again. Keep a provider ledger covering the entire interval, including attempts that might disappear between images. Any unresolved event blocks reopening. Capture a second **full** image under the same scope with the first digest as the fourth argument. Keep its digest in an independent trusted record. Do not derive the expected digest from files offered for recovery.
1. Use [restore](src/recovery.ts) in isolation with a private, encrypted parent volume, the matching recovery key, both images and [reconciliation evidence](src/recovery-checks.ts). Supply the trusted final digest, exact commitments since the first cutoff and provider confirmations for attempted outbox rows at either cutoff. A confirmation must match both the event ID and recipient. Unresolved outcomes, incompatible schemas, lost bindings, changed commitments or unexpected expiry block release. Investigate the discrepancy with the named operator.
1. Inspect the returned fresh database offline. Compare it with the independent inventory and other stores before enabling any transport. Confirmed sends are removed from the retry queue. Retained notifications remain visible. All sessions and pending challenges are cleared. Require a fresh sign-in with the original passkey. Keep callbacks, starts and outbound mail closed until independent reconciliation succeeds.

The two full images must fit in memory. The final checkpoint is the last recoverable state. Loss before sealing, writes after the cutoff or a missing external ledger require operator intervention. The helper cannot discover events absent from both images and the independent records. It does not automate key custody, coordinate PostgreSQL transactions or establish an account recovery path for a lost passkey.

## Roll back a compatible receiver

The optional Chrome drill disables new renewal starts on the candidate, checks HTTP 503, then launches the predecessor against the **same** disposable database with starts still disabled. It builds the earlier dashboard from the Git archive and checks the schema, manifest and lockfile first. The original action stays issued. A synthetic private callback and its replay produce one receipt and one notification. The passkey continues to work, two device bindings remain and the revoked miner stays revoked.

For a coordinated rehearsal, stop upstream starts as well, end outstanding leases safely and keep compatible callback and delivery workers available until all pending actions reconcile. This browser check covers the management receiver only. Verify Gate delivery and ordinary pool continuity separately. Never replace the current database with an earlier snapshot to roll back application code.
