# Disposable work-only regtest service

[The trial entry point](src/trial.ts) accepts one signup and one dedicated renewal while a separate service keeps the original fleet online. Use it only behind the private regtest front. The normal `src/main.ts` startup remains the paired service.

## Local verification

```bash
bun install --frozen-lockfile
bun run verify
bun scripts/browser-trial.mjs
node scripts/browser-check.mjs
node scripts/browser-check.mjs --rollback
```

The trial browser check uses a new Chrome context, intercepted requests to loopback, two virtual authenticators and a simulated Gate. It checks the pinned relying-party origin without going to the hosted service. Its synthetic callbacks never establish mined work. The [isolation suite](test/trial.test.ts) checks concurrent attempts, unavailable outcomes, cross-instance cookies and callbacks, the original receiver's unchanged disposable state, blocked WebSocket upgrades and shutdown. These tests cannot verify the deployed front, TLS routing, physical work, or continued telemetry from installed boards.

## Operator boundary

1. Keep an isolated, fresh browser profile with no pilot cookies or passkeys. The trial and the paired pilot use the same origin, `https://regtest.bitaxe.brightbuildsllc.us`. Keep the paired browser separate. Use disposable authenticator storage. The trial restricts login challenges to its own keys and refuses login before enrollment.
1. Route the trial profile through a separate cookie namespace at the front. Strip unrelated cookies before forwarding, translate only its own cookie to the service's `__Host-fleet`, and reverse that translation on responses. Keep `/api/internal/*` inaccessible to browsers. Every `/api/relay` connection must go to the original paired receiver. The trial refuses pairing, WebSocket upgrades, account deletion and device control. Never reroute an installed reporter to the trial.
1. Start one process with `startTrial({ directory, recipient, renewalOrigin, port })`. Supply a **new** directory on private disposable storage, a lowercase address such as `owner@journey.invalid`, and a dedicated loopback Gate origin of the form `http://127.0.0.1:PORT`. The optional local management port defaults to an ephemeral port. The service creates `management.sqlite` and refuses reuse. It never starts an external mail worker.
1. Keep the returned object, both generated secrets, IDs, challenge data, outbox and browser state private. Give `signupSecret` only to the disposable signup delivery service for `POST /api/internal/grants`. The first valid grant fixes the reference and claimant. Matching delivery retries are idempotent. Use `verificationCode()` privately for the single active local verification message. No HTTP endpoint reveals the code.
1. Enroll the disposable primary passkey. Use **Account settings** to add a backup, then sign out and sign in with the backup. Keep the same process running. Call `enableRenewal()` only after signup has settled and the operator has cleared renewal. It checks the consumed grant, one enrolled account, two passkeys and a successful backup login. Provide `renewalSecret` to the dedicated Gate renewal service for challenge, status and `POST /api/internal/renewals`. The existing fresh passkey requirement still applies.
1. `phase()` reports `signup`, `renewal` or `drain`. The first renewal reservation closes additional starts even on an ambiguous response. Reconcile the original attempt. `stopStarts()` irreversibly enters drain while allowing outstanding renewal status and delivery. This control never stops an active work lease. Stop and verify work through the Gate separately.
1. Confirm all outstanding deliveries and the original fleet's health. Call `close()` to close the listener and database. Closing leaves private evidence in place. Retire temporary credentials and the disposable profile and storage under the operator's retention procedure. No restart or automatic recovery of a trial is supported.
