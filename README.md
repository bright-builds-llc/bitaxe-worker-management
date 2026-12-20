# bitaxe-worker-management

<!-- bright-builds-rules-readme-badges:begin -->

<!-- Managed upstream by bright-builds-rules. If this badge block needs a fix, open an upstream PR or issue instead of editing the downstream managed block. Keep repo-local README content outside this managed badge block. -->

[![GitHub Stars](https://img.shields.io/github/stars/bright-builds-llc/bitaxe-worker-management)](https://github.com/bright-builds-llc/bitaxe-worker-management)
[![License](https://img.shields.io/github/license/bright-builds-llc/bitaxe-worker-management?style=flat-square)](./LICENSE)
[![TypeScript 5.9.3](https://img.shields.io/badge/TypeScript-5.9.3-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![SolidJS 1](https://img.shields.io/badge/SolidJS-1-2C4F7C?logo=solid&logoColor=white)](https://www.solidjs.com/)
[![Vite 7](https://img.shields.io/badge/Vite-7-646CFF?logo=vite&logoColor=white)](https://vite.dev/)
[![Bright Builds: Rules](https://raw.githubusercontent.com/bright-builds-llc/bright-builds-rules/main/public/badges/bright-builds-rules-flat.svg)](https://github.com/bright-builds-llc/bright-builds-rules)

<!-- bright-builds-rules-readme-badges:end -->

**Bitaxe Fleet** is the Bright Builds staging app for proof-of-work signup and read-only fleet monitoring. It runs as one Bun service with a SolidJS dashboard and a persistent SQLite database. The Gate independently verifies mining work. Management owns the resulting signup session, account and monitoring data.

## Local verification

Use Bun 1.4.2 and Node 24. Chrome is required for the browser check.

```bash
bun install --frozen-lockfile
bun run verify
node scripts/browser-check.mjs
```

The isolated Chrome check runs the built dashboard against a real service and disposable database. It supplies a simulated Gate handoff, a virtual passkey and two signed USB fixtures. It exercises signup, email verification, passkey enrollment and login, pairing, CSV isolation, mobile width and revocation. The displayed history is synthetic. Screenshots are in `.codex/checks/`. The separate Bun suite uses the actual WebSocket route, the firmware team's signed test vectors, and a fake clock for retention and incident transitions.

## Run the service

For development, export a fresh secret and share it privately with the reference Relying Service. Start the web service, then run the Gate with the handoff described below.

```bash
export BWG_GRANT_SECRET="$(openssl rand -hex 32)"
bun run build
bun start
```

The default origin is `http://localhost:8787`. Use one stable HTTPS origin in staging, including the Gate page and bridge. Provision an origin-specific passkey and separate storage, secrets and device trust per network. Keep local development data disposable.

| Setting                          | Meaning                                                                                                                                 |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `PUBLIC_ORIGIN`                  | External origin without trailing slash. Browser API requests and WebAuthn must match it. Use a DNS hostname for firmware.               |
| `PORT`, `BIND_ADDRESS`           | Port 8787 and loopback by default. The container listens on all interfaces by default. Override to loopback for host networking.        |
| `BWG_GRANT_SECRET`               | Required server-to-server bearer secret of at least 32 characters. Never expose it to a browser.                                        |
| `DB_PATH`                        | Defaults to `./data/management.sqlite` or `/data/management.sqlite` in Docker. Use an encrypted persistent volume writable by UID 1000. |
| `MAIL_MODE`                      | `local` by default. External modes require an explicit staging destination.                                                             |
| `MAIL_FROM`, `STAGING_RECIPIENT` | One sender and one allowlisted verification and alert inbox in external modes.                                                          |
| `AWS_REGION`                     | For `ses`, defaults to `us-east-2`. Use a verified sender and an instance role limited to sending to the staging inbox.                 |
| `MAIL_ENDPOINT`, `MAIL_TOKEN`    | For `http`, use a trusted HTTPS sender supporting JSON fields from, to, subject and text and durable Idempotency-Key handling.          |

The Dockerfile accepts optional `BUILD_REVISION` and `BUILD_TIME` build arguments. Use a single replica per database. SQLite transactions guard account actions and delivery claims. Back up the live database with SQLite's backup API or stop the service before snapshotting the whole data volume. Do not clone mainnet data into regtest.

Expose `/`, `/signup`, `/assets/*`, and public `/api/*` routes behind TLS. Pass WebSocket upgrades on `/api/relay`. Deny external access to `/api/internal/*` before the general API route. Send `/reference/*`, the Gate frontend assets and challenge routes to the Gate as required by its deployment. Preserve the public origin header. The health probe is `GET /api/health`. The built-in source limiter uses the immediate peer and groups clients behind a reverse proxy. Use additional source limits at the edge.

## Work before email

1. A visitor opens `/reference/account-creation.html`. The Gate obtains consent and redeems the work pass once.
1. The protected backend sends an authenticated `POST /api/internal/grants` with `Authorization: Bearer <BWG_GRANT_SECRET>` and JSON fields `actionReference` (`action_` plus 32 lowercase hex digits) and `claimantKeyThumbprint` (the unpadded base64url RFC 7638 SHA-256 thumbprint). Durable acceptance returns HTTP 200 with `{"accepted":true}`. Retries cannot reopen a spent or expired grant. A different claimant receives HTTP 409.
1. Redirect the same browser to `/signup?actionReference=…`. Serve an ES module at `/reference/signup-bridge.js` that exports `signSignup(actionReference, message)`. It must use the existing claimant key to return `{publicKey, signature}` containing a public P-256 JWK and a raw 64-byte ECDSA/SHA-256 signature in unpadded base64url. The single-use signed UTF-8 challenge joins `bitaxe-signup-v1`, the public origin, reference and nonce with line feeds and no trailing newline.
1. The session expires ten minutes after grant creation. A single recipient wins the binding transaction. Retries preserve the same outbox entry. Five code attempts are allowed. Verification opens passkey enrollment for new accounts. Existing users must sign in with their saved passkey. Email alone never replaces a passkey.
1. Sign in with a user-verified discoverable passkey. Pairing and revocation require verification within five minutes. Sessions expire in twelve hours. This pilot supports one passkey per account. Recovery, ownership transfer and paid subscriptions are future work.

### Delivery and reconciliation

Local mode leaves verification messages and alerts in the private SQLite `outbox`. For a synthetic local signup only, inspect the current message body locally with `sqlite3 data/management.sqlite "SELECT body FROM outbox ORDER BY next DESC LIMIT 1"`. Never copy codes into shared logs. There is no public mailbox API.

HTTP mode permits up to five attempts under a stable idempotency key. SES uses the AWS SDK credential chain and one send attempt. The service durably claims the row before dispatch. On an ambiguous SES failure, that row stays held until expiry and cannot automatically send again. Review the time, message type and SES delivery events privately. If the user received the message, they can still enter a valid code. If delivery is unknown or failed, let the grant expire and require fresh work. No operator resend is implemented. A provider accepting a message does not guarantee inbox delivery.

## Device pairing and monitoring

The Web Serial chooser opens the approved port at 115200 baud. The browser sends `bwg-pair <host> <nonce>` plus a line feed and reads the `BWG_PAIR` JSON response. Pairing requires a fresh owner signature from the local device and a fresh account passkey check.

The device initiates WSS at `/api/relay`. A binary frame contains one [Protobuf envelope](relay.proto). For USB and WSS proofs, sign the UTF-8 domain (`bitaxe-pair-v1` or `bitaxe-relay-v1`), lowercase DNS host and server nonce separated by line feeds with no final newline. Keys, signatures and nonces use unpadded base64url. A paired key receives READY. An unknown key receives UNPAIRED. A revoked key receives REVOKED. Use one connection per identity, starting at sequence 1. The nominal cadence is 10 seconds. A repeated or skipped sequence closes the connection. Reconnect using a new challenge.

To simulate both miners locally, run `bun run simulate` after signing in. Pair each simulator separately with the dashboard's local simulator option. Copy its challenge into the terminal, then paste the generated proof back into the form. Simulator keys last only for that process. Revocation deletes the history and rejects that identity on subsequent connections. A fresh pairing of a revoked identity is unavailable in this pilot.

Samples become stale after 45 seconds. An offline incident starts at five minutes and ends at the next reading. High-temperature alerts begin at 75 °C and recover at 70 °C. Telemetry alerts do not replace device safety controls. The dashboard displays live status, one-minute averages for 24 hours and optional hourly averages for 30 days. Opting out deletes hourly rows. CSV timestamps are UTC. The notification center shows the latest 100 events from the last 30 days.
