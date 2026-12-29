# Account data and closure

Account settings remain available during grace and after monitoring lapses. Both actions ask
for a passkey. The service accepts only an enrolled owner's session with user verification
within five minutes. Email verification, a device signature and knowledge of a worker label
cannot replace this check. If all passkeys are lost, do not reassign the account. Escalate to
the pilot operator and leave access closed.

## Download a copy

Choose **Account settings → Download account data**. Keep `bitaxe-account.json` private.
The download contains one account's email, history preference, passkey names and opaque
handles, device labels and pairing status, retained readings, alerts, service notices,
renewal attempts, receipts and subscription terms. It excludes login credentials, public
keys, cookies, challenges, mail contents and verification codes.

The JSON format is `bitaxe-account-v1`. Times and durations are in milliseconds. History
contains averages per bucket in GH/s, watts, degrees Celsius and RPM. An unavailable
temperature is null in history. Latest readings use the relay units in their field names
and zero for unavailable temperature. Minute history and latest readings last one day.
Optional hourly history, alerts and service notices last 30 days. Turning off hourly history
deletes those buckets. Expired rows are excluded even between cleanup runs.

## Delete an account

Download the data first. Check any pending renewal from the dashboard, including attempts
whose deadlines have passed. A missing Gate response cannot establish that work went unused.
A mail delivery already attempted and still queued must also settle. If it remains uncertain,
ask the operator to reconcile it against the provider. Do not resend it to test delivery.

Choose **Delete account**, type **DELETE**, and confirm with the account's passkey. This
ends every session, removes all registered passkeys from the service, invalidates pending
signups for that email, cancels queued mail and revokes every linked device identity. It
deletes the email, names, telemetry, alerts and service notices from active records.
The service closes connected relays after committing the transaction. It cannot remove
credentials saved by a passkey provider, copies already downloaded or delivered mail.
Mining settings on the device are unchanged.

The service retains the following records indefinitely in this pilot for replay protection
and recovery. These records are pseudonymous and must still be protected.

- The opaque account identifier and closure time, and identifiers of removed passkeys.
- Device identity keys, original pairing times and revocations, including earlier revocations.
- Grant references, claimant bindings, expiry and consumption flags, including signups
  canceled by closure. Renewal identities, policies, outcomes, receipts and subscription
  expiry remain linked to the closed identifier. An exact callback retry cannot create a
  second term or restore access.

A later signup at the same email requires new work, verification and passkey enrollment.
It creates a separate account. No history, remaining term or devices carry over.

## Changing owners

Revoke the miner before handing it over. Confirm revocation and stop sharing the old
identity. Removing the USB cable or changing a label does not revoke a device. The new
owner must have a separate eligible account and prove possession of a fresh device
identity over USB with a recent passkey verification. The previous identity stays blocked
even if someone can still sign with it. If the device cannot obtain a new identity through
a supported process, leave it unpaired. There is no in-place transfer, key reassignment or
exception for support staff.

## Operator and recovery checks

`POST /api/account/export` accepts an empty JSON object. `POST /api/account/close` requires
`confirmation` equal to `DELETE` and `email` equal to the current session's address. The
address confirms the choice and never selects the owner. Both routes use the existing
same-origin, session and no-store controls. A conflict on closure means pending work or
mail needs attention. A failed transaction leaves access and retained data unchanged.

Use the [recovery procedure](RECOVERY.md) with a compatible schema and trusted final
checkpoint. Record newly closed account IDs, removed key IDs, revoked device IDs and
consumed signup references with claimant bindings in the protected commitment ledger.
Include grants canceled by closure. Preserve receipt and mail acknowledgements. Keep
writes and delivery closed if the ledger or final checkpoint is missing. Never restore
an older database alone to reverse a deletion or revive an old identity.

Closure is a logical deletion from the live service. Older snapshots, SQLite journals and
operator logs can retain prior data. Keep those copies restricted and apply their own
retention schedule. Confirm the operator's retention periods and purge process before
external enrollment.
