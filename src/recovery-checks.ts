import type { Database } from "bun:sqlite";
import { policy } from "./terms";

function rejectRows(db: Database, sql: string, reason: string) {
  if (db.query(sql).get()) throw new Error(reason);
}

/** Require a settled cutoff. Reconcile outstanding events on the compatible receiver before sealing. */
export function checkContinuity(db: Database, at: number) {
  rejectRows(
    db,
    `SELECT 1 FROM renewal_intents WHERE state NOT IN ('expired','applied')`,
    "Unresolved renewal",
  );
  if (db.query("SELECT 1 FROM grants WHERE consumed=0 AND expires>?").get(at)) {
    throw new Error("Unresolved signup");
  }
  rejectRows(
    db,
    `SELECT ref FROM baseline.grants WHERE consumed=1
    EXCEPT SELECT ref FROM grants WHERE consumed=1`,
    "Reopened signup",
  );
  rejectRows(
    db,
    `SELECT ref FROM baseline.renewal_intents WHERE state='expired'
    EXCEPT SELECT ref FROM renewal_intents WHERE state='expired'`,
    "Reopened renewal",
  );
  rejectRows(
    db,
    `SELECT ref,thumbprint,expires FROM baseline.grants
    EXCEPT SELECT ref,thumbprint,expires FROM grants`,
    "Lost signup grant",
  );
  rejectRows(
    db,
    `SELECT id,owner,public_key,paired FROM baseline.devices
    EXCEPT SELECT id,owner,public_key,paired FROM devices`,
    "Lost device binding",
  );
  rejectRows(
    db,
    `SELECT id,revoked FROM baseline.devices WHERE revoked IS NOT NULL
    EXCEPT SELECT id,revoked FROM devices`,
    "Lost revocation",
  );
  rejectRows(
    db,
    `SELECT id,email,credential,public_key FROM baseline.accounts WHERE credential IS NOT NULL
    EXCEPT SELECT id,email,credential,public_key FROM accounts`,
    "Lost account binding",
  );
  rejectRows(
    db,
    `SELECT 1 FROM accounts a JOIN baseline.accounts b USING(id)
    WHERE coalesce(a.counter,0)<coalesce(b.counter,0)`,
    "Passkey counter regression",
  );
  rejectRows(
    db,
    `SELECT ref,owner,thumbprint,policy,environment,target,duration,grace,audience,created,deadline FROM baseline.renewal_intents
    EXCEPT SELECT ref,owner,thumbprint,policy,environment,target,duration,grace,audience,created,deadline FROM renewal_intents`,
    "Lost renewal identity",
  );
  rejectRows(
    db,
    `SELECT * FROM baseline.renewal_receipts EXCEPT SELECT * FROM renewal_receipts`,
    "Lost receipt",
  );
  rejectRows(
    db,
    `SELECT 1 FROM renewal_intents i LEFT JOIN renewal_receipts r USING(ref)
    WHERE (i.state='applied') != (r.redemption IS NOT NULL)
      OR r.accepted < i.created OR r.accepted >= i.deadline
      OR r.expires != max(r.previous,r.accepted)+i.duration`,
    "Inconsistent renewal outcome",
  );
  if (db.query("SELECT 1 FROM subscriptions WHERE grace IS NOT NULL AND grace!=?").get(policy.grace)) {
    throw new Error("Unsupported subscription grace");
  }
  rejectRows(
    db,
    `SELECT 1 FROM accounts a LEFT JOIN subscriptions s ON a.id=s.owner
     WHERE a.credential IS NOT NULL AND s.owner IS NULL`,
    "Missing enrolled subscription",
  );
  const incompatible = db
    .query(
      "SELECT 1 FROM renewal_intents WHERE policy!=? OR environment!=? OR target!=? OR duration!=? OR grace!=?",
    )
    .get(policy.policyId, policy.environment, policy.expectedHashes, policy.duration, policy.grace);
  if (incompatible) throw new Error("Unsupported receipt policy");
  rejectRows(
    db,
    `WITH later AS (
    SELECT owner, previous, expires, lag(expires) OVER (PARTITION BY owner ORDER BY expires) prior
    FROM renewal_receipts JOIN renewal_intents USING(ref)
    WHERE ref NOT IN (SELECT ref FROM baseline.renewal_receipts)
  ) SELECT 1 FROM later JOIN baseline.subscriptions b USING(owner)
    WHERE previous != coalesce(prior,b.expires)`,
    "Broken renewal chain",
  );
  rejectRows(
    db,
    `SELECT 1 FROM baseline.subscriptions b LEFT JOIN subscriptions s USING(owner)
    WHERE s.expires IS NULL OR s.expires != coalesce(
     (SELECT max(r.expires) FROM renewal_receipts r JOIN renewal_intents i USING(ref)
      WHERE i.owner=b.owner), b.expires)`,
    "Unexplained account expiry",
  );
}

export interface Commitments {
  renewals: {
    actionReference: string;
    claimantKeyThumbprint: string;
    redemptionId: string;
    acceptedAtUnixSeconds: number;
  }[];
  consumedGrants: { actionReference: string; claimantKeyThumbprint: string }[];
  revokedDevices: string[];
}

function requireMatch(actual: unknown[], expected: unknown[], reason: string) {
  const ordered = (items: unknown[]) => JSON.stringify(items.map((item) => JSON.stringify(item)).sort());
  if (ordered(actual) !== ordered(expected)) throw new Error(reason);
}

/** Cross-check the delta against records retained outside management. Order is immaterial. */
export function checkCommitments(db: Database, expected: Commitments) {
  requireMatch(
    db
      .query(`SELECT ref,thumbprint FROM grants WHERE consumed=1
    EXCEPT SELECT ref,thumbprint FROM baseline.grants WHERE consumed=1`)
      .values(),
    expected.consumedGrants.map((row) => [row.actionReference, row.claimantKeyThumbprint]),
    "Signup ledger mismatch",
  );
  requireMatch(
    db
      .query(`SELECT id FROM devices WHERE revoked IS NOT NULL
    EXCEPT SELECT id FROM baseline.devices WHERE revoked IS NOT NULL`)
      .values()
      .flat(),
    expected.revokedDevices,
    "Revocation ledger mismatch",
  );
  requireMatch(
    db
      .query(`SELECT ref,thumbprint,redemption,accepted FROM renewal_receipts JOIN renewal_intents USING(ref)
    WHERE ref NOT IN (SELECT ref FROM baseline.renewal_receipts)`)
      .values(),
    expected.renewals.map((row) => [
      row.actionReference,
      row.claimantKeyThumbprint,
      row.redemptionId,
      row.acceptedAtUnixSeconds * 1000,
    ]),
    "Redemption ledger mismatch",
  );
}

export type Confirmation = { id: string; recipient: string };

/** An attempt at either cutoff must have a confirmed destination even if cleanup removed it. */
export function reconcileMail(db: Database, confirmed: Confirmation[]) {
  const attempts = db
    .query(`SELECT id,recipient FROM outbox WHERE attempts>0
    UNION SELECT id,recipient FROM baseline.outbox WHERE attempts>0`)
    .values();
  if (attempts.length > confirmed.length) throw new Error("Unresolved mail delivery");
  requireMatch(
    attempts,
    confirmed.map(({ id, recipient }) => [id, recipient]),
    "Mismatched mail acknowledgement",
  );
  for (const { id, recipient } of confirmed) {
    db.run("DELETE FROM outbox WHERE id=? AND recipient=?", [id, recipient]);
    if (db.query("SELECT 1 FROM outbox WHERE id=?").get(id)) throw new Error("Changed mail destination");
  }
}
