import { type Store, equal, keyPattern, field, requireValue } from "./store";
import { extend, policy, term } from "./terms";
import { receiptNotice } from "./notices";

type Intent = {
  ref: string;
  owner: string;
  thumbprint: string;
  policy: string;
  environment: string;
  duration: number;
  grace: number;
  target: number;
  created: number;
  audience: string;
  deadline: number;
  state: "reserving" | "issued" | "applied" | "expired";
};
type Receipt = {
  actionReference: string;
  expectedHashes: number;
  acceptedAt: number;
  previousExpiresAt: number;
  expiresAt: number;
};

export function maybePending(store: Store, owner: string) {
  return store.db
    .query<Intent, [string]>(
      "SELECT * FROM renewal_intents WHERE owner=? AND state IN ('reserving','issued')",
    )
    .get(owner);
}

export function subscription(store: Store, owner: string) {
  const current = term(store, owner);
  const maybeAttempt = maybePending(store, owner);
  // Gate checks these terms again after issue. Keep that one descriptor usable
  // while the separate start guard refuses any further reservations.
  const activeTrial =
    store.settings.maybeTrial?.phase() === "renewal" && maybeAttempt?.state === "issued";
  const receipts = store.db
    .query<Receipt, [string]>(
      `SELECT ref AS actionReference,target AS expectedHashes, accepted AS acceptedAt, previous AS previousExpiresAt, expires AS expiresAt
     FROM renewal_receipts JOIN renewal_intents USING(ref) WHERE owner=? ORDER BY expires DESC`,
    )
    .all(owner);
  return {
    enabled: !!store.settings.maybeRenewalOrigin && (!store.settings.maybeStopRenewals || activeTrial),
    canReconcile: !!store.settings.maybeRenewalOrigin,
    enforced: !!store.settings.maybeEnforceSubscriptions,
    ...policy,
    ...current,
    projectedExpiresAt: extend(current.expiresAt, store.now(), policy.duration),
    pending: maybeAttempt
      ? { actionReference: maybeAttempt.ref, expiresAt: maybeAttempt.deadline }
      : null,
    receipts,
  };
}

function checkBinding(intent: Intent, body: Record<string, unknown>) {
  requireValue(
    body.policyId === intent.policy &&
      body.environment === intent.environment &&
      field(body.claimantKeyThumbprint, keyPattern) === intent.thumbprint,
    "Conflicting renewal",
    409,
  );
  const seconds = body.acceptedAtUnixSeconds;
  requireValue(typeof seconds === "number" && Number.isSafeInteger(seconds));
  const accepted = seconds * 1000;
  requireValue(
    accepted >= intent.created && accepted < intent.deadline,
    "Acceptance outside renewal window",
    409,
  );
  return accepted;
}

function resumeAfterGap(store: Store, owner: string) {
  const { db, now } = store;
  // Require a fresh sample from each retained miner before raising device alarms again.
  db.run("UPDATE subscriptions SET resume_after=? WHERE owner=?", [now(), owner]);
  db.run("UPDATE devices SET latest=NULL,seen=NULL,hot=0,offline=0 WHERE owner=? AND revoked IS NULL", [
    owner,
  ]);
  db.run("DELETE FROM outbox WHERE device IN (SELECT id FROM devices WHERE owner=?)", [owner]);
}

export function applyRenewal(store: Store, body: Record<string, unknown>, idempotencyKey: string) {
  requireValue(Object.keys(body).length === 6);
  const ref = field(body.actionReference, /^renewal_[0-9a-f]{32}$/);
  const redemption = field(body.redemptionId, /^redemption_[0-9a-f]{32}$/);
  requireValue(idempotencyKey === ref, "Conflicting idempotency key", 409);
  const { db, now } = store;
  return db
    .transaction(() => {
      const maybeIntent = db
        .query<Intent, [string]>("SELECT * FROM renewal_intents WHERE ref=?")
        .get(ref);
      requireValue(
        maybeIntent && ["issued", "applied"].includes(maybeIntent.state),
        "Unknown or expired renewal",
        409,
      );
      const accepted = checkBinding(maybeIntent, body);
      const maybeReceipt = db
        .query<{ ref: string; redemption: string; accepted: number }, [string, string]>(
          "SELECT * FROM renewal_receipts WHERE ref=? OR redemption=?",
        )
        .get(ref, redemption);
      if (maybeReceipt) {
        requireValue(
          maybeReceipt.ref === ref &&
            maybeReceipt.redemption === redemption &&
            maybeReceipt.accepted === accepted,
          "Conflicting receipt",
          409,
        );
        return { accepted: true };
      }
      requireValue(accepted <= now(), "Waiting for acceptance time", 503);
      const { owner, duration, grace } = maybeIntent;
      const previous = term(store, owner);
      const expires = extend(previous.expiresAt, accepted, duration);
      db.run(
        "INSERT INTO renewal_receipts(ref,redemption,accepted,previous,expires) VALUES(?,?,?,?,?)",
        [ref, redemption, accepted, previous.expiresAt, expires],
      );
      db.run("UPDATE renewal_intents SET state='applied' WHERE ref=?", [ref]);
      db.run("UPDATE subscriptions SET expires=?,grace=? WHERE owner=?", [expires, grace, owner]);
      if (previous.paused) resumeAfterGap(store, owner);
      receiptNotice(store, owner, expires);
      return { accepted: true };
    })
    .immediate();
}

export function acceptRenewal(store: Store, headers: Headers, body: Record<string, unknown>) {
  requireValue(
    equal(headers.get("authorization") ?? "", `Bearer ${store.settings.grantSecret}`),
    "Unauthorized",
    401,
  );
  return applyRenewal(store, body, headers.get("idempotency-key") ?? "");
}
