import { day, type Store, requireValue, trialDuration } from "./store";

// Version the complete offer independently of Gate's rotating signer.
export const policy = {
  policyId: "subscription_renewal_v1",
  environment: "regtest",
  expectedHashes: 2 ** 46,
  duration: 30 * day,
  grace: 7 * day,
} as const;

export function statusAt(expires: number, at: number, grace: number = policy.grace) {
  if (at < expires) return "active";
  return at < expires + grace ? "grace" : "lapsed";
}

export function extend(expires: number, acceptedAt: number, duration: number) {
  return Math.max(expires, acceptedAt) + duration;
}

export function grantTrial(store: Store, owner: string) {
  store.db.run("INSERT INTO subscriptions(owner,expires) VALUES(?,?) ON CONFLICT(owner) DO NOTHING", [
    owner,
    store.now() + trialDuration,
  ]);
}

export function term(store: Store, owner: string) {
  const maybeRow = store.db
    .query<{ expires: number; resume_after: number; grace: number }, [number, string]>(
      "SELECT expires,resume_after,coalesce(grace,?) AS grace FROM subscriptions WHERE owner=?",
    )
    .get(policy.grace, owner);
  requireValue(maybeRow, "No enrolled subscription", 403);
  const status = statusAt(maybeRow.expires, store.now(), maybeRow.grace);
  return {
    status,
    expiresAt: maybeRow.expires,
    graceUntil: maybeRow.expires + maybeRow.grace,
    resumeAfter: maybeRow.resume_after,
    paused: !!store.settings.maybeEnforceSubscriptions && status === "lapsed",
  };
}

export function requireMonitoring(store: Store, owner: string) {
  requireValue(!term(store, owner).paused, "Renew to resume hosted monitoring", 403);
}
