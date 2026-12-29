import { createPublicKey, randomBytes } from "node:crypto";
import { digest, field, keyPattern, object, RequestError, requireValue, type Store } from "./store";
import { applyRenewal, maybePending, subscription } from "./subscription";
import { policy } from "./terms";

type Json = Record<string, unknown>;
export function validateRenewalOrigin(value: string) {
  const url = new URL(value);
  requireValue(
    url.origin === value && url.protocol === "http:" && url.hostname === "127.0.0.1",
    "Gate must be private loopback",
  );
}

async function privatePost(store: Store, route: "challenge" | "status", body: Json) {
  const maybeOrigin = store.settings.maybeRenewalOrigin;
  requireValue(maybeOrigin, "Renewal starts are disabled", 503);
  validateRenewalOrigin(maybeOrigin);
  try {
    const response = await fetch(`${maybeOrigin}/subscription-renewal/${route}`, {
      method: "POST",
      signal: AbortSignal.timeout(8000),
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${store.settings.grantSecret}`,
      },
      body: JSON.stringify(body),
    });
    if (response.ok) return object(await response.json());
  } catch {
    throw new RequestError(
      503,
      "Gate unavailable. Check this attempt from your dashboard before retrying.",
    );
  }
  throw new RequestError(503, "Gate refused this request. Check this attempt from your dashboard.");
}

function claimant(input: unknown) {
  const jwk = object(input);
  requireValue(jwk.kty === "EC" && jwk.crv === "P-256" && !("d" in jwk));
  const key = { crv: "P-256", kty: "EC", x: field(jwk.x, keyPattern), y: field(jwk.y, keyPattern) };
  try {
    createPublicKey({ key, format: "jwk" });
  } catch {
    throw new RequestError(400, "Invalid public key");
  }
  return JSON.stringify(key);
}

function checkOffer(descriptor: Json) {
  const { offers } = object(descriptor.pool_offers);
  requireValue(Array.isArray(offers) && offers.length === 1);
  const offer = object(offers[0]);
  const reward = object(offer.reward_policy);
  const types = object(offer.payout_requirements).accepted_destination_types;
  requireValue(
    field(offer.offer_id, /^hydrapool_regtest_/) &&
      field(offer.endpoint, /^stratum\+ssl:\/\/[a-zA-Z0-9.-]+:3334\/$/) &&
      Array.isArray(types) &&
      types.length === 1 &&
      types[0] === "bitcoin_regtest_address" &&
      reward.selected_destination_basis_points === 9790 &&
      reward.service_fee_basis_points === 210 &&
      reward.pool_fee_basis_points === 0 &&
      field(reward.service_destination, /^bcrt1/) &&
      reward.accepted_work_creates_revenue_claim === false &&
      reward.creates_custodial_balance === false,
    "Unexpected regtest payout terms",
    502,
  );
}

export async function beginRenewal(store: Store, owner: string, body: Json) {
  requireValue(
    store.settings.maybeRenewalOrigin && !store.settings.maybeStopRenewals,
    "Renewal starts are disabled",
    503,
  );
  requireValue(Object.keys(body).length === 1);
  const claimantKey = claimant(body.claimantKey);
  const { db, now } = store;
  const actionReference = `renewal_${randomBytes(16).toString("hex")}`;
  const createdAtUnixSeconds = Math.floor(now() / 1000);
  const audience = store.settings.maybeRenewalAudience ?? store.settings.origin;
  const { policyId, environment, expectedHashes, duration, grace } = policy;
  const deadline = (createdAtUnixSeconds + 1020) * 1000;
  const { changes } = db.run(
    `INSERT INTO renewal_intents(ref,owner,thumbprint,policy,environment,target,duration,grace,audience,created,deadline,state)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,'reserving') ON CONFLICT DO NOTHING`,
    [
      actionReference,
      owner,
      digest(claimantKey),
      policyId,
      environment,
      expectedHashes,
      duration,
      grace,
      audience,
      createdAtUnixSeconds * 1000,
      deadline,
    ],
  );
  requireValue(changes, "Check your pending renewal first", 409);
  // Reserve the sole trial attempt before awaiting Gate, even if its response is lost.
  if (store.settings.maybeTrial) store.settings.maybeStopRenewals = true;
  const descriptor = await privatePost(store, "challenge", {
    actionReference,
    claimantKey,
    policyId,
    environment,
    createdAtUnixSeconds,
  });
  const expires = descriptor.expires_at_unix_seconds;
  requireValue(
    descriptor.action_policy === policyId &&
      descriptor.action_reference === actionReference &&
      descriptor.claimant_key === claimantKey &&
      descriptor.relying_service_audience === audience &&
      object(descriptor.work_requirement).expected_hashes === String(expectedHashes) &&
      typeof expires === "number" &&
      Number.isSafeInteger(expires) &&
      expires * 1000 > now() &&
      expires <= createdAtUnixSeconds + 930,
    "Unexpected renewal challenge",
    502,
  );
  checkOffer(descriptor);
  const result = db.run("UPDATE renewal_intents SET state='issued' WHERE ref=? AND state='reserving'", [
    actionReference,
  ]);
  requireValue(result.changes, "Attempt unavailable", 409);
  return descriptor;
}

export async function reconcile(store: Store, owner: string) {
  const maybeIntent = maybePending(store, owner);
  if (!maybeIntent) return subscription(store, owner);
  const { ref, deadline } = maybeIntent;
  const { state, ...callback } = await privatePost(store, "status", { actionReference: ref });
  if (state === "consumed") {
    requireValue(callback.actionReference === ref, "Unexpected Gate outcome", 502);
    applyRenewal(store, callback, ref);
  } else if (
    state === "expired" ||
    (state === "unknown" && maybeIntent.state === "reserving" && store.now() >= deadline + 30_000)
  ) {
    // Never retire an issued reference on a timeout or a missing Gate record.
    store.db.run(
      "UPDATE renewal_intents SET state='expired' WHERE ref=? AND state IN ('reserving','issued')",
      [ref],
    );
  } else {
    requireValue(state === "pending", "Outcome unavailable. Try checking again later.", 503);
  }
  return subscription(store, owner);
}
