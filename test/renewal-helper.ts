import { randomBytes } from "node:crypto";
import { secret, signature, origin, type testServer } from "./helpers";
import { policy } from "../src/terms";

type Post = Record<string, unknown>;
export function gateFixture() {
  const requests: Post[] = [];
  const state: {
    maybeSecret?: string;
    outcome: Post;
    changes: Post;
    maybeBeforeStatus?: () => Promise<void>;
  } = {
    outcome: { state: "pending" },
    changes: {},
  };
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      if (
        req.method !== "POST" ||
        req.headers.get("Authorization") !== `Bearer ${state.maybeSecret ?? secret}`
      )
        return new Response(null, { status: 403 });
      const body = (await req.json()) as Post;
      const path = new URL(req.url).pathname;
      if (path === "/subscription-renewal/status") {
        await state.maybeBeforeStatus?.();
        return Response.json(state.outcome);
      }
      if (path !== "/subscription-renewal/challenge") return new Response(null, { status: 404 });
      requests.push(body);
      const offer = {
        offer_id: "hydrapool_regtest_synthetic",
        endpoint: "stratum+ssl://pool.example.invalid:3334/",
        payout_requirements: { accepted_destination_types: ["bitcoin_regtest_address"] },
        reward_policy: {
          selected_destination_basis_points: 9790,
          service_fee_basis_points: 210,
          pool_fee_basis_points: 0,
          service_destination: "bcrt1fixture",
          accepted_work_creates_revenue_claim: false,
          creates_custodial_balance: false,
        },
      };
      return Response.json(
        {
          action_reference: body.actionReference,
          claimant_key: body.claimantKey,
          action_policy: policy.policyId,
          relying_service_audience: origin,
          work_requirement: { expected_hashes: String(policy.expectedHashes) },
          expires_at_unix_seconds: Number(body.createdAtUnixSeconds) + 900,
          pool_offers: { offers: [offer] },
          ...state.changes,
        },
        { status: 201 },
      );
    },
  });
  function attach(service: ReturnType<typeof testServer>) {
    service.store.settings.maybeRenewalOrigin = server.url.origin;
    service.store.settings.maybeEnforceSubscriptions = true;
  }
  return { server, requests, state, attach, close: () => server.stop(true) };
}

export async function issue(service: ReturnType<typeof testServer>, cookie: string) {
  const { publicKey, claimantKeyThumbprint } = signature();
  const response = await service.api("renewals", { claimantKey: publicKey }, cookie);
  if (response.status !== 201) throw new Error("Expected a challenge");
  const { action_reference } = (await response.json()) as { action_reference: string };
  return {
    actionReference: action_reference,
    claimantKeyThumbprint,
    redemptionId: `redemption_${randomBytes(16).toString("hex")}`,
    policyId: policy.policyId,
    environment: policy.environment,
    acceptedAtUnixSeconds: Math.floor(service.store.now() / 1000),
  };
}

export function callback(
  service: ReturnType<typeof testServer>,
  data: Post,
  key = String(data.actionReference),
  credential = secret,
) {
  return fetch(new URL("/api/internal/renewals", service.server.url), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Idempotency-Key": key,
      Authorization: `Bearer ${credential}`,
    },
    body: JSON.stringify(data),
  });
}
