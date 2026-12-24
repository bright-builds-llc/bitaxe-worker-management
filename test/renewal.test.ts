import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testServer, signature, secret, ref } from "./helpers";
import { callback, gateFixture, issue } from "./renewal-helper";
import { day, minute, randomId } from "../src/store";
import { subscription } from "../src/subscription";
import { validateRenewalOrigin } from "../src/renewal";
import { deliver } from "../src/mail";
import { checkNotices } from "../src/notices";

let t: ReturnType<typeof testServer>;
let owner: ReturnType<typeof t.owner>;
let gate: ReturnType<typeof gateFixture>;
let directory: string;
const database = () => join(directory, "management.sqlite");
const read = () => subscription(t.store, owner.id);
const check = () => t.api("renewals/status", {}, owner.cookie);
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "renewal-"));
  gate = gateFixture();
  t = testServer(database());
  gate.attach(t);
  owner = t.owner("owner@example.invalid");
});
afterEach(() => {
  t.close();
  gate.close();
  rmSync(directory, { recursive: true });
});
function restart() {
  const at = t.store.now();
  t.close();
  t = testServer(database());
  t.advance(at - t.store.now());
  gate.attach(t);
}

test("renewal origin is restricted to a private loopback HTTP service", () => {
  for (const address of [
    "https://example.invalid",
    "http://127.0.0.1:8000/query",
    "http://secret@127.0.0.1",
    "http://localhost",
  ]) {
    expect(() => validateRenewalOrigin(address)).toThrow();
  }
});
test("legacy enrollment migrates once without starting a trial for pending accounts", () => {
  // Arrange
  const before = read();
  t.store.db.run("DELETE FROM subscriptions WHERE owner=?", [owner.id]);
  t.store.db.run("INSERT INTO accounts(id,email) VALUES('pending','pending@example.invalid')");
  // Act
  restart();
  const migrated = read();
  t.advance(10 * day);
  restart();
  // Assert
  expect(Math.abs(migrated.expiresAt - before.expiresAt)).toBeLessThan(minute);
  expect(read().expiresAt).toEqual(migrated.expiresAt);
  expect(t.store.db.query("SELECT * FROM subscriptions WHERE owner='pending'").get()).toBeNull();
});
test("only a fresh authenticated account may request renewal", async () => {
  // Arrange
  const payload = { claimantKey: signature().publicKey };
  t.store.db.run("UPDATE sessions SET fresh_until=?", [t.store.now()]);
  // Act
  const anonymous = await t.api("renewals", payload);
  const stale = await t.api("renewals", payload, owner.cookie);
  const readOnly = await t.api("subscription", null, owner.cookie);
  // Assert
  expect([anonymous.status, stale.status, readOnly.status]).toEqual([401, 403, 200]);
  expect(gate.requests).toHaveLength(0);
});
test("starts are disabled by default and rollback still delivers in-flight actions", async () => {
  // Arrange
  const accepted = await issue(t, owner.cookie);
  delete t.store.settings.maybeRenewalOrigin;
  // Act
  const result = await callback(t, accepted);
  const denied = await t.api("renewals", { claimantKey: signature().publicKey }, owner.cookie);
  // Assert
  expect(result.status).toBe(200);
  expect(denied.status).toBe(503);
  expect(read().receipts).toHaveLength(1);
});
test("a private key or caller-supplied account or terms never reach Gate", async () => {
  // Arrange
  const claimantKey = signature().publicKey;
  // Act
  const results = await Promise.all(
    [
      { claimantKey: { ...claimantKey, d: "private" } },
      { claimantKey, owner: owner.id },
      { claimantKey, duration: 999 },
    ].map((body) => t.api("renewals", body, owner.cookie)),
  );
  // Assert
  expect(results.map((r) => r.status)).toEqual([400, 400, 400]);
  expect(gate.requests).toHaveLength(0);
});
test("concurrent tabs reserve one account-scoped challenge without leaking identity", async () => {
  // Arrange
  const payload = { claimantKey: signature().publicKey };
  // Act
  const requests = await Promise.all([
    t.api("renewals", payload, owner.cookie),
    t.api("renewals", payload, owner.cookie),
  ]);
  // Assert
  expect(requests.map((r) => r.status).sort()).toEqual([201, 409]);
  expect(gate.requests).toEqual([
    {
      actionReference: read().pending?.actionReference,
      claimantKey: JSON.stringify(payload.claimantKey),
      environment: "regtest",
      policyId: "subscription_renewal_v1",
      createdAtUnixSeconds: Math.floor(t.store.now() / 1000),
    },
  ]);
});
test.each([
  { action_policy: "account_creation" },
  { action_reference: ref },
  { claimant_key: "changed" },
  { relying_service_audience: "https://untrusted.example.invalid" },
  { work_requirement: { expected_hashes: String(2 ** 44) } },
  { expires_at_unix_seconds: 0 },
  { pool_offers: { offers: [{ offer_id: "ordinary_pool", reward_policy: {} }] } },
])("a mismatched descriptor never becomes redeemable (%j)", async (changes) => {
  // Arrange
  gate.state.changes = changes;
  // Act
  const result = await t.api("renewals", { claimantKey: signature().publicKey }, owner.cookie);
  // Assert
  expect(result.ok).toBe(false);
  expect(t.store.db.query("SELECT state FROM renewal_intents").get()).toEqual({ state: "reserving" });
  expect(read().receipts).toHaveLength(0);
});
test("signup and renewal callbacks cannot substitute for one another", async () => {
  // Arrange
  const accepted = await issue(t, owner.cookie);
  // Act
  const signup = await t.api("internal/grants", accepted, "", `Bearer ${secret}`);
  const renewal = await callback(t, { ...accepted, actionReference: ref });
  // Assert
  expect(signup.status).toBe(400);
  expect(renewal.status).toBe(400);
  expect(read().receipts).toHaveLength(0);
});
test("unauthorized, mismatched, expired and over-specified results leave the original term intact", async () => {
  // Arrange
  const oldExpiry = read().expiresAt;
  const result = await issue(t, owner.cookie);
  // Act
  const bad = await Promise.all([
    callback(t, result, result.actionReference, "invalid"),
    callback(t, result, "wrong"),
    ...[
      { environment: "foreign" },
      { policyId: "v2" },
      { actionReference: `renewal_${"b".repeat(32)}` },
      { claimantKeyThumbprint: randomId() },
      { acceptedAtUnixSeconds: result.acceptedAtUnixSeconds - 1 },
      { acceptedAtUnixSeconds: result.acceptedAtUnixSeconds + 1020 },
      { duration: 360 },
      { expiresAt: oldExpiry },
      { acceptedAtUnixSeconds: result.acceptedAtUnixSeconds + 1 },
    ].map((change) => callback(t, { ...result, ...change })),
  ]);
  // Assert
  expect(bad.every((r) => !r.ok)).toBe(true);
  expect(read().expiresAt).toBe(oldExpiry);
  expect(read().receipts).toHaveLength(0);
});
test("concurrent delivery and a lost response across restart extend once, with one original receipt", async () => {
  // Arrange
  const before = read().expiresAt;
  const result = await issue(t, owner.cookie);
  restart();
  // Act
  const deliveries = await Promise.all([callback(t, result), callback(t, result)]);
  restart();
  const replay = await callback(t, result);
  // Assert
  expect([...deliveries, replay].map((r) => r.status)).toEqual([200, 200, 200]);
  expect(read().receipts).toEqual([
    {
      previousExpiresAt: before,
      expiresAt: before + 30 * day,
      acceptedAt: result.acceptedAtUnixSeconds * 1000,
      actionReference: result.actionReference,
      expectedHashes: 2 ** 46,
    },
  ]);
  expect(t.store.db.query("SELECT * FROM outbox").all()).toHaveLength(1);
  expect(t.store.db.query("SELECT * FROM service_notices").all()).toHaveLength(1);
});
test("another owner's reference and a reused redemption cannot redirect a renewal", async () => {
  // Arrange
  const other = t.owner("other@example.invalid");
  const a = await issue(t, owner.cookie);
  const b = await issue(t, other.cookie);
  // Act
  const swapped = await callback(t, { ...a, actionReference: b.actionReference });
  await callback(t, a);
  const duplicate = await callback(t, { ...b, redemptionId: a.redemptionId });
  const conflict = await callback(t, { ...a, redemptionId: b.redemptionId });
  const visible = await (await t.api("subscription", null, other.cookie)).text();
  // Assert
  expect([swapped.status, duplicate.status, conflict.status]).toEqual([409, 409, 409]);
  expect(visible).not.toContain(a.actionReference);
  expect(subscription(t.store, other.id).receipts).toHaveLength(0);
  expect(read().receipts).toHaveLength(1);
});
test("reconcile an exhausted callback with its original acceptance time across the grace boundary", async () => {
  // Arrange
  t.advance(37 * day - minute);
  const result = await issue(t, owner.cookie);
  t.advance(day);
  restart();
  gate.state.outcome = { state: "consumed", ...result };
  // Act
  const duplicateStart = await t.api("renewals", { claimantKey: signature().publicKey }, owner.cookie);
  const recovered = await check();
  const delivery = await callback(t, result);
  // Assert
  expect(duplicateStart.status).toBe(409);
  expect([recovered.status, delivery.status]).toEqual([200, 200]);
  expect(read().expiresAt).toBe(result.acceptedAtUnixSeconds * 1000 + 30 * day);
  expect(read().receipts).toHaveLength(1);
});
test("ambiguous or mismatched outcomes cannot release an issued attempt", async () => {
  // Arrange
  const result = await issue(t, owner.cookie);
  t.advance(day);
  // Act
  gate.state.outcome = { state: "unknown" };
  const unavailable = await check();
  gate.state.outcome = { state: "consumed", ...result, actionReference: `renewal_${"b".repeat(32)}` };
  const wrong = await check();
  // Assert
  expect([unavailable.status, wrong.status]).toEqual([503, 502]);
  expect(read().pending?.actionReference).toBe(result.actionReference);
});
test("a never-issued attempt requires a full timeout plus unknown status to release", async () => {
  // Arrange
  gate.state.changes = { action_policy: "untrusted" };
  await t.api("renewals", { claimantKey: signature().publicKey }, owner.cookie);
  gate.state.outcome = { state: "unknown" };
  // Act
  const early = await check();
  t.advance(18 * minute);
  const after = await check();
  // Assert
  expect([early.status, after.status]).toEqual([503, 200]);
  expect(read().pending).toBeNull();
});
test("a stale callback after retry never applies", async () => {
  // Arrange
  const old = await issue(t, owner.cookie);
  t.advance(day);
  gate.state.outcome = { state: "expired" };
  await check();
  const fresh = await issue(t, owner.cookie);
  // Act
  const late = await callback(t, old);
  await callback(t, fresh);
  // Assert
  expect(late.status).toBe(409);
  expect(read().receipts.map((r) => r.actionReference)).toEqual([fresh.actionReference]);
});
test("receipt email survives a restart and invalidates the previous reminder", async () => {
  // Arrange
  t.advance(23 * day);
  checkNotices(t.store);
  const result = await issue(t, owner.cookie);
  await callback(t, result);
  const ids: string[] = [];
  // Act
  await deliver(t.store, async (letter) => {
    ids.push(letter.id);
    throw new Error("simulated timeout");
  });
  restart();
  t.advance(2 * minute);
  await deliver(t.store, async (letter) => {
    ids.push(letter.id);
  });
  // Assert
  expect(ids).toHaveLength(2);
  expect(ids[0]).toBe(ids[1]);
  expect(t.store.db.query("SELECT * FROM outbox").all()).toHaveLength(0);
  expect(t.store.db.query("SELECT kind FROM service_notices").all()).toEqual([{ kind: "receipt" }]);
});

test("rolling back issuance preserves reconciliation of a consumed pass", async () => {
  // Arrange
  const result = await issue(t, owner.cookie);
  gate.state.outcome = { state: "consumed", ...result };
  t.store.settings.maybeStopRenewals = true;
  // Act
  const reconciled = await check();
  const blocked = await t.api("renewals", { claimantKey: signature().publicKey }, owner.cookie);
  // Assert
  expect(reconciled.status).toBe(200);
  expect(blocked.status).toBe(503);
  expect(read().receipts).toHaveLength(1);
  expect(read().enabled).toBe(false);
});

test("a delayed delivery accepted before expiry preserves unused time after crossing the boundary", async () => {
  // Arrange
  const previous = read().expiresAt;
  t.advance(30 * day - minute);
  const accepted = await issue(t, owner.cookie);
  // Act
  t.advance(2 * minute);
  await callback(t, accepted);
  // Assert
  expect(read().expiresAt).toBe(previous + 30 * day);
  expect(read().receipts[0].acceptedAt).toBeLessThan(previous);
});

test("a failed outbox insert rolls back all account and receipt changes together", async () => {
  // Arrange
  const accepted = await issue(t, owner.cookie);
  const before = read();
  t.store.db.exec(
    "CREATE TRIGGER stop_mail BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'simulated failure'); END",
  );
  // Act
  const failure = await callback(t, accepted);
  const unchanged = read();
  t.store.db.exec("DROP TRIGGER stop_mail");
  const retry = await callback(t, accepted);
  // Assert
  expect(failure.status).toBe(500);
  expect(unchanged).toEqual(before);
  expect(retry.status).toBe(200);
  expect(read().expiresAt).toBe(before.expiresAt + 30 * day);
  expect(t.store.db.query("SELECT * FROM service_notices").all()).toHaveLength(1);
});

test("two sequential renewals have independent receipts and do not re-use earlier work", async () => {
  // Arrange
  const first = await issue(t, owner.cookie);
  const before = read().expiresAt;
  await callback(t, first);
  const second = await issue(t, owner.cookie);
  // Act
  await callback(t, first);
  const during = read();
  await callback(t, second);
  // Assert
  expect(during.pending?.actionReference).toBe(second.actionReference);
  expect(during.receipts).toHaveLength(1);
  expect(read().receipts.map((r) => r.expiresAt)).toEqual([before + 60 * day, before + 30 * day]);
});

test("Gate outage leaves the account readable and preserves a pending attempt", async () => {
  // Arrange
  const before = read().expiresAt;
  gate.close();
  // Act
  const failed = await t.api("renewals", { claimantKey: signature().publicKey }, owner.cookie);
  const summary = await t.api("fleet", null, owner.cookie);
  // Assert
  expect(failed.status).toBe(503);
  expect(summary.status).toBe(200);
  expect(read().pending).not.toBeNull();
  expect(read().expiresAt).toBe(before);
});
