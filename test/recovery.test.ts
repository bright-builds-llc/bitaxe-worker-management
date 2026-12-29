import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, rmSync, statSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { checkpoint, restore, type RecoveryEvidence } from "../src/recovery";
import { checkOffline, fleet, recordSample, revoke } from "../src/fleet";
import { day, minute, randomId } from "../src/store";
import { deliver } from "../src/mail";
import { deliveryConfig } from "../src/delivery";
import { gateFixture, callback, issue } from "./renewal-helper";
import { origin, ref, sample, secret, testServer } from "./helpers";

const scope = { window: "disposable", origin, configVersion: "regtest-local", keyVersion: "fixture-v1" };
const key = randomBytes(32);
let root: string;
let original: string;
let t: ReturnType<typeof testServer>;
let gate: ReturnType<typeof gateFixture>;
let owner: ReturnType<typeof t.owner>;
const account = "owner@example.invalid";

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "fleet-drill-"));
  original = join(root, "original.sqlite");
  t = testServer(original, { startAt: Date.now(), enforce: true });
  gate = gateFixture();
  gate.attach(t);
  owner = t.owner(account);
});
afterEach(() => {
  t.close();
  gate.close();
  rmSync(root, { recursive: true });
});

function enroll(label: string) {
  const id = randomId();
  t.store.db.run("INSERT INTO devices(id,owner,public_key,label,paired) VALUES(?,?,?,?,?)", [
    id,
    owner.id,
    randomId(),
    label,
    t.store.now(),
  ]);
  recordSample(t.store, id, sample);
  return id;
}

function capture(parent = "base") {
  return checkpoint(original, key, scope, parent);
}

const none: RecoveryEvidence["commitments"] = {
  renewals: [],
  consumedGrants: [],
  revokedDevices: [],
  removedKeys: [],
  closedAccounts: [],
};
function recover(base: ReturnType<typeof capture>, commitments = none) {
  const final = capture(base.digest);
  return restore(root, key, base.image, final.image, {
    scope,
    finalDigest: final.digest,
    confirmed: [],
    commitments,
  });
}

test("recover settled work, revocation and confirmed delivery after losing the original WAL database", async () => {
  // Arrange a cutoff before either benefit is consumed.
  const retained = enroll("Retained");
  const retired = enroll("Retired");
  const signup = await t.unlocked();
  await t.api("signup/email", { email: "other@example.invalid" }, signup.cookie);
  const code = t.store.db
    .query<{ body: string }, [string]>("SELECT body FROM outbox WHERE id=?")
    .get(ref)
    ?.body.match(/[0-9]{8}/)?.[0];
  const accepted = await issue(t, owner.cookie);
  const base = capture();
  const baseTime = t.store.now();
  expect(base.image.includes(Buffer.from(account))).toBe(false);
  t.advance(minute);
  expect((await t.api("signup/verify", { code }, signup.cookie)).ok).toBe(true);
  expect((await callback(t, accepted)).ok).toBe(true);
  revoke(t.store, owner.id, retired);
  recordSample(t.store, retained, { ...sample, sequence: 2 });
  const confirmed: RecoveryEvidence["confirmed"] = [];
  await deliver(
    t.store,
    async ({ id, recipient }) => {
      confirmed.push({ id, recipient });
      throw new Error("Provider accepted before reply loss");
    },
    1,
  );
  t.store.settings.maybeStopRenewals = true;
  const inventory = fleet(t.store, owner.id, false);
  const cutoff = t.store.now();
  const final = capture(base.digest);
  const commitments = {
    ...none,
    renewals: [accepted],
    consumedGrants: [signup.base],
    revokedDevices: [retired],
  };
  const evidence = { scope, finalDigest: final.digest, confirmed, commitments };
  for (const field of ["renewals", "consumedGrants", "revokedDevices"]) {
    expect(() =>
      restore(root, key, base.image, final.image, {
        ...evidence,
        commitments: { ...commitments, [field]: [] },
      }),
    ).toThrow("ledger mismatch");
  }
  expect(confirmed).toEqual([{ id: inventory.alerts[0].id, recipient: account }]);
  expect(() => restore(root, key, base.image, final.image, { ...evidence, confirmed: [] })).toThrow(
    "Unresolved mail",
  );
  expect(() =>
    restore(root, key, base.image, final.image, {
      ...evidence,
      confirmed: [{ id: confirmed[0].id, recipient: "other@example.invalid" }],
    }),
  ).toThrow("Mismatched mail");
  for (const [file, bytes] of [
    ["first", base.image],
    ["last", final.image],
  ] as const) {
    writeFileSync(join(root, file), bytes, { mode: 0o600 });
  }
  t.close();
  for (const name of readdirSync(root).filter((name) => name.startsWith("original.sqlite")))
    rmSync(join(root, name));
  expect(readdirSync(root).sort()).toEqual(["first", "last"]);

  // Act with only independently stored images, a trusted cutoff and provider confirmation.
  const started = performance.now();
  const path = restore(
    root,
    key,
    readFileSync(join(root, "first")),
    readFileSync(join(root, "last")),
    evidence,
  );
  const elapsed = performance.now() - started;
  t = testServer(path, { startAt: cutoff, enforce: true });
  gate.attach(t);
  t.store.settings.maybeStopRenewals = true;
  const restoredAt = t.store.now();
  const retried = await callback(t, accepted);
  const changed = await callback(t, { ...accepted, redemptionId: `redemption_${"a".repeat(32)}` });
  const grant = await t.api("internal/grants", signup.base, "", `Bearer ${secret}`);
  const replay = await t.api("signup/challenge", signup.base);
  const oldSession = await t.api("fleet", null, owner.cookie);
  const oldCode = await t.api("signup/verify", { code }, signup.cookie);
  const recovered = fleet(t.store, owner.id, false);
  t.advance(2 * minute);
  await deliver(t.store, async ({ id, recipient }) => {
    confirmed.push({ id, recipient });
  });
  checkOffline(t.store);

  // Assert the same benefits, permissions, telemetry, and one provider acceptance.
  expect(changed.status).toBe(409);
  expect(path).not.toBe(original);
  expect(statSync(path).mode & 0o777).toBe(0o600);
  expect([retried.status, grant.status, replay.status, oldSession.status, oldCode.status]).toEqual([
    200, 200, 403, 401, 403,
  ]);
  expect(recovered).toEqual(inventory);
  expect(recovered.subscription.receipts).toHaveLength(1);
  expect(recovered.devices[0].points).toHaveLength(2);
  expect(confirmed).toHaveLength(1);
  expect(() => recordSample(t.store, retired, sample)).toThrow();
  expect(t.store.db.query("SELECT * FROM challenges").all()).toEqual([]);
  expect(t.store.db.query("SELECT * FROM outbox").all()).toEqual([]);
  console.info("Disposable SQLite restore", {
    milliseconds: Math.ceil(elapsed),
    retainedPoints: recovered.devices[0].points.length,
    lostPoints: inventory.devices[0].points.length - recovered.devices[0].points.length,
    simulatedBaseAgeMs: cutoff - baseTime,
    simulatedFinalAgeMs: restoredAt - cutoff,
  });
});

test("missing or mixed checkpoints, changed configuration, wrong keys and corruption block release", () => {
  // Arrange
  const base = capture();
  const final = capture(base.digest);
  const evidence = { scope, finalDigest: final.digest, confirmed: [], commitments: none };
  const damaged = Buffer.from(base.image);
  damaged[damaged.length - 1] ^= 1;
  // Act and assert each independent rejection.
  expect(() => restore(root, key, base.image, base.image, evidence)).toThrow("Missing final");
  expect(() => restore(root, key, capture().image, final.image, evidence)).toThrow();
  expect(() => restore(root, randomBytes(32), base.image, final.image, evidence)).toThrow();
  expect(() => restore(root, key, damaged, final.image, evidence)).toThrow();
  expect(() =>
    restore(root, key, base.image, final.image, {
      ...evidence,
      scope: { ...scope, origin: "https://other.invalid" },
    }),
  ).toThrow();
  expect(readdirSync(root).some((name) => name.startsWith("fleet-restore-"))).toBe(false);
});

test("an unknown Gate outcome blocks recovery until a compatible receiver reconciles it", async () => {
  // Arrange
  const base = capture();
  const accepted = await issue(t, owner.cookie);
  t.store.settings.maybeStopRenewals = true;
  t.advance(18 * minute);
  gate.state.outcome = { state: "unknown" };
  // Act
  const unresolved = await t.api("renewals/status", {}, owner.cookie);
  // Assert
  expect(unresolved.status).toBe(503);
  expect(() => recover(base)).toThrow("Unresolved renewal");
  gate.state.outcome = { state: "consumed", ...accepted };
  expect((await t.api("renewals/status", {}, owner.cookie)).ok).toBe(true);
  expect(() => recover(base, { ...none, renewals: [accepted] })).not.toThrow();
});

test("unspent signup challenges cannot silently resume after restore", async () => {
  const base = capture();
  await t.unlocked();
  expect(() => recover(base)).toThrow("Unresolved signup");
});

test("an already revoked miner cannot reappear in a later checkpoint", () => {
  const miner = enroll("Retired");
  revoke(t.store, owner.id, miner);
  const base = capture();
  t.store.db.run("UPDATE devices SET revoked=NULL");
  expect(() => recover(base)).toThrow("Lost revocation");
});

test("extra time without an associated redemption fails closed", () => {
  const base = capture();
  t.store.db.run("UPDATE subscriptions SET expires=expires+?", [day]);
  expect(() => recover(base)).toThrow("Unexplained account expiry");
});

test("a provider timeout survives restart and later queue pruning without a second send", async () => {
  // Arrange
  const accepted = await issue(t, owner.cookie);
  expect((await callback(t, accepted)).ok).toBe(true);
  const receipt = fleet(t.store, owner.id, false).alerts[0];
  const destinations: string[] = [];
  const mail = deliveryConfig(
    { MAIL_MODE: "ses", MAIL_FROM: "test@example.invalid", STAGING_RECIPIENT: account },
    {
      send: async (command) => {
        destinations.push(...(command.input.Destination?.ToAddresses ?? []));
        throw new Error("Synthetic lost response");
      },
    },
  );
  if (!mail) throw new Error("Missing synthetic provider");
  await deliver(t.store, mail.send, mail.attempts);
  const base = capture();
  const startAt = t.store.now() + 3 * minute;

  // Act
  t.close();
  t = testServer(original, { startAt, enforce: true });
  await deliver(t.store, mail.send, mail.attempts);
  t.advance(day);
  t.store.prune();
  const final = capture(base.digest);

  // Assert
  expect(destinations).toEqual([account]);
  expect(t.store.db.query("SELECT * FROM outbox").all()).toHaveLength(0);
  expect(fleet(t.store, owner.id, false).alerts).toEqual([receipt]);
  const evidence = { scope, finalDigest: final.digest, commitments: none, confirmed: [] };
  expect(() => restore(root, key, base.image, final.image, evidence)).toThrow("Unresolved mail");
  expect(() =>
    restore(root, key, base.image, final.image, {
      ...evidence,
      confirmed: [{ id: receipt.id, recipient: account }],
    }),
  ).not.toThrow();
});

test("changing the credential of an existing owner blocks recovery", () => {
  const base = capture();
  t.store.db.run("UPDATE accounts SET credential=?", [randomId()]);
  expect(() => recover(base)).toThrow("Lost account binding");
});

test("a missing subscription cannot silently restart an existing trial", () => {
  const base = capture();
  t.store.db.run("DELETE FROM subscriptions");
  expect(() => recover(base)).toThrow("Missing enrolled subscription");
});

test("a changed source schema cannot be sealed as a compatible recovery point", () => {
  t.store.db.run("ALTER TABLE devices ADD COLUMN changed INTEGER");
  expect(() => capture()).toThrow("Incompatible management schema");
});

test("key retirement after the first checkpoint requires the external removal record", async () => {
  // Arrange
  const retired = randomId();
  t.store.db.run(
    "INSERT INTO passkeys(id,owner,credential,public_key,counter,name) VALUES(?,?,?,?,0,'Spare')",
    [retired, owner.id, randomId(), randomId()],
  );
  const base = capture();
  // Act
  const removal = await t.api("security/remove", { id: retired }, owner.cookie);
  // Assert
  expect(removal.status).toBe(200);
  expect(() => recover(base)).toThrow("Passkey ledger mismatch");
  const path = recover(base, { ...none, removedKeys: [retired] });
  t.close();
  t = testServer(path);
  expect(t.store.db.query("SELECT id FROM passkeys").all()).toEqual([{ id: owner.keyId }]);
  expect(t.store.db.query("SELECT id FROM removed_keys").all()).toEqual([{ id: retired }]);
  expect((await t.api("history", { enabled: true }, owner.cookie)).status).toBe(401);
});

test("closure across checkpoints must be acknowledged and stays final after startup", async () => {
  // Arrange
  const device = enroll("Office");
  const base = capture();
  const expected = { ...none, removedKeys: [owner.keyId], revokedDevices: [device] };
  // Act
  const closed = await t.api("account/close", { email: account, confirmation: "DELETE" }, owner.cookie);
  // Assert
  expect(closed.status).toBe(200);
  expect(() => recover(base, expected)).toThrow("Closure ledger mismatch");
  const path = recover(base, { ...expected, closedAccounts: [owner.id] });
  const startAt = t.store.now() + 23 * day;
  t.close();
  t = testServer(path, { startAt, enforce: true });
  expect(t.store.db.query("SELECT * FROM service_notices").all()).toHaveLength(0);
  expect(t.store.db.query("SELECT * FROM passkeys").all()).toHaveLength(0);
  expect(t.store.db.query("SELECT * FROM closed_accounts").all()).toHaveLength(1);
  expect(() => recordSample(t.store, device, sample)).toThrow();
  expect((await t.api("account/export", {}, owner.cookie)).status).toBe(401);
});

test("an account without its last active key cannot be restored into service", () => {
  const base = capture();
  t.store.db.run("DELETE FROM passkeys");
  expect(() => recover(base, { ...none, removedKeys: [owner.keyId] })).toThrow("Missing active passkey");
});

test("a passkey counter regression prevents restore", () => {
  t.store.db.run("UPDATE passkeys SET counter=9");
  const base = capture();
  t.store.db.run("UPDATE passkeys SET counter=8");
  expect(() => recover(base)).toThrow("regressed passkey");
});

test("restoring a retired credential under a different handle cannot bypass revocation", () => {
  // Arrange
  const base = capture();
  const previous = t.store.db
    .query<{ credential: string; public_key: string }, []>("SELECT credential,public_key FROM passkeys")
    .get();
  if (!previous) throw new Error("Missing test passkey");
  // Act
  t.store.db.run("DELETE FROM passkeys");
  t.store.db.run(
    "INSERT INTO passkeys(id,owner,credential,public_key,counter,name) VALUES(?,?,?,?,0,'Replacement')",
    [randomId(), owner.id, previous.credential, previous.public_key],
  );
  // Assert
  expect(() => recover(base, { ...none, removedKeys: [owner.keyId] })).toThrow(
    "Revived or regressed passkey",
  );
});
