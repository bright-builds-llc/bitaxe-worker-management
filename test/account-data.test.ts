import { afterEach, beforeEach, expect, test } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import { closeAccount, exportAccount } from "../src/account-data";
import { recordSample, revoke, setRetention } from "../src/fleet";
import { queue } from "../src/mail";
import { checkNotices } from "../src/notices";
import { decode, encode, Kind } from "../src/protocol";
import { day, digest, hour, minute, randomId } from "../src/store";
import { sample, testServer } from "./helpers";
import { callback, gateFixture, issue } from "./renewal-helper";

let t: ReturnType<typeof testServer>;
const email = "owner@example.invalid";
const confirmation = { email, confirmation: "DELETE" };
beforeEach(() => {
  t = testServer(":memory:", { startAt: 20000 * day, enforce: true });
});
afterEach(() => {
  t.close();
});

function device(owner: string, label = "Office", key = randomId()) {
  const id = randomId();
  t.store.db.run("INSERT INTO devices(id,owner,label,public_key,paired) VALUES(?,?,?,?,?)", [
    id,
    owner,
    label,
    key,
    t.store.now(),
  ]);
  return id;
}

function keyFor(owner: string) {
  const row = t.store.db
    .query<{ id: string }, [string]>(
      "UPDATE passkeys SET credential='private-credential',public_key='raw-public-key',counter=9,name='Phone' WHERE owner=? RETURNING id",
    )
    .get(owner);
  if (!row) throw new Error("Missing test key");
  return row.id;
}

test("lapsed owner export contains only their retained measurements and no authentication material", async () => {
  // Arrange
  const owner = t.owner(email);
  const other = t.owner("other@example.invalid");
  const key = keyFor(owner.id);
  const miner = device(owner.id, "Office", "private-device-key");
  recordSample(t.store, miner, { ...sample, temperatureMilliC: 78000 });
  recordSample(t.store, device(other.id, "Other machine"), { ...sample, temperatureMilliC: 79000 });
  t.store.db.run("UPDATE subscriptions SET expires=? WHERE owner=?", [
    t.store.now() - 8 * day,
    owner.id,
  ]);

  // Act
  const response = await t.api("account/export", { owner: other.id }, owner.cookie);
  const content = await response.text();

  // Assert
  expect(response.status).toBe(200);
  expect(response.headers.get("cache-control")).toContain("no-store");
  const data = JSON.parse(content);
  expect(data.email).toBe(email);
  expect(data.passkeys).toEqual([{ id: key, name: "Phone" }]);
  expect(data.subscription.status).toBe("lapsed");
  expect(data.devices).toHaveLength(1);
  expect(data.devices[0].label).toBe("Office");
  expect(data.alerts).toHaveLength(1);
  expect(data.history.map((point: { period: number }) => point.period)).toEqual([minute, hour]);
  for (const absent of [
    "Other machine",
    "other@example.invalid",
    "private-device-key",
    "private-credential",
    "raw-public-key",
    owner.cookie.slice(6),
    other.id,
  ])
    expect(content).not.toContain(absent);
});

test("retention cutoffs apply to exports even before cleanup runs", () => {
  // Arrange
  const { id } = t.owner(email);
  recordSample(t.store, device(id), { ...sample, temperatureMilliC: 78000 });
  t.advance(day);

  // Act / Assert
  expect(exportAccount(t.store, id).history).toHaveLength(2);
  t.advance(1);
  expect(exportAccount(t.store, id).history).toHaveLength(1);
  expect(exportAccount(t.store, id).devices[0].latest).toBeNull();
  t.advance(29 * day);
  expect(exportAccount(t.store, id).history).toHaveLength(0);
  expect(exportAccount(t.store, id).alerts).toHaveLength(0);
});

test("disabling optional history immediately removes hourly data from the export", () => {
  // Arrange
  const { id } = t.owner(email);
  recordSample(t.store, device(id), sample);
  // Act
  setRetention(t.store, id, false);
  // Assert
  expect(exportAccount(t.store, id).history).toMatchObject([{ period: minute, temperatureC: 45.432 }]);
});

test("enrollment-only, stale, and missing sessions cannot download or close", async () => {
  // Arrange
  const owner = t.owner(email);
  // Act / Assert
  for (const route of ["account/export", "account/close"]) {
    expect((await t.api(route, confirmation)).status).toBe(401);
    for (const [until, status] of [
      [0, 401],
      [t.store.now(), 403],
    ]) {
      t.store.db.run("UPDATE sessions SET fresh_until=? WHERE account=?", [until, owner.id]);
      expect((await t.api(route, confirmation, owner.cookie)).status).toBe(status);
    }
  }
  expect(exportAccount(t.store, owner.id).email).toBe(email);
});

test("closure requires the signed-in email and literal DELETE", async () => {
  // Arrange
  const owner = t.owner(email);
  // Act / Assert
  for (const body of [
    { email },
    { email, confirmation: "yes" },
    { ...confirmation, email: "other@example.invalid" },
  ]) {
    expect((await t.api("account/close", body, owner.cookie)).status).toBe(400);
  }
  expect(exportAccount(t.store, owner.id).email).toBe(email);
});

test("closure invalidates every account session and bound signup without affecting another account", async () => {
  // Arrange
  const { db, now } = t.store;
  const owner = t.owner(email);
  const other = t.owner("other@example.invalid");
  const key = keyFor(owner.id);
  const token = randomId();
  db.run("INSERT INTO sessions(digest,account,expires,fresh_until) VALUES(?,?,?,?)", [
    digest(token),
    owner.id,
    now() + hour,
    now() + minute,
  ]);
  db.run("INSERT INTO session_keys VALUES(?,?)", [digest(token), key]);
  const challenge = t.store.challenge("pair", digest(token));
  const signup = await t.unlocked();
  expect((await t.api("signup/email", { email }, signup.cookie)).ok).toBe(true);
  const otherMiner = device(other.id);
  recordSample(t.store, otherMiner, sample);

  // Act
  const response = await t.api("account/close", confirmation, owner.cookie);

  // Assert
  expect(response.status).toBe(200);
  expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
  for (const cookie of [owner.cookie, `fleet=${token}`, signup.cookie]) {
    expect((await t.api("account/export", {}, cookie)).status).toBe(401);
    expect((await t.api("fleet", null, cookie)).status).toBe(401);
  }
  expect(db.query("SELECT * FROM challenges WHERE nonce=?").get(challenge)).toBeNull();
  expect(db.query("SELECT * FROM passkeys WHERE owner=?").get(owner.id)).toBeNull();
  expect(db.query("SELECT id FROM removed_keys WHERE owner=?").get(owner.id)).toEqual({ id: key });
  expect(
    db
      .query("SELECT email,code_digest,consumed FROM grants WHERE ref=?")
      .get(signup.base.actionReference),
  ).toEqual({ email: null, code_digest: null, consumed: 1 });
  expect(db.query("SELECT * FROM outbox WHERE recipient=?").get(email)).toBeNull();
  expect(db.query("SELECT * FROM accounts WHERE email=?").get(email)).toBeNull();
  expect((await t.api("fleet", null, other.cookie)).status).toBe(200);
  expect(exportAccount(t.store, other.id).history).toHaveLength(2);
  expect(db.query("PRAGMA foreign_key_check").all()).toEqual([]);
});

test("closure preserves prior revocations and clears device labels, alerts, activity and history", () => {
  // Arrange
  const owner = t.owner(email);
  const miner = device(owner.id);
  const old = device(owner.id, "Previous");
  const at = t.store.now();
  revoke(t.store, owner.id, old);
  t.advance(minute);
  recordSample(t.store, miner, { ...sample, temperatureMilliC: 78000 });
  // Act
  const disconnect = closeAccount(t.store, owner.id, confirmation);
  // Assert
  expect(disconnect).toEqual([miner]);
  const { db } = t.store;
  expect(db.query("SELECT revoked FROM devices WHERE id=?").get(old)).toEqual({ revoked: at });
  expect(db.query("SELECT label,latest,seen,revoked FROM devices WHERE id=?").get(miner)).toEqual({
    label: "",
    latest: null,
    seen: null,
    revoked: t.store.now(),
  });
  expect(() => recordSample(t.store, miner, sample)).toThrow();
  t.advance(23 * day);
  checkNotices(t.store);
  for (const table of ["samples", "relay_activity", "alerts", "outbox", "service_notices"]) {
    expect(db.query(`SELECT * FROM ${table}`).all()).toHaveLength(0);
  }
});

test("an unsettled delivery blocks deletion and preserves the claim", () => {
  // Arrange
  const { id } = t.owner(email);
  queue(t.store, "mail", email, "Test", "Pending", t.store.now() + hour);
  t.store.db.run("UPDATE outbox SET attempts=1 WHERE id='mail'");
  // Act / Assert
  expect(() => closeAccount(t.store, id, confirmation)).toThrow("unsettled");
  expect(exportAccount(t.store, id).email).toBe(email);
  expect(t.store.db.query("SELECT attempts FROM outbox").get()).toEqual({ attempts: 1 });
});

test("late renewal results survive closure and cannot be redeemed twice", async () => {
  // Arrange
  const gate = gateFixture();
  try {
    gate.attach(t);
    const owner = t.owner(email);
    const result = await issue(t, owner.cookie);
    t.advance(hour);
    // Act
    expect((await t.api("account/close", confirmation, owner.cookie)).status).toBe(409);
    expect((await callback(t, result)).ok).toBe(true);
    const receipt = exportAccount(t.store, owner.id).subscription.receipts[0];
    expect((await t.api("account/close", confirmation, owner.cookie)).ok).toBe(true);
    // Assert
    expect((await callback(t, result)).ok).toBe(true);
    expect(t.store.db.query("SELECT expires FROM renewal_receipts").all()).toEqual([
      { expires: receipt.expiresAt },
    ]);
    expect(t.store.db.query("SELECT * FROM outbox").get()).toBeNull();
    expect(() => exportAccount(t.store, owner.id)).toThrow();
  } finally {
    gate.close();
  }
});

test("new owners must pair a new identity and cannot inherit the old account", async () => {
  // Arrange
  const owner = t.owner(email);
  const keys = generateKeyPairSync("ed25519");
  const key = keys.publicKey.export({ format: "jwk" }).x;
  if (!key) throw new Error("Missing fixture key");
  const id = device(owner.id, "Original miner", key);
  recordSample(t.store, id, sample);
  closeAccount(t.store, owner.id, confirmation);
  const buyer = t.owner(email);
  async function pair(pair: typeof keys) {
    const { nonce, host } = (await (await t.api("pair/challenge", {}, buyer.cookie)).json()) as {
      nonce: string;
      host: string;
    };
    return t.api(
      "pair",
      {
        label: "Fresh",
        nonce,
        publicKey: pair.publicKey.export({ format: "jwk" }).x,
        signature: sign(
          null,
          Buffer.from(`bitaxe-pair-v1\n${host}\n${nonce}`),
          pair.privateKey,
        ).toString("base64url"),
      },
      buyer.cookie,
    );
  }
  // Act
  const prior = await pair(keys);
  const fresh = await pair(generateKeyPairSync("ed25519"));
  // Assert
  expect(prior.status).toBe(409);
  expect(fresh.ok).toBe(true);
  const report = exportAccount(t.store, buyer.id);
  expect(report.devices).toMatchObject([{ label: "Fresh", latest: null }]);
  expect(report.history).toHaveLength(0);
  expect(report.subscription.receipts).toHaveLength(0);
});

test("a failed closure rolls back access, revocations and deletion together", () => {
  // Arrange
  const { db } = t.store;
  const owner = t.owner(email);
  const key = keyFor(owner.id);
  const id = device(owner.id);
  recordSample(t.store, id, sample);
  db.exec(
    "CREATE TRIGGER fail_close BEFORE INSERT ON closed_accounts BEGIN SELECT RAISE(ABORT,'simulated'); END;",
  );
  // Act
  expect(() => closeAccount(t.store, owner.id, confirmation)).toThrow("simulated");
  // Assert
  const data = exportAccount(t.store, owner.id);
  expect(data.email).toBe(email);
  expect(data.passkeys).toEqual([{ id: key, name: "Phone" }]);
  expect(data.devices).toMatchObject([{ id, revoked: null }]);
  expect(data.history).toHaveLength(2);
  expect(db.query("SELECT * FROM removed_keys").get()).toBeNull();
  expect(db.query("SELECT * FROM sessions WHERE account=?").get(owner.id)).toBeTruthy();
});

test("closure disconnects a signed relay and its old identity cannot reconnect", async () => {
  // Arrange
  const owner = t.owner(email);
  const keys = generateKeyPairSync("ed25519");
  const publicKey = keys.publicKey.export({ format: "jwk" }).x;
  if (!publicKey) throw new Error("Missing fixture key");
  device(owner.id, "Relay", publicKey);
  const open = async () => {
    const ws = new WebSocket(`${t.server.url.href.replace(/^http/, "ws")}api/relay`);
    ws.binaryType = "arraybuffer";
    const state = await new Promise<Kind>((resolve, reject) => {
      ws.onerror = () => reject(new Error("Test relay failed"));
      ws.onmessage = (event) => {
        const frame = decode(new Uint8Array(event.data));
        if (frame.type !== Kind.Challenge) return resolve(frame.type);
        const proof = sign(
          null,
          Buffer.from(`bitaxe-relay-v1\n${t.store.host}\n${frame.nonce}`),
          keys.privateKey,
        );
        ws.send(encode({ type: Kind.Auth, publicKey, signature: proof.toString("base64url") }));
      };
    });
    return { ws, state };
  };
  const active = await open();
  expect(active.state).toBe(Kind.Ready);
  const terminated = new Promise<Kind>((resolve) => {
    active.ws.onmessage = (event) => resolve(decode(new Uint8Array(event.data)).type);
  });
  // Act
  const response = await t.api("account/close", confirmation, owner.cookie);
  // Assert
  expect(response.status).toBe(200);
  expect(await terminated).toBe(Kind.Revoked);
  expect((await open()).state).toBe(Kind.Revoked);
});
