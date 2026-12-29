import { afterEach, beforeEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startTrial, trialOrigin } from "../src/trial";
import { start } from "../src/server";
import { subscription } from "../src/subscription";
import { minute, randomId, digest, type Store } from "../src/store";
import { grantTrial } from "../src/terms";
import { gateFixture } from "./renewal-helper";
import { ref, signature } from "./helpers";

type Trial = ReturnType<typeof startTrial>;
let trial: Trial;
let directory: string;
let gate: ReturnType<typeof gateFixture>;
const recipient = "owner@journey.invalid";
function launch(name: string) {
  return startTrial({
    directory: join(directory, name),
    recipient,
    renewalOrigin: gate.server.url.origin,
  });
}
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "work-only-"));
  gate = gateFixture();
  trial = launch("first");
  gate.state.maybeSecret = trial.renewalSecret;
  gate.state.changes = { relying_service_audience: trialOrigin };
});
afterEach(() => {
  trial.close();
  gate.close();
  rmSync(directory, { recursive: true });
});

type Body = Record<string, unknown>;
function post(service: Pick<Trial, "server">, route: string, body: Body, token = "", cookie = "") {
  return fetch(new URL(`/api/${route}`, service.server.url), {
    method: "POST",
    headers: {
      Origin: trialOrigin,
      Cookie: cookie,
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "Idempotency-Key": String(body.actionReference),
    },
    body: JSON.stringify(body),
  });
}
function owner(store: Store, address = recipient) {
  const { db, now } = store;
  const id = randomId(),
    token = randomId();
  db.run("INSERT INTO accounts(id,email,credential) VALUES(?,?,?)", [id, address, id]);
  grantTrial(store, id);
  for (const name of ["Original passkey", "Backup"]) {
    db.run(
      "INSERT INTO passkeys(id,owner,credential,public_key,counter,name,last_used) VALUES(?,?,?,?,0,?,?)",
      [randomId(), id, randomId(), randomId(), name, now()],
    );
  }
  db.run("INSERT INTO sessions(digest,account,expires,fresh_until) VALUES(?,?,?,?)", [
    digest(token),
    id,
    now() + minute,
    now() + minute,
  ]);
  db.run("INSERT INTO session_keys SELECT ?,id FROM passkeys WHERE owner=? AND name='Backup'", [
    digest(token),
    id,
  ]);
  return { id, cookie: `__Host-fleet=${token}` };
}

function renewalOwner() {
  trial.store.db.run("INSERT INTO grants(ref,thumbprint,expires,consumed) VALUES(?,?,?,1)", [
    ref,
    randomId(),
    Date.now() + minute,
  ]);
  return owner(trial.store);
}

test("only exclusive storage, a local Gate and a disposable address can be used", () => {
  // Arrange
  const path = join(directory, "unused");
  const valid = { directory: path, recipient, renewalOrigin: gate.server.url.origin };
  // Act and assert
  expect(() => launch("first")).toThrow();
  expect(() => startTrial({ ...valid, recipient: "person@example.com" })).toThrow();
  expect(() => startTrial({ ...valid, renewalOrigin: "https://gate.example.invalid" })).toThrow();
  expect(() => startTrial({ ...valid, renewalOrigin: "http://127.0.0.1:0" })).toThrow();
  expect(statSync(join(directory, "first")).mode & 0o777).toBe(0o700);
  expect(statSync(trial.store.settings.dbPath).mode & 0o777).toBe(0o600);
  expect(trial.server.hostname).toBe("127.0.0.1");
  expect(trial.store.settings.origin).toBe(trialOrigin);
});

test("a trial cannot use the cookies or credentials of another trial or the paired service", async () => {
  // Arrange a simulated paired owner at the same origin.
  const peer = launch("other");
  const pilotKey = randomId();
  const pilot = start(
    { origin: trialOrigin, dbPath: ":memory:", grantSecret: pilotKey, now: Date.now },
    "127.0.0.1",
    0,
  );
  try {
    const pilotAccount = owner(pilot.store, "existing@example.invalid");
    pilot.store.db.run("INSERT INTO devices(id,owner,public_key,label,paired) VALUES(?,?,?,?,?)", [
      randomId(),
      pilotAccount.id,
      randomId(),
      "Fixture",
      Date.now(),
    ]);
    const first = renewalOwner();
    const second = owner(peer.store);
    trial.enableRenewal();
    const grant = { actionReference: ref, claimantKeyThumbprint: randomId() };
    const snapshot = pilot.store.db.serialize();
    // Act and assert
    for (const target of [pilot, peer]) {
      expect((await post(target, "internal/grants", grant, trial.signupSecret)).status).toBe(401);
      expect((await post(target, "internal/renewals", {}, trial.renewalSecret)).ok).toBe(false);
      expect(
        (await fetch(new URL("/api/fleet", target.server.url), { headers: { Cookie: first.cookie } }))
          .status,
      ).toBe(401);
    }
    for (const cookie of [pilotAccount.cookie, second.cookie]) {
      expect(
        (await post(trial, "renewals", { claimantKey: signature().publicKey }, "", cookie)).status,
      ).toBe(401);
    }
    for (const key of [pilotKey, peer.signupSecret, trial.renewalSecret]) {
      expect((await post(trial, "internal/grants", grant, key)).status).toBe(401);
    }
    expect(pilot.store.db.serialize().equals(snapshot)).toBe(true);
    expect(gate.requests).toHaveLength(0);
  } finally {
    peer.close();
    pilot.close();
  }
});

test("one signed signup admits one recipient and one local message before consuming the grant", async () => {
  // Arrange
  const pair = signature();
  const grant = { actionReference: ref, claimantKeyThumbprint: pair.claimantKeyThumbprint };
  const send = (body: Body) => post(trial, "internal/grants", body, trial.signupSecret);
  expect(() => trial.verificationCode()).toThrow();
  expect((await post(trial, "passkey/begin", {})).status).toBe(403);
  // Act
  const result = await Promise.all([send(grant), send(grant)]);
  const conflicting = await send({ ...grant, actionReference: `action_${"b".repeat(32)}` });
  const challenge = await post(trial, "signup/challenge", grant);
  const { message, nonce } = (await challenge.json()) as { message: string; nonce: string };
  const proof = await post(trial, "signup/unlock", {
    ...grant,
    nonce,
    signature: pair.sign(message),
    publicKey: pair.publicKey,
  });
  const cookie = proof.headers.get("set-cookie")?.split(";")[0];
  const email = (email: string) => post(trial, "signup/email", { email }, "", cookie);
  // Assert
  expect(result.map((r) => r.status)).toEqual([200, 200]);
  expect(conflicting.status).toBe(409);
  expect(message).toContain(trialOrigin);
  expect(cookie?.startsWith("__Host-fleet=")).toBe(true);
  expect((await email("other@journey.invalid")).status).toBe(403);
  expect((await email(recipient)).status).toBe(200);
  expect((await email(recipient)).status).toBe(200);
  expect(trial.store.db.query("SELECT recipient,attempts FROM outbox").all()).toEqual([
    { recipient, attempts: 0 },
  ]);
  const code = trial.verificationCode();
  expect((await post(trial, "signup/verify", { code }, "", cookie)).ok).toBe(true);
  expect(() => trial.verificationCode()).toThrow();
  expect(() => trial.enableRenewal()).toThrow();
  expect((await send(grant)).ok).toBe(true);
  expect((await post(trial, "signup/challenge", grant)).status).toBe(403);
});

test("even an authenticated trial owner cannot pair or open a relay", async () => {
  // Arrange
  const { cookie } = renewalOwner();
  // Act and assert
  for (const path of [
    "pair/challenge",
    "pair",
    "revoke",
    "history",
    "account/close",
    "security/remove",
  ]) {
    expect((await post(trial, path, {}, "", cookie)).status).toBe(403);
  }
  const relay = await fetch(new URL("/api/relay", trial.server.url), {
    headers: {
      Cookie: cookie,
      Connection: "Upgrade",
      Upgrade: "websocket",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
      "Sec-WebSocket-Version": "13",
    },
  });
  expect(relay.status).toBe(403);
  expect(trial.store.db.query("SELECT * FROM devices").all()).toHaveLength(0);
  const options = (await (await post(trial, "passkey/begin", {})).json()) as {
    allowCredentials: { id: string }[];
  };
  expect(options.allowCredentials.map((k) => k.id).sort()).toEqual(
    trial.store.db
      .query<{ credential: string }, []>("SELECT credential FROM passkeys ORDER BY credential")
      .all()
      .map((row) => row.credential),
  );
});

test("one reservation, drain, callback replay and close leave exactly one durable credit", async () => {
  // Arrange
  const { cookie } = renewalOwner();
  const pair = signature();
  const issue = () => post(trial, "renewals", { claimantKey: pair.publicKey }, "", cookie);
  expect((await issue()).status).toBe(503);
  trial.enableRenewal();
  expect(() => trial.enableRenewal()).toThrow();
  // Act
  const contenders = await Promise.all([issue(), issue()]);
  const intent = contenders.find((r) => r.ok);
  if (!intent) throw new Error("No eligible renewal");
  const { action_reference } = (await intent.json()) as { action_reference: string };
  trial.stopStarts();
  const receipt = {
    actionReference: action_reference,
    claimantKeyThumbprint: pair.claimantKeyThumbprint,
    redemptionId: `redemption_${"c".repeat(32)}`,
    acceptedAtUnixSeconds: Math.floor(Date.now() / 1000),
    policyId: "subscription_renewal_v1",
    environment: "regtest",
  };
  // Assert
  expect(contenders.map((r) => r.status).sort()).toEqual([201, 503]);
  expect(gate.requests).toHaveLength(1);
  expect((await issue()).status).toBe(503);
  expect((await post(trial, "internal/renewals", receipt, trial.signupSecret)).status).toBe(401);
  expect((await post(trial, "renewals/status", {}, "", cookie)).ok).toBe(true);
  for (let i = 0; i < 2; i++)
    expect((await post(trial, "internal/renewals", receipt, trial.renewalSecret)).ok).toBe(true);
  const path = trial.store.settings.dbPath;
  trial.close();
  expect(() => trial.enableRenewal()).toThrow();
  await expect(issue()).rejects.toThrow();
  const db = new Database(path, { readonly: true });
  try {
    expect(db.query("SELECT count(*) n FROM renewal_receipts").get()).toEqual({ n: 1 });
  } finally {
    db.close();
  }
});

test("draining during signup cannot release another grant or open renewals", async () => {
  // Arrange
  const grant = { actionReference: ref, claimantKeyThumbprint: randomId() };
  expect(trial.phase()).toBe("signup");
  // Act
  trial.stopStarts();
  const delivery = await post(trial, "internal/grants", grant, trial.signupSecret);
  // Assert
  expect(trial.phase()).toBe("drain");
  expect(delivery.status).toBe(409);
  expect(() => trial.enableRenewal()).toThrow();
  expect(trial.store.db.query("SELECT ref FROM grants").all()).toHaveLength(0);
});

test("an unusable challenge cannot reopen the trial for a second reservation", async () => {
  // Arrange
  const { cookie } = renewalOwner();
  trial.enableRenewal();
  gate.state.changes.action_policy = "wrong-action";
  const issue = () => post(trial, "renewals", { claimantKey: signature().publicKey }, "", cookie);
  // Act
  const invalid = await issue();
  const replay = await issue();
  // Assert
  expect(trial.phase()).toBe("renewal");
  expect([invalid.status, replay.status]).toEqual([502, 503]);
  expect(gate.requests).toHaveLength(1);
  expect(trial.store.db.query("SELECT state FROM renewal_intents").all()).toEqual([
    { state: "reserving" },
  ]);
  expect(trial.store.db.query("SELECT ref FROM renewal_receipts").all()).toHaveLength(0);
});

test("a valid receipt from another trial is rejected with either trial's secret", async () => {
  // Arrange
  const peer = launch("other");
  try {
    const account = renewalOwner();
    owner(peer.store);
    peer.store.db.run("INSERT INTO grants(ref,thumbprint,expires,consumed) VALUES(?,?,?,1)", [
      ref,
      randomId(),
      Date.now() + minute,
    ]);
    trial.enableRenewal();
    peer.enableRenewal();
    const key = signature();
    const result = await post(trial, "renewals", { claimantKey: key.publicKey }, "", account.cookie);
    const { action_reference } = (await result.json()) as { action_reference: string };
    const receipt = {
      actionReference: action_reference,
      claimantKeyThumbprint: key.claimantKeyThumbprint,
      redemptionId: `redemption_${"d".repeat(32)}`,
      policyId: "subscription_renewal_v1",
      environment: "regtest",
      acceptedAtUnixSeconds: Math.floor(Date.now() / 1000),
    };
    // Act
    const wrongKey = await post(peer, "internal/renewals", receipt, trial.renewalSecret);
    const wrongReference = await post(peer, "internal/renewals", receipt, peer.renewalSecret);
    const valid = await post(trial, "internal/renewals", receipt, trial.renewalSecret);
    // Assert
    expect([wrongKey.status, wrongReference.status, valid.status]).toEqual([401, 409, 200]);
    expect(peer.store.db.query("SELECT ref FROM renewal_receipts").all()).toHaveLength(0);
  } finally {
    peer.close();
  }
});

test("Gate can confirm issued terms without reopening the trial for another start", async () => {
  // Arrange
  const { id, cookie } = renewalOwner();
  trial.enableRenewal();
  const issue = () => post(trial, "renewals", { claimantKey: signature().publicKey }, "", cookie);
  // Act
  const issued = await issue();
  const current = subscription(trial.store, id);
  const duplicate = await issue();
  trial.stopStarts();
  // Assert
  expect(issued.status).toBe(201);
  expect(current.enabled).toBe(true);
  expect(current.pending?.actionReference).toBe((await issued.json()).action_reference);
  expect(duplicate.status).toBe(503);
  expect(subscription(trial.store, id).enabled).toBe(false);
});
