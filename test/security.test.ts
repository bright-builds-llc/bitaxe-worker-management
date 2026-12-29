import { afterEach, beforeEach, expect, test } from "bun:test";
import { testServer } from "./helpers";
import { day, digest, minute, randomId } from "../src/store";
import { keyName } from "../src/security";

let t: ReturnType<typeof testServer>;
let owner: ReturnType<typeof t.owner>;
const email = "owner@example.invalid";
const add = { enroll: true, add: true, name: "Backup" };
beforeEach(() => {
  t = testServer();
  owner = t.owner(email);
});
afterEach(() => t.close());

function addBackup() {
  const id = randomId();
  t.store.db.run(
    "INSERT INTO passkeys(id,owner,credential,public_key,counter,name) VALUES(?,?,?,?,0,'Backup')",
    [id, owner.id, randomId(), randomId()],
  );
  return id;
}

function otherSession(key: string) {
  const token = randomId();
  t.store.db.run("INSERT INTO sessions(digest,account,expires,fresh_until) VALUES(?,?,?,?)", [
    digest(token),
    owner.id,
    t.store.now() + day,
    t.store.now() + 5 * minute,
  ]);
  t.store.db.run("INSERT INTO session_keys VALUES(?,?)", [digest(token), key]);
  return `fleet=${token}`;
}

test("passkey listing exposes only display information and the owning user's sessions", async () => {
  // Arrange
  const other = t.owner("other@example.invalid");
  const second = addBackup();
  otherSession(second);
  // Act
  const response = await t.api("security", null, owner.cookie);
  const data = (await response.json()) as {
    keys: Record<string, unknown>[];
    sessions: Record<string, unknown>[];
  };
  // Assert
  expect(data.keys.map((k) => k.name).sort()).toEqual(["Backup", "Original passkey"]);
  expect(Object.keys(data.keys[0]).sort()).toEqual(["created", "id", "lastUsed", "name"]);
  expect(data.sessions.map((s) => s.current)).toEqual([1, 0]);
  expect(Object.keys(data.sessions[0]).sort()).toEqual(["current", "expires", "name", "passkey"]);
  expect(JSON.stringify(data)).not.toContain(other.keyId);
});

test("an email-only session cannot add a backup to an existing account", async () => {
  // Arrange
  const signup = await t.unlocked();
  await t.api("signup/email", { email }, signup.cookie);
  const code = t.store.db
    .query<{ body: string }, []>("SELECT body FROM outbox")
    .get()
    ?.body.match(/[0-9]{8}/)?.[0];
  const res = await t.api("signup/verify", { code }, signup.cookie);
  const cookie = res.headers.get("set-cookie")?.split(";")[0];
  // Act
  const backup = await t.api("passkey/begin", add, cookie);
  const original = await t.api("passkey/begin", { enroll: true }, cookie);
  // Assert
  expect(res.status).toBe(200);
  expect([backup.status, original.status]).toEqual([401, 401]);
  expect(t.store.db.query("SELECT id FROM passkeys").all()).toEqual([{ id: owner.keyId }]);
});

test("both ends of backup registration require fresh verification", async () => {
  // Arrange
  const begin = await t.api("passkey/begin", add, owner.cookie);
  const options = (await begin.json()) as { challenge: string; excludeCredentials: unknown[] };
  t.advance(minute);
  t.store.db.run("UPDATE sessions SET fresh_until=?", [t.store.now()]);
  // Act
  const again = await t.api("passkey/begin", add, owner.cookie);
  const finish = await t.api(
    "passkey/finish",
    { ...add, challenge: options.challenge, name: "Backup" },
    owner.cookie,
  );
  // Assert
  expect(options.excludeCredentials).toHaveLength(1);
  expect([again.status, finish.status]).toEqual([403, 403]);
});

test("backup challenges stay bound to one session and are consumed even on failed verification", async () => {
  // Arrange
  const unrelated = t.owner("other@example.invalid");
  const { challenge } = (await (await t.api("passkey/begin", add, owner.cookie)).json()) as {
    challenge: string;
  };
  const body = { ...add, challenge, name: "Backup", response: {} };
  // Act
  const mismatch = await t.api("passkey/finish", body, unrelated.cookie);
  const invalid = await t.api("passkey/finish", body, owner.cookie);
  const retry = await t.api("passkey/finish", body, owner.cookie);
  // Assert
  expect([mismatch.status, invalid.status, retry.status]).toEqual([403, 403, 403]);
  expect(await invalid.text()).toContain("registration failed");
  expect(await retry.text()).toContain("Challenge unavailable");
});

test("stale sessions can inspect access but cannot remove keys or sign out others", async () => {
  // Arrange
  const id = addBackup();
  const other = otherSession(id);
  t.store.db.run("UPDATE sessions SET fresh_until=?", [t.store.now()]);
  // Act
  const keys = await t.api("security", null, owner.cookie);
  const drop = await t.api("security/remove", { id }, owner.cookie);
  const revoke = await t.api("security/revoke-others", {}, owner.cookie);
  // Assert
  expect([keys.status, drop.status, revoke.status]).toEqual([200, 403, 403]);
  expect((await t.api("fleet", null, other)).ok).toBe(true);
});

test("an owner cannot delete the last or currently verifying passkey", async () => {
  const remove = () => t.api("security/remove", { id: owner.keyId }, owner.cookie);
  expect((await remove()).status).toBe(409);
  addBackup();
  expect((await remove()).status).toBe(409);
});

test("removing a key terminates all its sessions and preserves other identities", async () => {
  // Arrange
  const other = t.owner("other@example.invalid");
  const key = addBackup();
  const affected = [otherSession(key), otherSession(key)];
  const intact = [owner.cookie, otherSession(owner.keyId), other.cookie];
  // Act
  const wrong = await t.api("security/remove", { id: other.keyId }, owner.cookie);
  const removed = await t.api("security/remove", { id: key }, owner.cookie);
  // Assert
  expect([wrong.status, removed.status]).toEqual([404, 200]);
  for (const cookie of affected)
    expect((await t.api("history", { enabled: false }, cookie)).status).toBe(401);
  for (const cookie of intact) expect((await t.api("fleet", null, cookie)).status).toBe(200);
  expect(t.store.db.query("SELECT id,owner FROM removed_keys").all()).toEqual([
    { id: key, owner: owner.id },
  ]);
});

test("ending other sessions is owner-scoped and keeps the calling session", async () => {
  const other = t.owner("other@example.invalid");
  const affected = otherSession(owner.keyId);
  const result = await t.api("security/revoke-others", { owner: other.id }, owner.cookie);
  expect(result.status).toBe(200);
  expect((await t.api("security", null, affected)).status).toBe(401);
  for (const cookie of [other.cookie, owner.cookie])
    expect((await t.api("security", null, cookie)).status).toBe(200);
});

test("unbound or mismatched legacy sessions cannot write after key migration", async () => {
  const other = t.owner("other@example.invalid");
  const wrong = otherSession(other.keyId);
  t.store.db.run("DELETE FROM session_keys WHERE passkey=?", [owner.keyId]);
  for (const token of [wrong, owner.cookie])
    expect((await t.api("history", { enabled: false }, token)).status).toBe(401);
});

test("backup names are bounded and cannot contain hidden line breaks", () => {
  expect(keyName("Travel key  ")).toBe("Travel key");
  for (const value of ["", "Name\nnext", " ".repeat(3), "X".repeat(41)])
    expect(() => keyName(value)).toThrow();
});

test("an existing key name is refused before invoking an authenticator", async () => {
  const duplicate = { ...add, name: "ORIGINAL PASSKEY " };
  const response = await t.api("passkey/begin", duplicate, owner.cookie);
  expect(response.status).toBe(409);
  expect(t.store.db.query("SELECT nonce FROM challenges").all()).toEqual([]);
});
