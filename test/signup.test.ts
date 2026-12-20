import { afterEach, beforeEach, test, expect } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deliver } from "../src/mail";
import { minute } from "../src/store";
import { testServer, ref, secret, signature } from "./helpers";

let t: ReturnType<typeof testServer>;
let temp: string;
beforeEach(() => {
  temp = mkdtempSync(join(tmpdir(), "signup-"));
  t = testServer(join(temp, "db"));
});
afterEach(() => {
  t.close();
  rmSync(temp, { recursive: true });
});
const pending = () =>
  t.store.db.query<{ body: string; recipient: string }, []>("SELECT * FROM outbox").all();

test("an unsigned callback and a direct signup cannot send email", async () => {
  // Arrange
  const recipient = { email: "sample@example.invalid" };
  // Act
  const forged = await t.api("internal/grants", {
    actionReference: ref,
    claimantKeyThumbprint: signature().claimantKeyThumbprint,
  });
  const direct = await t.api("signup/email", recipient);
  // Assert
  expect(forged.status).toBe(401);
  expect(direct.status).toBe(403);
  expect(pending()).toHaveLength(0);
});
test("a copied callback reference cannot unlock a signup for another key", async () => {
  // Arrange
  const { base } = await t.unlocked();
  const attacker = signature();
  const { nonce, message } = (await (await t.api("signup/challenge", base)).json()) as {
    nonce: string;
    message: string;
  };
  // Act
  const response = await t.api("signup/unlock", {
    ...base,
    publicKey: attacker.publicKey,
    nonce,
    signature: attacker.sign(message),
  });
  // Assert
  expect(response.status).toBe(403);
  expect(pending()).toHaveLength(0);
});
test("a valid claimant signature is single-use", async () => {
  // Arrange
  const { base, nonce, message, pair } = await t.unlocked();
  // Act
  const replay = await t.api("signup/unlock", {
    ...base,
    nonce,
    signature: pair.sign(message),
    publicKey: pair.publicKey,
  });
  // Assert
  expect(replay.status).toBe(403);
});
test("racing addresses and repeated callback produce one recipient", async () => {
  // Arrange
  const { cookie, base } = await t.unlocked();
  // Act
  const results = await Promise.all(
    ["a", "b"].map((letter) => t.api("signup/email", { email: `${letter}@example.invalid` }, cookie)),
  );
  const repeat = await t.api("internal/grants", base, "", `Bearer ${secret}`);
  const retry = await t.api("signup/email", { email: pending()[0].recipient }, cookie);
  // Assert
  expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
  expect(repeat.status).toBe(200);
  expect(retry.status).toBe(200);
  expect(pending()).toHaveLength(1);
  expect(t.store.db.query("SELECT * FROM accounts").all()).toHaveLength(0);
});
test("expiry remains final even after restart and authenticated redelivery", async () => {
  // Arrange
  const { base, cookie } = await t.unlocked();
  t.close();
  t = testServer(join(temp, "db"));
  t.advance(11 * minute);
  // Act
  const repeat = await t.api("internal/grants", base, "", `Bearer ${secret}`);
  const send = await t.api("signup/email", { email: "x@example.invalid" }, cookie);
  const challenge = await t.api("signup/challenge", base);
  // Assert
  expect(repeat.status).toBe(200);
  expect(send.status).toBe(403);
  expect(challenge.status).toBe(403);
  expect(pending()).toHaveLength(0);
});
test("a timed-out mail attempt retries under the original delivery key after restart", async () => {
  // Arrange
  const { cookie } = await t.unlocked();
  await t.api("signup/email", { email: "x@example.invalid" }, cookie);
  const keys: string[] = [];
  // Act
  await deliver(t.store, async (mail) => {
    keys.push(mail.id);
    throw new Error("timeout");
  });
  t.close();
  t = testServer(join(temp, "db"));
  t.advance(2 * minute);
  await deliver(t.store, async (mail) => {
    keys.push(mail.id);
  });
  // Assert
  expect(keys).toEqual([ref, ref]);
  expect(pending()).toHaveLength(0);
});
test("email verification alone cannot read a fleet or authorize a pairing", async () => {
  // Arrange
  const { cookie } = await t.unlocked();
  await t.api("signup/email", { email: "x@example.invalid" }, cookie);
  const code = pending()[0].body.match(/\d{8}/)?.[0];
  // Act
  const verified = await t.api("signup/verify", { code }, cookie);
  const enrollment = verified.headers.get("set-cookie")?.split(";")[0];
  // Assert
  expect(verified.status).toBe(200);
  expect((await t.api("fleet", null, enrollment)).status).toBe(401);
  expect((await t.api("pair/challenge", {}, enrollment)).status).toBe(401);
  expect((await t.api("signup/verify", { code }, cookie)).status).toBe(403);
  expect(t.store.db.query("SELECT * FROM accounts").all()).toHaveLength(1);
});
