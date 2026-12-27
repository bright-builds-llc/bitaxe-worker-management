import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testServer, signature } from "./helpers";
import { issue, gateFixture, callback } from "./renewal-helper";
import { day, minute } from "../src/store";
import { fleet } from "../src/fleet";
import { checkNotices } from "../src/notices";
import { deliver, type Letter } from "../src/mail";

const startAt = Date.UTC(2027, 0, 1, 12);
let directory: string;
let t: ReturnType<typeof testServer>;
let owner: ReturnType<typeof t.owner>;
let gate: ReturnType<typeof gateFixture>;
const mailbox: Letter[] = [];
const sink = async (letter: Letter) => {
  mailbox.push(letter);
};

function open(at: number) {
  t = testServer(join(directory, "service.sqlite"), { startAt: at, enforce: true });
  gate.attach(t);
}

function restart(after = 0) {
  const now = t.store.now();
  t.close();
  open(now + after);
}

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "fleet-lifecycle-"));
  gate = gateFixture();
  mailbox.length = 0;
  open(startAt);
  owner = t.owner("owner@example.invalid");
});

afterEach(() => {
  t.close();
  gate.close();
  rmSync(directory, { recursive: true });
});

test("restarting on each service boundary queues one matching in-app and email notice", async () => {
  // Arrange
  const timeline = [
    [23, "week", "active"],
    [29, "day", "active"],
    [30, "grace", "grace"],
    [37, "lapse", "lapsed"],
  ] as const;

  // Act and assert each boundary before advancing to the next one.
  for (const [days, kind, status] of timeline) {
    t.advance(startAt + days * day - t.store.now() - 1);
    checkNotices(t.store);
    const previous = fleet(t.store, owner.id, false);
    expect(previous.alerts).toHaveLength(mailbox.length);
    restart(1);
    restart();
    checkNotices(t.store);
    await deliver(t.store, sink);
    await deliver(t.store, sink);
    const current = fleet(t.store, owner.id, false);
    expect(current.subscription.status).toBe(status);
    expect(current.alerts).toHaveLength(previous.alerts.length + 1);
    expect(mailbox).toHaveLength(current.alerts.length);
    expect(mailbox.at(-1)).toMatchObject({
      id: current.alerts[0].id,
      body: current.alerts[0].message,
      recipient: "owner@example.invalid",
    });
    expect(
      t.store.db.query("SELECT kind FROM service_notices WHERE id=?").get(current.alerts[0].id),
    ).toEqual({ kind });
  }
});

test("a prolonged outage skips missed reminders and stale sends, then accepts a new lapsed renewal", async () => {
  // Arrange
  restart(23 * day);
  const first = fleet(t.store, owner.id, false).alerts[0];
  const attempted: string[] = [];
  await deliver(t.store, async (letter) => {
    attempted.push(letter.id);
    throw new Error("test timeout");
  });

  // Act
  restart(14 * day);
  await deliver(t.store, sink);
  const paused = fleet(t.store, owner.id, false);
  const accepted = await issue(t, owner.cookie);
  restart(minute);
  const outcomes = await Promise.all([callback(t, accepted), callback(t, accepted)]);
  restart();
  await deliver(t.store, sink);
  const resumed = fleet(t.store, owner.id, false);

  // Assert
  expect(attempted).toEqual([first.id]);
  expect(paused.subscription.paused).toBe(true);
  expect(paused.alerts.map((row) => row.message)).toEqual([
    expect.stringContaining("paused"),
    first.message,
  ]);
  expect(outcomes.map((r) => r.status)).toEqual([200, 200]);
  expect(resumed.subscription.expiresAt).toBe(startAt + 67 * day);
  expect(resumed.subscription.receipts).toHaveLength(1);
  expect(resumed.alerts).toHaveLength(1);
  expect(mailbox.map((row) => row.body)).toEqual([paused.alerts[0].message, resumed.alerts[0].message]);
});

test("a status check racing callback retries recovers only the original owner after lapse", async () => {
  // Arrange
  t.advance(37 * day);
  const other = t.owner("other@example.invalid");
  const accepted = await issue(t, owner.cookie);
  gate.state.outcome = { state: "consumed", ...accepted };
  restart(18 * minute);
  const denied = await t.api("renewals", { claimantKey: signature().publicKey }, owner.cookie);

  // Force both callbacks to arrive while management awaits the Gate status reply.
  const retries: Response[] = [];
  gate.state.maybeBeforeStatus = async () => {
    retries.push(...(await Promise.all([callback(t, accepted), callback(t, accepted)])));
  };

  // Act
  const unaffected = await t.api("renewals/status", {}, other.cookie);
  const reconciled = await t.api("renewals/status", {}, owner.cookie);
  restart();
  await deliver(t.store, sink);
  await deliver(t.store, sink);

  // Assert
  expect(denied.status).toBe(409);
  expect(gate.requests).toHaveLength(1);
  expect(retries.map((r) => r.status)).toEqual([200, 200]);
  expect([unaffected.status, reconciled.status]).toEqual([200, 200]);
  expect(await unaffected.text()).not.toContain(accepted.actionReference);
  expect(await reconciled.json()).toMatchObject({
    pending: null,
    receipts: [{ actionReference: accepted.actionReference }],
  });
  expect(fleet(t.store, owner.id, false).subscription).toMatchObject({
    status: "active",
    expiresAt: startAt + 67 * day,
    pending: null,
    receipts: [{ actionReference: accepted.actionReference, acceptedAt: startAt + 37 * day }],
  });
  expect(fleet(t.store, other.id, false).subscription.receipts).toHaveLength(0);
  expect(fleet(t.store, other.id, false).alerts).toHaveLength(0);
  expect(mailbox.map((m) => m.recipient)).toEqual(["owner@example.invalid"]);
});

test("receipt replay after automatic pruning and a second lapse grants no new time or notice", async () => {
  // Arrange
  const first = await issue(t, owner.cookie);
  expect((await callback(t, first)).ok).toBe(true);
  restart(68 * day);
  const lapsed = fleet(t.store, owner.id, false);
  // Act
  const replay = await callback(t, first);
  const after = fleet(t.store, owner.id, false);
  const fresh = await issue(t, owner.cookie);
  await callback(t, fresh);
  // Assert
  expect(lapsed.subscription.paused).toBe(true);
  expect(lapsed.alerts).toHaveLength(0);
  expect(replay.status).toBe(200);
  expect(after).toEqual(lapsed);
  expect(fleet(t.store, owner.id, false).subscription.receipts.map((r) => r.expiresAt)).toEqual([
    startAt + 98 * day,
    startAt + 60 * day,
  ]);
});
