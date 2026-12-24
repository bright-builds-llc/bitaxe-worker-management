import { expect, test } from "bun:test";
import { testServer } from "./helpers";
import { day } from "../src/store";
import { checkNotices, maybeDue } from "../src/notices";
import { extend, grantTrial, statusAt } from "../src/terms";
import { subscription } from "../src/subscription";
import { fleet } from "../src/fleet";

const expires = Date.UTC(2027, 3, 30, 12);
test.each([
  [-1, "active"],
  [0, "grace"],
  [7 * day - 1, "grace"],
  [7 * day, "lapsed"],
] as const)("half-open service boundary at offset %d", (offset, expected) => {
  expect(statusAt(expires, expires + offset)).toBe(expected);
});
test.each([
  [-5, Date.UTC(2027, 4, 30, 12)],
  [0, Date.UTC(2027, 4, 30, 12)],
  [3, Date.UTC(2027, 5, 2, 12)],
  [10, Date.UTC(2027, 5, 9, 12)],
] as const)("renewal at day offset %d preserves unused access", (days, expected) => {
  expect(extend(expires, expires + days * day, 30 * day)).toEqual(expected);
});
test.each([
  [-7, "week"],
  [-1, "day"],
  [0, "grace"],
  [7, "lapse"],
] as const)("a single current notice at day offset %d", (offset, kind) => {
  const at = expires + offset * day;
  expect(maybeDue(expires, at)?.kind).toEqual(kind);
  expect(maybeDue(expires, at + day - 1)?.kind).toEqual(kind);
});
test("an expired or migrated account receives no backlog", () => {
  expect(maybeDue(expires, expires + 8 * day)).toBeUndefined();
  expect(maybeDue(expires, expires - 4 * day)).toBeUndefined();
});
test("repeating enrollment never resets the trial", () => {
  const t = testServer();
  try {
    // Arrange
    const owner = t.owner("trial@example.invalid");
    const end = t.store.now() + 30 * day;
    // Act
    t.advance(29 * day);
    grantTrial(t.store, owner.id);
    // Assert
    expect(subscription(t.store, owner.id).expiresAt).toBe(end);
  } finally {
    t.close();
  }
});
test("each service notice has one outbox row and one markable notification per term", async () => {
  const t = testServer();
  try {
    // Arrange
    t.store.settings.maybeEnforceSubscriptions = true;
    const owner = t.owner("notices@example.invalid");
    // Act
    for (const days of [23, 6, 1, 7]) {
      t.advance(days * day);
      checkNotices(t.store);
      checkNotices(t.store);
    }
    const before = fleet(t.store, owner.id, false);
    await t.api("alerts/seen", {}, owner.cookie);
    // Assert
    expect(before.alerts).toHaveLength(4);
    expect(t.store.db.query("SELECT * FROM outbox").all()).toHaveLength(4);
    expect(fleet(t.store, owner.id, false).alerts.every((n) => n.seen)).toBe(true);
  } finally {
    t.close();
  }
});
