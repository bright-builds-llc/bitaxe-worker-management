import { queue } from "./mail";
import { type Store, day, randomId, requireValue } from "./store";
import { policy } from "./terms";

export type NoticeKind = "week" | "day" | "grace" | "lapse" | "receipt";
const utc = (ms: number) => new Date(ms).toUTCString();

// A process that missed multiple deadlines only delivers a current notice.
export function maybeDue(expires: number, now: number, grace: number = policy.grace) {
  const graceUntil = expires + grace;
  const events = [
    {
      kind: "week",
      at: expires - 7 * day,
      message: `Fleet access expires within seven days on ${utc(expires)}.`,
    },
    {
      kind: "day",
      at: expires - day,
      message: `Fleet access expires within 24 hours on ${utc(expires)}.`,
    },
    {
      kind: "grace",
      at: expires,
      message: `Grace period started. Renew by ${utc(graceUntil)} to keep monitoring active.`,
    },
    {
      kind: "lapse",
      at: graceUntil,
      message: "Monitoring and device alerts are paused. Renew to resume all paired miners.",
    },
  ] as const;
  return events.find((event) => now >= event.at && now < event.at + day);
}

function notify(
  store: Store,
  owner: string,
  expires: number,
  kind: NoticeKind,
  message: string,
  until: number,
) {
  const { db, now } = store;
  const id = randomId();
  const { changes } = db.run(
    `INSERT INTO service_notices(id,owner,term,kind,at,message)
    VALUES(?,?,?,?,?,?) ON CONFLICT(owner,term,kind) DO NOTHING`,
    [id, owner, expires, kind, now(), message],
  );
  if (!changes) return;
  const maybeAccount = db
    .query<{ email: string }, [string]>("SELECT email FROM accounts WHERE id=?")
    .get(owner);
  requireValue(maybeAccount);
  queue(store, id, maybeAccount.email, "Bitaxe Fleet • Account access", message, until);
}

export function checkNotices(store: Store) {
  if (!store.settings.maybeEnforceSubscriptions) return;
  const { db, now } = store;
  db.transaction(() => {
    const candidates = db
      .query<{ owner: string; expires: number; grace: number }, [number, number, number, number]>(
        "SELECT owner,expires,coalesce(grace,?) AS grace FROM subscriptions WHERE owner NOT IN (SELECT owner FROM closed_accounts) AND expires+coalesce(grace,?)>=? AND expires<=?",
      )
      .all(policy.grace, policy.grace, now() - day, now() + 7 * day);
    for (const { owner, expires, grace } of candidates) {
      const maybeEvent = maybeDue(expires, now(), grace);
      if (maybeEvent)
        notify(store, owner, expires, maybeEvent.kind, maybeEvent.message, maybeEvent.at + day);
    }
  }).immediate();
}

// Called in the receipt transaction. An old reminder should never imply that work must be repeated.
export function receiptNotice(store: Store, owner: string, expires: number) {
  const { db } = store;
  db.run(
    "DELETE FROM outbox WHERE id IN (SELECT id FROM service_notices WHERE owner=? AND kind!='receipt')",
    [owner],
  );
  db.run("DELETE FROM service_notices WHERE owner=? AND kind!='receipt'", [owner]);
  notify(
    store,
    owner,
    expires,
    "receipt",
    `One renewal added 30 days for your whole fleet. New expiry is ${utc(expires)}.`,
    store.now() + day,
  );
}
