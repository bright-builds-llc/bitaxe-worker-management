import { term } from "./terms";
import { type Store, minute } from "./store";

export interface Letter {
  id: string;
  recipient: string;
  subject: string;
  body: string;
  attempts: number;
}
export function queue(
  store: Store,
  id: string,
  recipient: string,
  subject: string,
  body: string,
  expires: number,
  maybeDevice?: string,
) {
  store.db.run(
    "INSERT INTO outbox (id,recipient,subject,body,expires,next,device) VALUES(?,?,?,?,?,?,?)",
    [id, recipient, subject, body, expires, store.now(), maybeDevice ?? null],
  );
}
export function provider(endpoint: string, token: string, from: string) {
  if (new URL(endpoint).protocol !== "https:" || !token || !from)
    throw new Error("Incomplete HTTPS mail provider settings");
  return async (mail: Letter) => {
    const response = await fetch(endpoint, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(8000),
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "Idempotency-Key": mail.id,
      },
      body: JSON.stringify({ from, to: [mail.recipient], subject: mail.subject, text: mail.body }),
    });
    if (!response.ok) throw new Error("Delivery unavailable");
  };
}
/** A short claim survives crashes. Provider idempotency keys survive ambiguous replies. */
export async function deliver(store: Store, send: (letter: Letter) => Promise<void>, attempts = 5) {
  const { db, now } = store;
  const letter = db
    .query<Letter, [number, number, number, number]>(
      "UPDATE outbox SET attempts=attempts+1,next=? WHERE id=(SELECT id FROM outbox WHERE next<=? AND expires>? AND attempts<? ORDER BY next LIMIT 1) RETURNING *",
    )
    .get(now() + minute, now(), now(), attempts);
  if (!letter) return;
  if (!canDeliver(store, letter.id)) {
    db.run("DELETE FROM outbox WHERE id=?", [letter.id]);
    return;
  }
  db.run("UPDATE outbox SET next=? WHERE id=?", [now() + minute * letter.attempts, letter.id]);
  try {
    await send(letter);
    db.run("DELETE FROM outbox WHERE id=?", [letter.id]);
  } catch {
    console.error(
      attempts === 1
        ? "Mail delivery uncertain. Reconcile with SES before retry."
        : "Mail delivery uncertain. Retry uses the same idempotency key.",
    );
  }
}

function canDeliver(store: Store, id: string) {
  const maybeMiner = store.db
    .query<{ owner: string }, [string]>(
      "SELECT owner FROM devices JOIN outbox ON devices.id=outbox.device WHERE outbox.id=?",
    )
    .get(id);
  if (maybeMiner) return !term(store, maybeMiner.owner).paused;
  const maybeNotice = store.db
    .query<{ kind: string }, [string]>("SELECT kind FROM service_notices WHERE id=?")
    .get(id);
  return !maybeNotice || maybeNotice.kind === "receipt" || !!store.settings.maybeEnforceSubscriptions;
}
