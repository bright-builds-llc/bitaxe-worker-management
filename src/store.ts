import type { TrialPolicy } from "./trial-policy";
import { Database } from "bun:sqlite";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";

export const minute = 60_000,
  hour = 60 * minute,
  day = 24 * hour;
export const trialDuration = 30 * day;
export const randomId = () => randomBytes(32).toString("base64url");
export const digest = (s: string) => createHash("sha256").update(s).digest("base64url");
export const equal = (a: string, b: string) =>
  timingSafeEqual(Buffer.from(digest(a)), Buffer.from(digest(b)));
export class RequestError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}
export function requireValue(value: unknown, message = "Invalid request", status = 400): asserts value {
  if (!value) throw new RequestError(status, message);
}
export function object(value: unknown): Record<string, unknown> {
  requireValue(value && typeof value === "object" && !Array.isArray(value));
  return value as Record<string, unknown>;
}
export function field(value: unknown, pattern: RegExp) {
  requireValue(typeof value === "string" && pattern.test(value));
  return value;
}
export const keyPattern = /^[A-Za-z0-9_-]{43}$/;
export interface Settings {
  origin: string;
  dbPath: string;
  grantSecret: string;
  maybeRecipient?: string;
  maybeTrial?: TrialPolicy;
  maybeRenewalOrigin?: string;
  maybeRenewalAudience?: string;
  maybeStopRenewals?: boolean;
  maybeEnforceSubscriptions?: boolean;
  now: () => number;
}
export function openStore(settings: Settings) {
  const db = new Database(settings.dbPath, { create: true, strict: true });
  db.exec(readFileSync(new URL("schema.sql", import.meta.url), "utf8"));
  const { now } = settings;
  // Move legacy credentials once and expire sessions whose authenticator cannot be identified.
  db.transaction(() => {
    const legacy = db
      .query<{ id: string }, []>(
        "SELECT id FROM accounts WHERE credential IS NOT NULL AND public_key IS NOT NULL",
      )
      .all();
    for (const { id } of legacy) {
      db.run(
        `INSERT INTO passkeys(id,owner,credential,public_key,counter,name)
        SELECT ?,id,credential,public_key,coalesce(counter,0),'Original passkey' FROM accounts WHERE id=?`,
        [randomId(), id],
      );
      db.run("UPDATE accounts SET credential=id,public_key=NULL,counter=NULL WHERE id=?", [id]);
      db.run("DELETE FROM sessions WHERE account=?", [id]);
    }
    db.run(
      `INSERT INTO subscriptions(owner,expires)
      SELECT id,? FROM accounts WHERE credential IS NOT NULL AND id NOT IN (SELECT owner FROM closed_accounts)
      ON CONFLICT(owner) DO NOTHING`,
      [now() + trialDuration],
    );
  }).immediate();
  function challenge(purpose: string, binding: string) {
    const nonce = randomId();
    db.run("INSERT INTO challenges VALUES(?,?,?,?)", [nonce, purpose, binding, now() + 3 * minute]);
    return nonce;
  }
  function consume(value: unknown, purpose: string, binding: string) {
    const nonce = field(value, keyPattern);
    const { changes } = db.run(
      "DELETE FROM challenges WHERE nonce=? AND purpose=? AND binding=? AND expires>?",
      [nonce, purpose, binding, now()],
    );
    requireValue(changes === 1, "Challenge unavailable", 403);
    return nonce;
  }
  function prune() {
    db.run("DELETE FROM challenges WHERE expires<=?", [now()]);
    db.run("DELETE FROM sessions WHERE expires<=?", [now()]);
    db.run("DELETE FROM outbox WHERE expires<=?", [now()]);
    db.run("UPDATE grants SET email=NULL,code_digest=NULL WHERE expires<=? AND email IS NOT NULL", [
      now(),
    ]);
    db.run("DELETE FROM alerts WHERE at<?", [now() - 30 * day]);
    db.run("DELETE FROM service_notices WHERE at<?", [now() - 30 * day]);
    db.run("UPDATE devices SET latest=NULL WHERE latest IS NOT NULL AND seen<?", [now() - day]);
    db.run("DELETE FROM samples WHERE (period=? AND bucket<?) OR (period=? AND bucket<?)", [
      minute,
      now() - day,
      hour,
      now() - 30 * day,
    ]);
  }
  return { db, settings, now, challenge, consume, prune, host: new URL(settings.origin).hostname };
}
export type Store = ReturnType<typeof openStore>;
export interface Session {
  digest: string;
  account: string | null;
  signup: string | null;
  fresh_until: number;
}
