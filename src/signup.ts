import { randomInt, createPublicKey, verify } from "node:crypto";
import {
  type Store,
  type Session,
  object,
  field,
  requireValue,
  digest,
  randomId,
  keyPattern,
  minute,
  hour,
  equal,
} from "./store";
import { queue } from "./mail";

const reference = /^action_[0-9a-f]{32}$/;
type Grant = {
  ref: string;
  thumbprint: string;
  expires: number;
  email: string | null;
  code_digest: string | null;
  attempts: number;
  consumed: number;
};

export function acceptGrant(store: Store, header: string, body: Record<string, unknown>) {
  requireValue(
    equal(header, `Bearer ${store.settings.maybeTrial?.signupSecret ?? store.settings.grantSecret}`),
    "Unauthorized",
    401,
  );
  const ref = field(body.actionReference, reference);
  const key = field(body.claimantKeyThumbprint, keyPattern);
  const { db, now } = store;
  const trial = store.settings.maybeTrial;
  if (trial) {
    const previous = db.query<{ ref: string }, []>("SELECT ref FROM grants LIMIT 1").get();
    requireValue(
      previous ? previous.ref === ref : trial.phase() === "signup",
      "Signup starts are closed",
      409,
    );
  }
  db.run("INSERT INTO grants(ref,thumbprint,expires) VALUES(?,?,?) ON CONFLICT(ref) DO NOTHING", [
    ref,
    key,
    now() + 10 * minute,
  ]);
  const row = db.query<Grant, [string]>("SELECT * FROM grants WHERE ref=?").get(ref);
  requireValue(row && row.thumbprint === key, "Conflicting outcome", 409);
  return { accepted: true };
}

function live(store: Store, ref: string) {
  const record = store.db
    .query<Grant, [string, number]>("SELECT * FROM grants WHERE ref=? AND consumed=0 AND expires>?")
    .get(ref, store.now());
  requireValue(record, "Signup unavailable or expired", 403);
  return record;
}

export function prepareSignup(store: Store, body: Record<string, unknown>) {
  const ref = field(body.actionReference, reference);
  live(store, ref);
  const nonce = store.challenge("signup", ref);
  return { nonce, message: signupMessage(store, ref, nonce) };
}
const signupMessage = (store: Store, ref: string, nonce: string) =>
  ["bitaxe-signup-v1", store.settings.origin, ref, nonce].join("\n");

export function unlock(store: Store, body: Record<string, unknown>) {
  const ref = field(body.actionReference, reference);
  const record = live(store, ref);
  const nonce = store.consume(body.nonce, "signup", ref);
  const jwk = object(body.publicKey);
  const key = { crv: "P-256", kty: "EC", x: field(jwk.x, keyPattern), y: field(jwk.y, keyPattern) };
  requireValue(
    jwk.crv === key.crv && jwk.kty === key.kty && digest(JSON.stringify(key)) === record.thumbprint,
    "Unexpected claimant",
    403,
  );
  const signature = field(body.signature, /^[A-Za-z0-9_-]{86}$/);
  const ok = verify(
    "sha256",
    Buffer.from(signupMessage(store, ref, nonce)),
    { key: createPublicKey({ key, format: "jwk" }), dsaEncoding: "ieee-p1363" },
    Buffer.from(signature, "base64url"),
  );
  requireValue(ok, "Invalid signature", 403);
  const token = randomId();
  store.db.run("INSERT INTO sessions (digest,signup,expires) VALUES(?,?,?)", [
    digest(token),
    ref,
    record.expires,
  ]);
  return { token, emailBound: !!record.email };
}

function signupRef(session: Session) {
  requireValue(session.signup, "Fresh work required", 403);
  return session.signup;
}

export function bindRecipient(store: Store, session: Session, body: Record<string, unknown>) {
  const ref = signupRef(session);
  const email = field(
    body.email,
    /^[a-zA-Z0-9_+.%\x2d]{1,64}@(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$/,
  ).toLowerCase();
  requireValue(email.length <= 254);
  requireValue(
    !store.settings.maybeRecipient || email === store.settings.maybeRecipient,
    "Staging is invitation-only",
    403,
  );
  const { db, now } = store;
  return db
    .transaction(() => {
      const grant = live(store, ref);
      if (grant.email) {
        requireValue(grant.email === email, "A different address needs fresh work", 409);
        return { queued: true };
      }
      const recent = db
        .query<{ n: number }, [string, number]>(
          "SELECT count(*) n FROM grants WHERE email=? AND expires>?",
        )
        .get(email, now());
      requireValue((recent?.n ?? 0) < 3, "Please try later", 429);
      const code = String(randomInt(10000000, 100000000));
      db.run("UPDATE grants SET email=?,code_digest=? WHERE ref=?", [
        email,
        digest(`${ref}:${code}`),
        ref,
      ]);
      queue(
        store,
        ref,
        email,
        "Verify your Bitaxe account",
        `Your code is ${code}. Return to the signup tab to verify it before your session expires.`,
        grant.expires,
      );
      return { queued: true };
    })
    .immediate();
}

export function verifyRecipient(store: Store, session: Session, body: Record<string, unknown>) {
  const ref = signupRef(session);
  const grant = live(store, ref);
  const { db, now } = store;
  requireValue(grant.email && grant.code_digest && grant.attempts < 5, "Verification unavailable", 403);
  const email = grant.email;
  db.run("UPDATE grants SET attempts=attempts+1 WHERE ref=?", [ref]);
  requireValue(
    equal(digest(`${ref}:${field(body.code, /^\d{8}$/)}`), grant.code_digest),
    "Incorrect code",
    403,
  );
  const token = randomId();
  db.transaction(() => {
    db.run("UPDATE grants SET consumed=1,code_digest=NULL WHERE ref=?", [ref]);
    db.run("DELETE FROM sessions WHERE signup=?", [ref]);
    db.run("DELETE FROM outbox WHERE id=?", [ref]);
    db.run("INSERT INTO accounts(id,email) VALUES(?,?) ON CONFLICT(email) DO NOTHING", [
      randomId(),
      grant.email,
    ]);
    const account = db
      .query<{ id: string; credential: string | null }, [string]>(
        "SELECT id,credential FROM accounts WHERE email=?",
      )
      .get(email);
    requireValue(account, "Account unavailable");
    // An existing account always requires a registered passkey. Email alone never authorizes a replacement.
    if (!account.credential)
      db.run("INSERT INTO sessions (digest,account,expires) VALUES(?,?,?)", [
        digest(token),
        account.id,
        now() + hour / 6,
      ]);
  }).immediate();
  return token;
}
