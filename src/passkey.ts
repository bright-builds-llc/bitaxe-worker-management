import { grantTrial } from "./terms";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import {
  type Store,
  type Session,
  requireValue,
  randomId,
  digest,
  hour,
  minute,
  object,
  field,
} from "./store";
import { keyName } from "./security";

type Account = { id: string; email: string; credential: string | null; hourly: number };
type Credential = { id: string; owner: string; credential: string; public_key: string; counter: number };
type Body = Record<string, unknown>;

export function accountFor(store: Store, session: Session) {
  const maybeAccount = store.db
    .query<Account, [string]>(
      "SELECT * FROM accounts WHERE id=? AND id NOT IN (SELECT owner FROM closed_accounts)",
    )
    .get(session.account ?? "");
  requireValue(maybeAccount, "Sign in first", 401);
  return maybeAccount;
}
export function authenticated(store: Store, session: Session, fresh = false) {
  const account = accountFor(store, session);
  requireValue(account.credential && session.fresh_until > 0, "Passkey required", 401);
  if (fresh) requireValue(session.fresh_until > store.now(), "Confirm with your passkey", 403);
  return account;
}
function registration(store: Store, session: Session, body: Body) {
  const add = body.add === true;
  const account = add ? authenticated(store, session, true) : accountFor(store, session);
  if (!add) requireValue(!account.credential && !session.fresh_until, "Passkey already enrolled", 409);
  const keys = store.db
    .query<{ id: string }, [string]>("SELECT credential AS id FROM passkeys WHERE owner=?")
    .all(account.id);
  requireValue(keys.length < (store.settings.maybeTrial ? 2 : 8), "Remove an unused passkey first", 409);
  const name = add ? keyName(body.name) : "Original passkey";
  requireValue(
    !store.db.query("SELECT 1 FROM passkeys WHERE owner=? AND name=?").get(account.id, name),
    "Use a different passkey name",
    409,
  );
  return { account, keys, name };
}
export async function beginPasskey(store: Store, session: Session, body: Body) {
  if (body.enroll !== true) {
    // Never request a discoverable login on the pilot RP during a work-only trial.
    const maybeAllowed = store.settings.maybeTrial
      ? store.db.query<{ id: string }, []>("SELECT credential AS id FROM passkeys").all()
      : undefined;
    requireValue(
      !maybeAllowed || (maybeAllowed.length > 0 && maybeAllowed.length <= 2),
      "Enroll the disposable passkey first",
      403,
    );
    const nonce = store.challenge("login", session.digest);
    return generateAuthenticationOptions({
      allowCredentials: maybeAllowed,
      rpID: store.host,
      challenge: Buffer.from(nonce, "base64url"),
      userVerification: "required",
    });
  }
  const add = body.add === true;
  const { account, keys } = registration(store, session, body);
  const nonce = store.challenge(add ? "backup" : "enroll", session.digest);
  return generateRegistrationOptions({
    rpName: "Bitaxe Fleet",
    rpID: store.host,
    userName: account.email,
    userID: Buffer.from(account.id, "base64url"),
    challenge: Buffer.from(nonce, "base64url"),
    attestationType: "none",
    excludeCredentials: keys,
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
}

function checkLive(store: Store, session: Session) {
  if (!session.account) return;
  const live = store.db
    .query("SELECT 1 FROM sessions WHERE digest=? AND account=? AND expires>?")
    .get(session.digest, session.account, store.now());
  requireValue(live, "Session expired", 401);
}

async function register(store: Store, session: Session, body: Body) {
  const add = body.add === true;
  registration(store, session, body);
  const nonce = store.consume(body.challenge, add ? "backup" : "enroll", session.digest);
  const verified = await verifyRegistrationResponse({
    response: object(body.response) as unknown as RegistrationResponseJSON,
    expectedChallenge: nonce,
    expectedOrigin: store.settings.origin,
    expectedRPID: store.host,
    requireUserVerification: true,
  }).catch(() => null);
  requireValue(verified?.verified, "Passkey registration failed", 403);
  const key = verified.registrationInfo.credential;
  return store.db
    .transaction(() => {
      checkLive(store, session);
      const { account, name } = registration(store, session, body);
      const id = randomId();
      const { changes } = store.db.run(
        "INSERT OR IGNORE INTO passkeys(id,owner,credential,public_key,counter,name,created) VALUES(?,?,?,?,?,?,?)",
        [
          id,
          account.id,
          key.id,
          Buffer.from(key.publicKey).toString("base64url"),
          key.counter,
          name,
          store.now(),
        ],
      );
      requireValue(changes === 1, "Choose another passkey and a unique name", 409);
      if (add) return;
      store.db.run("UPDATE accounts SET credential=id WHERE id=?", [account.id]);
      grantTrial(store, account.id);
      store.db.run("DELETE FROM sessions WHERE account=?", [account.id]);
      return issue(store, session, account.id, id);
    })
    .immediate();
}

function issue(store: Store, session: Session, owner: string, id: string) {
  const token = randomId();
  store.db.run("DELETE FROM sessions WHERE digest=?", [session.digest]);
  store.db.run("INSERT INTO sessions(digest,account,expires,fresh_until) VALUES(?,?,?,?)", [
    digest(token),
    owner,
    store.now() + 12 * hour,
    store.now() + 5 * minute,
  ]);
  store.db.run("INSERT INTO session_keys(digest,passkey) VALUES(?,?)", [digest(token), id]);
  return token;
}

export async function finishPasskey(store: Store, session: Session, body: Body) {
  if (body.enroll === true) return register(store, session, body);
  const challenge = store.consume(body.challenge, "login", session.digest);
  const response = object(body.response) as unknown as AuthenticationResponseJSON;
  const id = field(response.id, /^[A-Za-z0-9_-]{1,1400}$/);
  const key = store.db
    .query<Credential, [string]>(
      "SELECT * FROM passkeys WHERE credential=? AND owner NOT IN (SELECT owner FROM closed_accounts)",
    )
    .get(id);
  requireValue(
    key && (!session.account || session.account === key.owner),
    "Passkey not recognized",
    403,
  );
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: store.settings.origin,
    expectedRPID: store.host,
    requireUserVerification: true,
    credential: { id, counter: key.counter, publicKey: Buffer.from(key.public_key, "base64url") },
  }).catch(() => null);
  requireValue(verification?.verified, "Passkey verification failed", 403);
  return store.db
    .transaction(() => {
      checkLive(store, session);
      const { changes } = store.db.run(
        "UPDATE passkeys SET counter=?,last_used=? WHERE id=? AND counter=? AND owner NOT IN (SELECT owner FROM closed_accounts)",
        [verification.authenticationInfo.newCounter, store.now(), key.id, key.counter],
      );
      requireValue(changes === 1, "Retry passkey verification", 409);
      return issue(store, session, key.owner, key.id);
    })
    .immediate();
}
