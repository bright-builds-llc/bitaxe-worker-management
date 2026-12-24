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

type Account = {
  id: string;
  email: string;
  credential: string | null;
  public_key: string | null;
  counter: number;
  hourly: number;
};
export function accountFor(store: Store, session: Session) {
  const maybeAccount = store.db
    .query<Account, [string]>("SELECT * FROM accounts WHERE id=?")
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
export async function beginPasskey(store: Store, session: Session, enroll: boolean) {
  if (!enroll) {
    const nonce = store.challenge("login", "");
    return generateAuthenticationOptions({
      rpID: store.host,
      challenge: Buffer.from(nonce, "base64url"),
      userVerification: "required",
    });
  }
  const account = accountFor(store, session);
  requireValue(!account.credential, "Passkey already enrolled", 409);
  const nonce = store.challenge("enroll", session.digest);
  return generateRegistrationOptions({
    rpName: "Bitaxe Fleet",
    rpID: store.host,
    userName: account.email,
    userID: Buffer.from(account.id, "base64url"),
    challenge: Buffer.from(nonce, "base64url"),
    attestationType: "none",
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
}

async function register(store: Store, session: Session, body: Record<string, unknown>) {
  const account = accountFor(store, session);
  const nonce = store.consume(body.challenge, "enroll", session.digest);
  const response = object(body.response) as unknown as RegistrationResponseJSON;
  const verified = await verifyRegistrationResponse({
    response,
    expectedChallenge: nonce,
    expectedOrigin: store.settings.origin,
    expectedRPID: store.host,
    requireUserVerification: true,
  }).catch(() => null);
  requireValue(verified?.verified, "Passkey registration failed", 403);
  const key = verified.registrationInfo.credential;
  return store.db
    .transaction(() => {
      const { changes } = store.db.run(
        "UPDATE accounts SET credential=?,public_key=?,counter=? WHERE id=? AND credential IS NULL",
        [key.id, Buffer.from(key.publicKey).toString("base64url"), key.counter, account.id],
      );
      requireValue(changes === 1, "Passkey already enrolled", 409);
      grantTrial(store, account.id);
      store.db.run("DELETE FROM sessions WHERE account=?", [account.id]);
      return account.id;
    })
    .immediate();
}

async function login(store: Store, session: Session, body: Record<string, unknown>) {
  const challenge = store.consume(body.challenge, "login", "");
  const response = object(body.response) as unknown as AuthenticationResponseJSON;
  const id = field(response.id, /^[A-Za-z0-9_-]{1,1400}$/);
  const account = store.db.query<Account, [string]>("SELECT * FROM accounts WHERE credential=?").get(id);
  requireValue(
    account?.public_key && (!session.account || session.account === account.id),
    "Passkey not recognized",
    403,
  );
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: store.settings.origin,
    expectedRPID: store.host,
    requireUserVerification: true,
    credential: {
      id,
      counter: account.counter,
      publicKey: Buffer.from(account.public_key, "base64url"),
    },
  }).catch(() => null);
  requireValue(verification?.verified, "Passkey verification failed", 403);
  const { changes } = store.db.run("UPDATE accounts SET counter=? WHERE id=? AND counter=?", [
    verification.authenticationInfo.newCounter,
    account.id,
    account.counter,
  ]);
  requireValue(changes === 1, "Retry passkey verification", 409);
  return account.id;
}

export async function finishPasskey(
  store: Store,
  session: Session,
  body: Record<string, unknown>,
  enroll: boolean,
) {
  const id = await (enroll ? register : login)(store, session, body);
  const token = randomId();
  store.db.run("DELETE FROM sessions WHERE digest=?", [session.digest]);
  store.db.run("INSERT INTO sessions (digest,account,expires,fresh_until) VALUES(?,?,?,?)", [
    digest(token),
    id,
    store.now() + 12 * hour,
    store.now() + 5 * minute,
  ]);
  return token;
}
