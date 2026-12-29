import { grantTrial } from "../src/terms";
import { generateKeyPairSync, sign } from "node:crypto";
import { start } from "../src/server";
import { digest, randomId } from "../src/store";
import type { Sample } from "../src/protocol";
export const origin = "http://localhost:8787";
export const secret = randomId();
export const ref = `action_${"a".repeat(32)}`;
export function signature() {
  const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { x, y } = pair.publicKey.export({ format: "jwk" });
  const publicKey = { crv: "P-256", kty: "EC", x, y };
  const claimantKeyThumbprint = digest(JSON.stringify(publicKey));
  return {
    publicKey,
    claimantKeyThumbprint,
    sign: (message: string) =>
      sign("sha256", Buffer.from(message), { key: pair.privateKey, dsaEncoding: "ieee-p1363" }).toString(
        "base64url",
      ),
  };
}
export function testServer(dbPath = ":memory:", options = { startAt: Date.now(), enforce: false }) {
  // Install the test clock before migration, pruning and startup notice delivery.
  let now = options.startAt;
  const svc = start(
    {
      dbPath,
      origin,
      grantSecret: secret,
      now: () => now,
      maybeEnforceSubscriptions: options.enforce,
    },
    "127.0.0.1",
    0,
  );
  const api = (method: string, body: unknown, cookie = "", maybeAuth?: string) =>
    fetch(new URL(`/api/${method}`, svc.server.url), {
      headers: {
        Origin: origin,
        "Content-Type": "application/json",
        Cookie: cookie,
        Authorization: maybeAuth ?? "",
      },
      method: body ? "POST" : "GET",
      body: body ? JSON.stringify(body) : undefined,
    });
  async function unlocked() {
    const pair = signature();
    const base = { actionReference: ref, claimantKeyThumbprint: pair.claimantKeyThumbprint };
    const grant = await api("internal/grants", base, "", `Bearer ${secret}`);
    if (!grant.ok) throw new Error("Grant rejected");
    const { message, nonce } = (await (await api("signup/challenge", base)).json()) as {
      message: string;
      nonce: string;
    };
    const unlock = await api("signup/unlock", {
      ...base,
      nonce,
      signature: pair.sign(message),
      publicKey: pair.publicKey,
    });
    if (!unlock.ok) throw new Error(`Unlock failed ${await unlock.text()}`);
    const cookie = unlock.headers.get("set-cookie")?.split(";")[0];
    if (!cookie) throw new Error("Cookie missing");
    return { cookie, base, pair, nonce, message };
  }
  function owner(email: string) {
    const id = randomId();
    const token = randomId();
    svc.store.db.run("INSERT INTO accounts(id,email,credential,hourly) VALUES(?,?,?,1)", [
      id,
      email,
      id,
    ]);
    grantTrial(svc.store, id);
    svc.store.db.run("INSERT INTO sessions(digest,account,expires,fresh_until) VALUES(?,?,?,?)", [
      digest(token),
      id,
      now + 1e10,
      now + 1e10,
    ]);
    const keyId = randomId();
    svc.store.db.run(
      "INSERT INTO passkeys(id,owner,credential,public_key,counter,name) VALUES(?,?,?,?,0,?)",
      [keyId, id, randomId(), randomId(), "Original passkey"],
    );
    svc.store.db.run("INSERT INTO session_keys VALUES(?,?)", [digest(token), keyId]);
    return { id, keyId, cookie: `fleet=${token}` };
  }
  return {
    ...svc,
    advance: (ms: number) => {
      now += ms;
    },
    api,
    unlocked,
    owner,
  };
}
export const sample: Sample = {
  sequence: 1,
  hashrateMh: 1234567,
  powerMw: 23456,
  temperatureMilliC: 45432,
  fanRpm: 3000,
  accepted: 14,
  rejected: 2,
  uptimeS: 300,
  mining: true,
  firmware: "v1",
  model: "601",
};
