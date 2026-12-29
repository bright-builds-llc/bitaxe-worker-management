import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { validateRenewalOrigin } from "./renewal";
import { start } from "./server";
import { randomId, requireValue } from "./store";
import type { TrialPhase } from "./trial-policy";

export const trialOrigin = "https://regtest.bitaxe.brightbuildsllc.us";

interface TrialOptions {
  directory: string;
  recipient: string;
  renewalOrigin: string;
  port?: number;
}

/**
 * One work-only rehearsal in a new private directory. Keep the instance running
 * from signup through receipt delivery. There is no resume or external mail mode.
 */
export function startTrial({ directory, recipient, renewalOrigin, port = 0 }: TrialOptions) {
  requireValue(
    /^[a-z0-9][a-z0-9._+-]{0,63}@(?:[a-z0-9-]+\.)+invalid$/.test(recipient),
    "Use a lowercase disposable .invalid mailbox",
  );
  validateRenewalOrigin(renewalOrigin);
  const gatePort = Number(new URL(renewalOrigin).port);
  requireValue(gatePort > 0 && gatePort !== port, "Dedicated Gate port required");
  requireValue(Number.isInteger(port) && port >= 0 && port <= 65535, "Invalid management port");
  // Exclusive creation prevents accidentally opening a paired service or a previous trial.
  mkdirSync(directory, { mode: 0o700 });
  const dbPath = join(directory, "management.sqlite");
  writeFileSync(dbPath, "", { flag: "wx", mode: 0o600 });
  const signupSecret = randomId();
  const renewalSecret = randomId();
  let state: TrialPhase = "signup";
  let closed = false;
  const phase = () => state;
  const { store, server, close } = start(
    {
      origin: trialOrigin,
      dbPath,
      grantSecret: renewalSecret,
      now: Date.now,
      maybeRenewalOrigin: renewalOrigin,
      maybeRecipient: recipient,
      maybeEnforceSubscriptions: true,
      maybeStopRenewals: true,
      maybeTrial: { phase, signupSecret },
    },
    "127.0.0.1",
    port,
  );

  function verificationCode() {
    requireValue(state === "signup", "Signup phase unavailable", 409);
    const mail = store.db
      .query<{ body: string }, [string, number]>(
        `SELECT o.body FROM outbox o JOIN grants g ON o.id=g.ref
       WHERE o.recipient=? AND o.expires>? AND g.consumed=0 AND g.attempts<5`,
      )
      .get(recipient, Date.now());
    const code = mail?.body.match(/\b[0-9]{8}\b/)?.[0];
    requireValue(code, "No pending verification code", 409);
    return code;
  }
  function enableRenewal() {
    requireValue(state === "signup", "Renewal phase unavailable", 409);
    const enrolled = store.db
      .query(`SELECT 1 FROM accounts a JOIN passkeys p ON p.owner=a.id
      JOIN subscriptions s ON s.owner=a.id WHERE a.email=? AND a.credential IS NOT NULL
      AND EXISTS (SELECT 1 FROM grants WHERE consumed=1)
      AND (SELECT count(*) FROM passkeys WHERE owner=a.id)=2
      AND p.name!='Original passkey' AND p.last_used IS NOT NULL`)
      .get(recipient);
    requireValue(enrolled, "Sign in with the disposable backup before renewal", 409);
    state = "renewal";
    store.settings.maybeStopRenewals = false;
  }
  function stopStarts() {
    state = "drain";
    store.settings.maybeStopRenewals = true;
  }
  return {
    server,
    store,
    signupSecret,
    renewalSecret,
    phase,
    verificationCode,
    enableRenewal,
    stopStarts,
    close() {
      if (closed) return;
      closed = true;
      stopStarts();
      close();
    },
  };
}
