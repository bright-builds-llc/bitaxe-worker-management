import { type Store, day, hour, minute, requireValue } from "./store";
import { maybePending, subscription } from "./subscription";

function activeAccount(store: Store, owner: string) {
  const maybeAccount = store.db
    .query<{ email: string; hourly: number }, [string]>(
      `SELECT email,hourly FROM accounts WHERE id=? AND credential IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM closed_accounts WHERE owner=accounts.id)`,
    )
    .get(owner);
  requireValue(maybeAccount, "Sign in with a passkey first", 401);
  return maybeAccount;
}

/** Take one owner-scoped snapshot, enforcing retention even before the next scheduled prune. */
export function exportAccount(store: Store, owner: string) {
  const { db } = store;
  return db.transaction(() => {
    const { email, hourly } = activeAccount(store, owner);
    const at = store.now();
    const devices = db
      .query<{ latest: string | null }, [number, string]>(
        `SELECT id,label,paired,revoked,seen,hot,offline,
         CASE WHEN revoked IS NULL AND seen>=? THEN latest END AS latest,
         coalesce(reconnects,0) AS reconnects,coalesce(counter_resets,0) AS counterResets
       FROM devices LEFT JOIN relay_activity ON device=id WHERE owner=? ORDER BY paired,id`,
      )
      .all(at - day, owner);
    return {
      format: "bitaxe-account-v1",
      exportedAt: at,
      email,
      hourly: !!hourly,
      passkeys: db.query("SELECT id,name FROM passkeys WHERE owner=? ORDER BY id").all(owner),
      subscription: subscription(store, owner),
      attempts: db
        .query(
          `SELECT ref AS actionReference,policy,environment,target AS expectedHashes,duration,grace,
        created,deadline,state FROM renewal_intents WHERE owner=? ORDER BY created,ref`,
        )
        .all(owner),
      devices: devices.map(({ latest, ...device }) => ({
        ...device,
        latest: latest ? JSON.parse(latest) : null,
      })),
      history: db
        .query(
          `SELECT device,period,bucket,count,hashrate/count AS hashrateGh,power/count AS powerW,
          CASE WHEN temp>0 THEN temp/count END AS temperatureC,fan/count AS fanRpm
         FROM samples JOIN devices d ON device=d.id WHERE d.owner=? AND d.revoked IS NULL
         AND ((period=? AND bucket>=?) OR (?=1 AND period=? AND bucket>=?))
         ORDER BY device,period,bucket`,
        )
        .all(owner, minute, at - day, hourly, hour, at - 30 * day),
      alerts: db
        .query(
          `SELECT a.device,a.at,a.message,a.seen FROM alerts a JOIN devices d ON d.id=a.device
         WHERE a.owner=? AND d.owner=a.owner AND d.revoked IS NULL AND a.at>=? ORDER BY a.at`,
        )
        .all(owner, at - 30 * day),
      notices: db
        .query(
          "SELECT term,kind,at,message,seen FROM service_notices WHERE owner=? AND at>=? ORDER BY at",
        )
        .all(owner, at - 30 * day),
    };
  })();
}

function removeAccess(store: Store, owner: string, email: string) {
  const { db } = store;
  // Invalidate both account sessions and any pre-enrollment proof bound to this address.
  db.run(
    `DELETE FROM challenges WHERE binding IN (
      SELECT digest FROM sessions WHERE account=? OR signup IN (SELECT ref FROM grants WHERE email=?)
      UNION SELECT ref FROM grants WHERE email=?
    )`,
    [owner, email, email],
  );
  db.run("DELETE FROM sessions WHERE account=? OR signup IN (SELECT ref FROM grants WHERE email=?)", [
    owner,
    email,
  ]);
  db.run("UPDATE grants SET email=NULL,code_digest=NULL,attempts=0,consumed=1 WHERE email=?", [email]);
  db.run("DELETE FROM passkeys WHERE owner=?", [owner]);
  db.run("DELETE FROM outbox WHERE recipient=?", [email]);
  db.run("DELETE FROM service_notices WHERE owner=?", [owner]);
}

function retireDevices(store: Store, owner: string, at: number) {
  const { db } = store;
  const active = db
    .query<{ id: string }, [string]>("SELECT id FROM devices WHERE owner=? AND revoked IS NULL")
    .all(owner);
  db.run("DELETE FROM alerts WHERE owner=?", [owner]);
  db.run("DELETE FROM samples WHERE device IN (SELECT id FROM devices WHERE owner=?)", [owner]);
  db.run("DELETE FROM relay_activity WHERE device IN (SELECT id FROM devices WHERE owner=?)", [owner]);
  db.run(
    `UPDATE devices SET revoked=coalesce(revoked,?),label='',latest=NULL,seen=NULL,hot=0,offline=0
     WHERE owner=?`,
    [at, owner],
  );
  return active.map(({ id }) => id);
}

/** Close atomically after recent passkey authentication. Disconnect the returned relays after commit. */
export function closeAccount(store: Store, owner: string, body: Record<string, unknown>) {
  const { db } = store;
  return db
    .transaction(() => {
      const { email } = activeAccount(store, owner);
      requireValue(
        body.confirmation === "DELETE" && body.email === email,
        "Confirm deletion of the signed-in account",
      );
      requireValue(
        !maybePending(store, owner),
        "Check the pending renewal before deleting this account.",
        409,
      );
      requireValue(
        !db.query("SELECT 1 FROM outbox WHERE recipient=? AND attempts>0").get(email),
        "A delivery is unsettled. Retry later or contact support.",
        409,
      );
      const at = store.now();
      removeAccess(store, owner, email);
      const ids = retireDevices(store, owner, at);
      // Recovery compares opaque ownership and the receipt chain, even for a closed account.
      db.run("INSERT INTO closed_accounts(owner,closed) VALUES(?,?)", [owner, at]);
      db.run(
        "UPDATE accounts SET email='closed:'||id,hourly=0,credential=NULL,public_key=NULL,counter=NULL WHERE id=?",
        [owner],
      );
      return ids;
    })
    .immediate();
}
