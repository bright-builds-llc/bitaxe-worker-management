import { field, keyPattern, requireValue, type Session, type Store } from "./store";

export function keyName(input: unknown) {
  return field(input, /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/).trim();
}

/** Limit the response to display data and account-scoped handles. */
export function security(store: Store, owner: string, session: Session) {
  const keys = store.db
    .query<{ id: string; name: string; created: number | null; lastUsed: number | null }, [string]>(
      "SELECT id,name,created,last_used AS lastUsed FROM passkeys WHERE owner=? ORDER BY created,id",
    )
    .all(owner);
  const sessions = store.db
    .query<
      { passkey: string; name: string; expires: number; current: number },
      [string, string, number]
    >(
      `SELECT passkey,p.name,expires,s.digest=? AS current FROM sessions s
    JOIN session_keys sk ON sk.digest=s.digest JOIN passkeys p ON p.id=sk.passkey AND p.owner=s.account
    WHERE account=? AND expires>? AND fresh_until>0 ORDER BY current DESC,expires DESC`,
    )
    .all(session.digest, owner, store.now());
  return { keys, sessions };
}

export function removePasskey(store: Store, owner: string, session: Session, input: unknown) {
  const id = field(input, keyPattern);
  store.db
    .transaction(() => {
      const current = security(store, owner, session);
      const active = current.sessions.find((row) => row.current);
      requireValue(
        active && active.passkey !== id && current.keys.length > 1,
        "Verify a different passkey before removing this one",
        409,
      );
      const removed = store.db
        .query("DELETE FROM passkeys WHERE id=? AND owner=? RETURNING id")
        .get(id, owner);
      requireValue(removed, "Passkey unavailable", 404);
    })
    .immediate();
}

export function revokeOthers(store: Store, owner: string, session: Session) {
  store.db.run("DELETE FROM sessions WHERE account=? AND digest!=?", [owner, session.digest]);
}
