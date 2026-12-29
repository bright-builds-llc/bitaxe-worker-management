import { authorizeTrialPost } from "./trial-policy";
import { security, removePasskey, revokeOthers } from "./security";
import { closeAccount, exportAccount } from "./account-data";
import { acceptRenewal, subscription } from "./subscription";
import { checkNotices } from "./notices";
import { requireMonitoring } from "./terms";
import { beginRenewal, reconcile, validateRenewalOrigin } from "./renewal";
import { join } from "node:path";
import {
  type Settings,
  type Session,
  type Store,
  openStore,
  object,
  requireValue,
  RequestError,
  digest,
  keyPattern,
  field,
  minute,
} from "./store";
import { type Peer, relay, newPeer } from "./relay";
import { acceptGrant, prepareSignup, unlock, bindRecipient, verifyRecipient } from "./signup";
import { accountFor, authenticated, beginPasskey, finishPasskey } from "./passkey";
import { bindDevice, checkOffline, revoke, setRetention, fleet, csv } from "./fleet";
import { deliver, type Letter } from "./mail";

const safety = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};
const json = (value: unknown, status = 200) => Response.json(value, { status, headers: safety });
function cookie(store: Store, token: string, body: unknown = {}) {
  const res = json(body);
  const secure = store.settings.origin.startsWith("https:");
  res.headers.set(
    "Set-Cookie",
    (secure ? "__Host-" : "") +
      "fleet=" +
      token +
      "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" +
      (token ? 43200 : 0) +
      (secure ? "; Secure" : ""),
  );
  return res;
}
function sessionFor(store: Store, req: Request): Session {
  const cookieName = store.settings.origin.startsWith("https:") ? "__Host-fleet" : "fleet";
  const pair = req.headers
    .get("cookie")
    ?.split(/;\s*/)
    .find((x) => x.startsWith(`${cookieName}=`));
  const session = digest(pair?.slice(cookieName.length + 1) ?? "");
  return (
    store.db
      .query<
        Session,
        [string, number]
      >(`SELECT * FROM sessions s WHERE digest=? AND expires>? AND (fresh_until=0 OR EXISTS (
       SELECT 1 FROM session_keys k JOIN passkeys p ON p.id=k.passkey WHERE k.digest=s.digest AND p.owner=s.account
      ))`)
      .get(session, store.now()) ?? { digest: "", account: null, signup: null, fresh_until: 0 }
  );
}
function state(store: Store, session: Session) {
  if (!session.account) return { state: "anonymous" };
  const account = accountFor(store, session);
  return {
    state: account.credential && session.fresh_until > 0 ? "signed-in" : "enroll",
    ...(store.settings.maybeTrial ? { workOnly: true } : {}),
    email: account.email,
    hourly: !!account.hourly,
  };
}
async function post(store: Store, req: Request, path: string, disconnect: (id: string) => void) {
  requireValue(req.headers.get("content-type")?.split(";")[0] === "application/json");
  const internal = path === "/api/internal/grants" || path === "/api/internal/renewals";
  if (!internal)
    requireValue(req.headers.get("origin") === store.settings.origin, "Unexpected origin", 403);
  const body = object(await req.json().catch(() => null));
  authorizeTrialPost(store, path, body);
  if (path === "/api/internal/renewals") return json(acceptRenewal(store, req.headers, body));
  if (internal) return json(acceptGrant(store, req.headers.get("authorization") ?? "", body));
  const session = sessionFor(store, req);
  switch (path) {
    case "/api/signup/challenge":
      return json(prepareSignup(store, body));
    case "/api/signup/unlock": {
      const { token, emailBound } = unlock(store, body);
      return cookie(store, token, { emailBound });
    }
    case "/api/signup/email":
      return json(bindRecipient(store, session, body));
    case "/api/signup/verify":
      return cookie(store, verifyRecipient(store, session, body));
    case "/api/passkey/begin":
      return json(await beginPasskey(store, session, body));
    case "/api/passkey/finish": {
      const maybeToken = await finishPasskey(store, session, body);
      return maybeToken ? cookie(store, maybeToken) : json({});
    }
    case "/api/logout":
      store.db.run("DELETE FROM sessions WHERE digest=?", [session.digest]);
      return cookie(store, "");
  }
  const { id } = authenticated(
    store,
    session,
    path.startsWith("/api/account/") ||
      path.startsWith("/api/security/") ||
      path.startsWith("/api/pair") ||
      path === "/api/revoke" ||
      path === "/api/renewals",
  );
  switch (path) {
    case "/api/account/export":
      return json(exportAccount(store, id));
    case "/api/account/close":
      for (const device of closeAccount(store, id, body)) disconnect(device);
      return cookie(store, "");
    case "/api/security/remove":
      removePasskey(store, id, session, body.id);
      return json({});
    case "/api/security/revoke-others":
      revokeOthers(store, id, session);
      return json({});
    case "/api/renewals":
      return json(await beginRenewal(store, id, body), 201);
    case "/api/renewals/status":
      return json(await reconcile(store, id));
    case "/api/pair/challenge":
      requireMonitoring(store, id);
      return json({ nonce: store.challenge("pair", session.digest), host: store.host });
    case "/api/pair":
      return json(bindDevice(store, id, session.digest, body));
    case "/api/revoke": {
      const device = field(body.id, keyPattern);
      revoke(store, id, device);
      disconnect(device);
      return json({});
    }
    case "/api/history":
      requireValue(typeof body.enabled === "boolean");
      if (body.enabled) requireMonitoring(store, id);
      setRetention(store, id, body.enabled);
      return json({});
    case "/api/alerts/seen":
      store.db.run("UPDATE alerts SET seen=1 WHERE owner=?", [id]);
      store.db.run("UPDATE service_notices SET seen=1 WHERE owner=?", [id]);
      return json({});
    default:
      return json({ error: "Unknown route" }, 404);
  }
}

function get(store: Store, req: Request, url: URL) {
  if (url.pathname === "/api/health") return json({ ok: true });
  if (url.pathname === "/api/session") return json(state(store, sessionFor(store, req)));
  if (url.pathname === "/api/security") {
    const session = sessionFor(store, req);
    return json(security(store, authenticated(store, session).id, session));
  }
  if (url.pathname === "/api/subscription")
    return json(subscription(store, authenticated(store, sessionFor(store, req)).id));
  if (url.pathname === "/api/fleet" || url.pathname === "/api/export") {
    const user = authenticated(store, sessionFor(store, req));
    const summary = fleet(store, user.id, !!user.hourly && url.searchParams.get("period") === "30d");
    const device = url.searchParams.get("device");
    if (device) summary.devices = summary.devices.filter((d) => d.id === device);
    if (url.pathname === "/api/export")
      return new Response(csv(summary), {
        headers: {
          ...safety,
          "Content-Type": "text/csv",
          "Content-Disposition": 'attachment; filename="bitaxe-fleet.csv"',
        },
      });
    return json(summary);
  }
  const file = ["/", "/signup"].includes(url.pathname)
    ? "index.html"
    : /^\/assets\/[A-Za-z0-9._-]+\.(css|js)$/.test(url.pathname)
      ? url.pathname.slice(1)
      : "";
  if (!file) return json({ error: "Unknown route" }, 404);
  return new Response(Bun.file(join(import.meta.dir, "../dist", file)), { headers: safety });
}

export function start(
  settings: Settings,
  hostname: string,
  port: number,
  maybeMail?: { send: (letter: Letter) => Promise<void>; attempts: number },
) {
  const origin = new URL(settings.origin);
  requireValue(
    origin.origin === settings.origin &&
      (origin.protocol === "https:" || ["127.0.0.1", "localhost"].includes(origin.hostname)),
    "Expected a secure origin",
  );
  requireValue(settings.grantSecret.length >= 32, "A random BWG_GRANT_SECRET is required");
  if (settings.maybeRenewalOrigin) validateRenewalOrigin(settings.maybeRenewalOrigin);
  const store = openStore(settings);
  const { websocket, disconnect } = relay(store);
  const counts = new Map<string, number>();
  const limit = setInterval(() => counts.clear(), minute);
  const cleanup = setInterval(() => {
    store.prune();
    checkOffline(store);
    checkNotices(store);
  }, minute);
  const mail = maybeMail
    ? setInterval(() => {
        void deliver(store, maybeMail.send, maybeMail.attempts);
      }, 1000)
    : undefined;
  store.prune();
  checkNotices(store);
  const server = Bun.serve<Peer>({
    port,
    hostname,
    maxRequestBodySize: 65536,
    websocket,
    async fetch(req, listener) {
      const url = new URL(req.url);
      const path = url.pathname;
      try {
        if (
          settings.maybeTrial &&
          (path === "/api/relay" || req.headers.has("upgrade") || path === "/api/export")
        )
          return json({ error: "Work-only trial" }, 403);
        if (req.method === "POST" || path === "/api/relay") {
          const source = listener.requestIP(req)?.address ?? "local";
          const key =
            source +
            " " +
            (path === "/api/relay" ? "relay" : path.startsWith("/api/signup/") ? "signup" : "account");
          const count = (counts.get(key) ?? 0) + 1;
          counts.set(key, count);
          requireValue(count <= (path.startsWith("/api/signup/") ? 40 : 120), "Please retry later", 429);
        }
        if (req.method === "POST") return await post(store, req, path, disconnect);
        if (req.method !== "GET") return json({ error: "Method not allowed" }, 405);
        if (path === "/api/relay") {
          if (listener.upgrade(req, { data: newPeer(store) })) return;
          return json({ error: "WebSocket required" }, 426);
        }
        return get(store, req, url);
      } catch (error) {
        if (error instanceof RequestError) return json({ error: error.message }, error.status);
        console.error("Request processing failed");
        return json({ error: "Request failed" }, 500);
      }
    },
  });
  return {
    store,
    server,
    close() {
      clearInterval(cleanup);
      clearInterval(limit);
      clearInterval(mail);
      server.stop(true);
      store.db.close();
    },
  };
}
