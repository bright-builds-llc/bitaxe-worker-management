import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { deliveryConfig } from "./delivery";
import { start } from "./server";

const {
  PUBLIC_ORIGIN = "http://localhost:8787",
  DB_PATH = "./data/management.sqlite",
  BWG_GRANT_SECRET = "",
  BIND_ADDRESS = "127.0.0.1",
  PORT = "8787",
  MAIL_MODE = "local",
} = process.env;
process.umask(0o077);
mkdirSync(dirname(DB_PATH), { recursive: true, mode: 0o700 });
const maybeMail = deliveryConfig(process.env);
start(
  {
    origin: PUBLIC_ORIGIN,
    dbPath: DB_PATH,
    grantSecret: BWG_GRANT_SECRET,
    now: Date.now,
    maybeRenewalOrigin: process.env.BWG_RENEWAL_ORIGIN,
    maybeStopRenewals: process.env.BWG_RENEWAL_STARTS === "0",
    maybeRenewalAudience: process.env.BWG_RENEWAL_AUDIENCE,
    maybeEnforceSubscriptions: process.env.BWG_ENFORCE_SUBSCRIPTIONS === "1",
    maybeRecipient: maybeMail?.recipient,
  },
  BIND_ADDRESS,
  Number(PORT),
  maybeMail,
);
console.info("Bitaxe Fleet ready. Mail delivery:", MAIL_MODE);
