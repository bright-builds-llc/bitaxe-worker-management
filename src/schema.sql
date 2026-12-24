PRAGMA foreign_keys=ON;
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=3000;

-- Keep the opaque reference as a tombstone so a callback retry cannot reopen signup.
CREATE TABLE IF NOT EXISTS grants (
 ref TEXT PRIMARY KEY, thumbprint TEXT NOT NULL, expires INTEGER NOT NULL,
 email TEXT, code_digest TEXT, attempts INTEGER DEFAULT 0, consumed INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS grants_email ON grants(email,expires);
CREATE TABLE IF NOT EXISTS sessions (
 digest TEXT PRIMARY KEY, account TEXT, signup TEXT REFERENCES grants(ref),
 expires INTEGER NOT NULL, fresh_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS accounts (
 id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,credential TEXT UNIQUE,
 public_key TEXT,counter INTEGER, hourly INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS challenges (
 nonce TEXT PRIMARY KEY,purpose TEXT NOT NULL,binding TEXT NOT NULL,expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES accounts(id), public_key TEXT UNIQUE NOT NULL,
 label TEXT NOT NULL, paired INTEGER NOT NULL, seen INTEGER, latest TEXT, revoked INTEGER,
 offline INTEGER DEFAULT 0, hot INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS fleet ON devices(owner,revoked);
CREATE TABLE IF NOT EXISTS samples (
 device TEXT REFERENCES devices(id),bucket INTEGER,period INTEGER,
 count INTEGER NOT NULL,hashrate REAL NOT NULL,power REAL NOT NULL,temp REAL NOT NULL,fan REAL NOT NULL,
 PRIMARY KEY(device,period,bucket)
);
CREATE INDEX IF NOT EXISTS retention ON samples(period,bucket);
CREATE TABLE IF NOT EXISTS alerts (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES accounts(id), device TEXT NOT NULL REFERENCES devices(id),
 at INTEGER NOT NULL, message TEXT NOT NULL, seen INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS outbox (
 id TEXT PRIMARY KEY, recipient TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
 expires INTEGER NOT NULL, next INTEGER NOT NULL, attempts INTEGER DEFAULT 0, device TEXT
);

-- Additive migration. Keep every intent as a permanent redemption tombstone.
CREATE TABLE IF NOT EXISTS subscriptions (
 owner TEXT PRIMARY KEY REFERENCES accounts(id), expires INTEGER NOT NULL,
 grace INTEGER, resume_after INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS renewal_intents (
 ref TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES subscriptions(owner),
 thumbprint TEXT NOT NULL, policy TEXT NOT NULL, environment TEXT NOT NULL,
 target INTEGER NOT NULL, duration INTEGER NOT NULL, grace INTEGER NOT NULL, audience TEXT NOT NULL,
 created INTEGER NOT NULL, deadline INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('reserving','issued','expired','applied'))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_pending ON renewal_intents(owner)
 WHERE state IN ('reserving','issued');
CREATE TABLE IF NOT EXISTS renewal_receipts (
 ref TEXT PRIMARY KEY REFERENCES renewal_intents(ref), redemption TEXT UNIQUE NOT NULL,
 accepted INTEGER NOT NULL, previous INTEGER NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS service_notices (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES subscriptions(owner),
 term INTEGER NOT NULL, kind TEXT NOT NULL, at INTEGER NOT NULL,
 message TEXT NOT NULL, seen INTEGER DEFAULT 0,
 UNIQUE(owner,term,kind)
);
CREATE TABLE IF NOT EXISTS relay_activity (
 device TEXT PRIMARY KEY REFERENCES devices(id), reconnects INTEGER NOT NULL,
 counter_resets INTEGER NOT NULL
);
