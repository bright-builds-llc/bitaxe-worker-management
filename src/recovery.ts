// Offline only. Do not initialize the service, run migrations or start a delivery worker here.
import { Database } from "bun:sqlite";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  checkCommitments,
  type Commitments,
  checkContinuity,
  reconcileMail,
  type Confirmation,
} from "./recovery-checks";

/** Public references to a coordinated maintenance window. No credentials belong here. */
export interface RecoveryScope {
  window: string;
  origin: string;
  configVersion: string;
  keyVersion: string;
}

const schema = readFileSync(new URL("schema.sql", import.meta.url), "utf8");
const hash = (data: Buffer | string) => createHash("sha256").update(data).digest("hex");

function context(scope: RecoveryScope, parent: string) {
  const { window, origin, configVersion, keyVersion } = scope;
  if (!window || !origin || !configVersion || !keyVersion) throw new Error("Missing recovery context");
  return Buffer.from(
    JSON.stringify(["fleet-v1", hash(schema), window, origin, configVersion, keyVersion, parent]),
  );
}

function layout(db: Database) {
  return db.query("SELECT name,sql FROM sqlite_schema ORDER BY name").all();
}

function check(db: Database) {
  const expected = new Database(":memory:");
  try {
    expected.exec(schema);
    if (JSON.stringify(layout(db)) !== JSON.stringify(layout(expected))) {
      throw new Error("Incompatible management schema");
    }
    const result = db.query<{ integrity_check: string }, []>("PRAGMA integrity_check").all();
    if (
      result.length !== 1 ||
      result[0].integrity_check !== "ok" ||
      db.query("PRAGMA foreign_key_check").get()
    ) {
      throw new Error("Invalid management database");
    }
  } finally {
    expected.close();
  }
}

/**
 * Capture one complete, quiesced SQLite image including committed WAL pages.
 * Supply the first image's digest when taking the independent final checkpoint.
 */
export function checkpoint(path: string, key: Buffer, scope: RecoveryScope, parent = "base") {
  const source = new Database(path, { readonly: true });
  try {
    const snapshot = source.transaction(() => {
      check(source);
      return source.serialize();
    })();
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(context(scope, parent));
    const encrypted = Buffer.concat([cipher.update(snapshot), cipher.final()]);
    const image = Buffer.concat([iv, cipher.getAuthTag(), encrypted]);
    return { image, digest: hash(image) };
  } finally {
    source.close();
  }
}

function unpack(image: Buffer, key: Buffer, scope: RecoveryScope, parent: string) {
  const cipher = createDecipheriv("aes-256-gcm", key, image.subarray(0, 12));
  cipher.setAAD(context(scope, parent));
  cipher.setAuthTag(image.subarray(12, 28));
  return Buffer.concat([cipher.update(image.subarray(28)), cipher.final()]);
}

export interface RecoveryEvidence {
  scope: RecoveryScope;
  // From the independent, trusted cutoff record, never inferred from the offered files.
  finalDigest: string;
  confirmed: Confirmation[];
  commitments: Commitments;
}

/** Return only a newly created, verified database. Callers must keep ingress and sends closed. */
export function restore(
  parentDirectory: string,
  key: Buffer,
  base: Buffer,
  final: Buffer,
  evidence: RecoveryEvidence,
) {
  if (hash(final) !== evidence.finalDigest) throw new Error("Missing final recovery point");
  const previous = unpack(base, key, evidence.scope, "base");
  const current = unpack(final, key, evidence.scope, hash(base));
  const directory = mkdtempSync(join(parentDirectory, "fleet-restore-"));
  const baseline = join(directory, "baseline.sqlite");
  const path = join(directory, "management.sqlite");
  try {
    writeFileSync(baseline, previous, { flag: "wx", mode: 0o600 });
    writeFileSync(path, current, { flag: "wx", mode: 0o600 });
    const prior = new Database(baseline);
    try {
      check(prior);
      prior.exec("PRAGMA journal_mode=DELETE");
    } finally {
      prior.close();
    }
    const db = new Database(path);
    try {
      check(db);
      db.exec("PRAGMA foreign_keys=ON");
      db.run("ATTACH DATABASE ? AS baseline", [baseline]);
      db.transaction(() => {
        checkContinuity(db, Date.now());
        checkCommitments(db, evidence.commitments);
        reconcileMail(db, evidence.confirmed);
        db.exec("DELETE FROM sessions; DELETE FROM challenges");
      })();
      check(db);
    } finally {
      db.close();
    }
    unlinkSync(baseline);
    return path;
  } catch (error) {
    rmSync(directory, { recursive: true });
    throw error;
  }
}
