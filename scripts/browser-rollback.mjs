import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, symlinkSync } from "node:fs";
import { join } from "node:path";

export const predecessor = "6c1ddf1ac43b41ebd0671557c47a5c784b127378";

// The old public application has no key revocation or account closure controls.
// Run only the original receipt transaction offline without invoking its migration or HTTP routes.
const receive = `
  import {Database} from "bun:sqlite";
  import {acceptRenewal} from "./src/subscription";
  const {dbPath,secret,result}=await Bun.stdin.json();
  const db=new Database(dbPath,{readwrite:true,strict:true});
  db.exec("PRAGMA foreign_keys=ON");
  try{
    const store={db,now:Date.now,settings:{grantSecret:secret,maybeEnforceSubscriptions:true}};
    const headers=new Headers({"authorization":"Bearer "+secret,"idempotency-key":result.actionReference});
    if(!acceptRenewal(store,headers,result).accepted)throw new Error("Rejected callback");
  }finally{db.close();}
`;

export function preparePredecessor(directory) {
  assert(!existsSync(join(directory, "test.sqlite")));
  execFileSync("git", ["diff", "--exit-code", "--quiet", predecessor, "--", "bun.lock"]);
  const earlier = join(directory, "predecessor");
  mkdirSync(earlier);
  const archive = execFileSync("git", ["archive", predecessor, "src", "package.json"]);
  execFileSync("tar", ["-xf", "-", "-C", earlier], { input: archive });
  symlinkSync(join(process.cwd(), "node_modules"), join(earlier, "node_modules"), "dir");
  symlinkSync(join(process.cwd(), "dist"), join(earlier, "dist"), "dir");
  return earlier;
}
export function receivePending(directory, dbPath, secret, result) {
  const earlier = join(directory, "predecessor");
  assert.equal(result.environment, "regtest");
  assert.equal(dbPath, join(directory, "test.sqlite"));
  execFileSync("bun", ["-e", receive], {
    cwd: earlier,
    input: JSON.stringify({ dbPath, secret, result }),
  });
}
