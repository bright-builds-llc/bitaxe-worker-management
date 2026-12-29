import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

/** Last step of the disposable Chrome rehearsal. Never point this at a populated service. */
export async function verifyAccountData(page, db) {
  const origin = new URL(page.url());
  assert.equal(origin.protocol, "http:");
  assert.equal(origin.hostname, "localhost");
  const readCount = (sql) => db.prepare(sql).get().n;
  const email = "demo@example.invalid";
  assert.equal(readCount("SELECT count(*) n FROM accounts"), 1);
  assert.equal(db.prepare("SELECT email FROM accounts").get().email, email);
  assert.equal(readCount("SELECT count(*) n FROM devices WHERE revoked IS NULL"), 1);
  const button = (name) => page.getByRole("button", { name, exact: true });
  await button("Account settings").click();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    button("Download account data").click(),
  ]);
  assert.equal(download.suggestedFilename(), "bitaxe-account.json");
  const report = JSON.parse(await readFile(await download.path(), "utf8"));
  assert.equal(report.email, email);
  assert.equal(report.subscription.receipts.length, 1);
  assert.equal(report.devices.filter((device) => device.revoked === null).length, 1);
  assert(report.passkeys.length > 0);
  assert(report.passkeys.every((key) => Object.keys(key).sort().join(",") === "id,name"));
  await download.delete();
  await button("Delete account").click();
  const confirm = button("Confirm deletion with passkey");
  assert(await confirm.isDisabled());
  await page.getByLabel("Type DELETE to confirm").fill("DELETE");
  assert(await confirm.isEnabled());
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await button("Cancel").click();
  await button("Delete account").click();
  assert(await confirm.isDisabled());
  await page.getByLabel("Type DELETE to confirm").fill("DELETE");
  await confirm.click();
  await page.getByText("Sign in with a passkey").waitFor();
  for (const table of [
    "passkeys",
    "sessions",
    "samples",
    "alerts",
    "service_notices",
    "relay_activity",
    "outbox",
  ]) {
    assert.equal(readCount(`SELECT count(*) n FROM ${table}`), 0);
  }
  assert.equal(readCount("SELECT count(*) n FROM closed_accounts"), 1);
  assert.equal(readCount("SELECT count(*) n FROM renewal_receipts"), 1);
  assert.equal(readCount("SELECT count(*) n FROM devices WHERE revoked IS NULL"), 0);
  assert.equal((await page.request.get(new URL("/api/fleet", origin).href)).status(), 401);
  console.log(
    "Verified private JSON download, canceled confirmation, passkey-protected closure, retained receipt and revoked device identities.",
  );
}
