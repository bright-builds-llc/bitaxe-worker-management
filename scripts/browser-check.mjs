import { verifyAccountData } from "./account-check.mjs";
import { authenticator, verifyBackup } from "./browser-passkeys.mjs";
import { predecessor, receivePending, preparePredecessor } from "./browser-rollback.mjs";
// Isolated, synthetic data only. Both the callback and the USB transport require real signatures.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { createServer as httpServer } from "node:http";
import { generateKeyPairSync, sign, randomBytes, createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright-core";

const temp = mkdtempSync(join(tmpdir(), "fleet-browser-"));
const listener = createServer();
await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
const port = listener.address().port;
await new Promise((resolve) => listener.close(resolve));
const origin = `http://localhost:${port}`;
const secret = randomBytes(32).toString("base64url");
const dbPath = join(temp, "test.sqlite");
const gate = httpServer(async (req, res) => {
  if (
    req.url !== "/subscription-renewal/challenge" ||
    req.headers.authorization !== `Bearer ${secret}`
  ) {
    res.writeHead(403).end();
    return;
  }
  let text = "";
  for await (const chunk of req) text += chunk;
  const body = JSON.parse(text);
  res.writeHead(201, { "Content-Type": "application/json" }).end(
    JSON.stringify({
      action_reference: body.actionReference,
      action_policy: body.policyId,
      claimant_key: body.claimantKey,
      relying_service_audience: origin,
      expires_at_unix_seconds: body.createdAtUnixSeconds + 900,
      work_requirement: { expected_hashes: String(2 ** 46) },
      pool_offers: {
        offers: [
          {
            offer_id: "hydrapool_regtest_browser",
            endpoint: "stratum+ssl://pool.example.invalid:3334/",
            payout_requirements: { accepted_destination_types: ["bitcoin_regtest_address"] },
            reward_policy: {
              selected_destination_basis_points: 9790,
              service_fee_basis_points: 210,
              pool_fee_basis_points: 0,
              service_destination: "bcrt1fixture",
              accepted_work_creates_revenue_claim: false,
              creates_custodial_balance: false,
            },
          },
        ],
      },
    }),
  );
});
await new Promise((resolve) => gate.listen(0, "127.0.0.1", resolve));
const rollback = process.argv.includes("--rollback");
let server;
async function launchServer(starts = true, cwd = process.cwd()) {
  server = spawn("bun", ["src/main.ts"], {
    cwd,
    env: {
      ...process.env,
      BWG_RENEWAL_STARTS: starts ? "1" : "0",
      BWG_GRANT_SECRET: secret,
      BWG_RENEWAL_ORIGIN: `http://127.0.0.1:${gate.address().port}`,
      BWG_RENEWAL_AUDIENCE: origin,
      BWG_ENFORCE_SUBSCRIPTIONS: "1",
      PUBLIC_ORIGIN: origin,
      PORT: String(port),
      BIND_ADDRESS: "127.0.0.1",
      DB_PATH: dbPath,
      MAIL_MODE: "local",
      MAIL_ENDPOINT: "",
    },
    stdio: ["ignore", "ignore", "inherit"],
  });
  const ready = await Promise.race([
    new Promise((resolve) => {
      let tries = 0;
      const t = setInterval(async () => {
        try {
          const r = await fetch(`${origin}/api/health`);
          if (!r.ok) throw new Error();
          clearInterval(t);
          resolve(true);
        } catch {
          if (++tries === 30) {
            clearInterval(t);
            resolve(false);
          }
        }
      }, 100);
    }),
    new Promise((resolve) => server.once("exit", () => resolve(false))),
  ]);
  assert(ready);
}

async function stopServer() {
  if (!server || server.exitCode !== null || server.signalCode !== null) return;
  const exit = once(server, "exit");
  server.kill();
  await exit;
}

let browser, db;
try {
  await launchServer(true, rollback ? preparePredecessor(temp) : process.cwd());
  db = new DatabaseSync(dbPath);
  browser = await chromium.launch({ channel: "chrome", headless: true });
  const ctx = await browser.newContext({
    viewport: { width: 1440, height: 1050 },
    acceptDownloads: true,
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(7000);
  const issues = [];
  page.on("pageerror", (err) => issues.push(err.message));
  const cdp = await ctx.newCDPSession(page);
  const primary = await authenticator(cdp);
  const claim = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { x, y } = claim.publicKey.export({ format: "jwk" });
  const publicKey = { crv: "P-256", kty: "EC", x, y };
  const thumb = createHash("sha256").update(JSON.stringify(publicKey)).digest("base64url");
  const ref = `action_${randomBytes(16).toString("hex")}`;
  const grant = await fetch(`${origin}/api/internal/grants`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${secret}` },
    body: JSON.stringify({ actionReference: ref, claimantKeyThumbprint: thumb }),
  });
  assert.equal(grant.status, 200);
  await page.exposeFunction("testClaim", (action, message) => {
    assert.equal(action, ref);
    return {
      publicKey,
      signature: sign("sha256", Buffer.from(message), {
        key: claim.privateKey,
        dsaEncoding: "ieee-p1363",
      }).toString("base64url"),
    };
  });
  await page.route("**/reference/signup-bridge.js", (route) =>
    route.fulfill({
      contentType: "text/javascript",
      body: "export const signSignup = window.testClaim;",
    }),
  );
  const keys = ["Gamma 601", "Ultra 205", "Retiring"].map(() => generateKeyPairSync("ed25519"));
  let paired = 0;
  await page.exposeFunction("testPair", (request) => {
    const [command, host, nonce] = request.trim().split(" ");
    assert.equal(command, "bwg-pair");
    assert.equal(host, "localhost");
    const key = keys[paired++];
    const publicKey = key.publicKey.export({ format: "jwk" }).x;
    const signature = sign(
      null,
      Buffer.from(["bitaxe-pair-v1", host, nonce].join("\n")),
      key.privateKey,
    ).toString("base64url");
    return `BWG_PAIR ${JSON.stringify({ publicKey, signature })}\n`;
  });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "serial", {
      value: {
        requestPort: async () => {
          let control;
          return {
            open: async () => {},
            close: async () => {},
            readable: new ReadableStream({
              start(c) {
                control = c;
              },
            }),
            writable: new WritableStream({
              async write(bytes) {
                const response = await window.testPair(new TextDecoder().decode(bytes));
                control.enqueue(new TextEncoder().encode(response));
              },
            }),
          };
        },
      },
    });
  });
  mkdirSync(".codex/checks", { recursive: true });
  await page.goto(origin);
  await page.waitForSelector(".welcome");
  await page.screenshot({ path: ".codex/checks/login.png" });
  await page.goto(`${origin}/signup?actionReference=${ref}`);
  await page.getByLabel("Email address").fill("demo@example.invalid");
  await page.getByRole("button", { name: "Send verification code" }).click();
  await page.getByLabel("Verification code").waitFor();
  const code = db.prepare("SELECT body FROM outbox").get().body.match(/\d{8}/)[0];
  await page.getByLabel("Verification code").fill(code);
  await page.getByRole("button", { name: "Verify email" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await page.getByText("Your fleet").waitFor();
  await page.getByText("30-day trial").waitFor();
  const trial = db.prepare("SELECT expires FROM subscriptions").get().expires;
  assert(Math.abs(trial - Date.now() - 30 * 86400000) < 60000);
  if (rollback) {
    assert(db.prepare("SELECT public_key FROM accounts").get().public_key);
    await stopServer();
    await launchServer();
    assert.equal(db.prepare("SELECT public_key FROM accounts").get().public_key, null);
    assert.equal(db.prepare("SELECT count(*) n FROM passkeys").get().n, 1);
    assert.equal((await page.request.get(`${origin}/api/fleet`)).status(), 401);
    await page.reload();
    await page.getByText("Sign in with a passkey").click();
    await page.getByText("Your fleet").waitFor();
    assert.equal(db.prepare("SELECT expires FROM subscriptions").get().expires, trial);
  }
  await verifyBackup(page, cdp, primary, db);
  async function pair(name) {
    await page.getByRole("button", { name: "+ Pair miner" }).click();
    await page.getByLabel("Miner name").fill(name);
    await page.getByText("Confirm passkey").click();
    await page.getByText("Select USB miner").click();
    await page.getByText(name, { exact: true }).first().waitFor({ state: "attached" });
  }
  await pair("Workshop");
  await pair("Studio");
  await page.getByLabel("Keep hourly history").check();
  await page.waitForFunction(() => document.querySelector('option[value="30d"]') !== null);
  const devices = db.prepare("SELECT id,owner FROM devices ORDER BY paired").all();
  assert.equal(devices.length, 2);
  const now = Date.now();
  for (const [i, device] of devices.entries()) {
    const rate = i ? 410 : 1200,
      power = i ? 9 : 16.5,
      temp = i ? 50 : 57;
    const sample = {
      sequence: 1,
      hashrateMh: rate * 1000,
      powerMw: power * 1000,
      temperatureMilliC: temp * 1000,
      fanRpm: 3800,
      accepted: 1100,
      rejected: 2,
      uptimeS: 9000,
      mining: true,
      firmware: "fixture",
      model: i ? "Ultra 205" : "Gamma 601",
    };
    db.prepare("UPDATE devices SET latest=?,seen=? WHERE id=?").run(
      JSON.stringify(sample),
      now,
      device.id,
    );
    const insert = db.prepare("INSERT INTO samples VALUES(?,?,?,1,?,?,?,?)");
    db.exec("BEGIN");
    for (const [period, count] of [
      [60000, 1440],
      [3600000, 720],
    ]) {
      for (let j = 0; j < count; j++) {
        if (i && j > 455 && j < 508) continue;
        const val =
          rate * (1 + 0.04 * Math.sin(j / 40 + i) + 0.03 * Math.cos(j / 17) + 0.018 * Math.sin(j * 17));
        insert.run(
          device.id,
          Math.floor(now / period) * period - j * period,
          period,
          val,
          power,
          temp,
          3800,
        );
      }
    }
    db.exec("COMMIT");
  }
  db.prepare("INSERT INTO alerts VALUES(?,?,?,?,?,0)").run(
    "demo",
    devices[0].owner,
    devices[0].id,
    now - 15 * 60000,
    "Workshop is back online",
  );
  await page.reload();
  await page.getByText("Gamma 601", { exact: false }).waitFor();
  await page.screenshot({ path: ".codex/checks/dashboard.png", fullPage: true });
  await page.getByLabel("Compare").selectOption(devices[1].id);
  await page.getByLabel("History", { exact: true }).selectOption("30d");
  await page.getByText("Hourly averages", { exact: false }).waitFor();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByText("Export CSV", { exact: false }).click(),
  ]);
  const csv = await (await import("node:fs/promises")).readFile(await download.path(), "utf8");
  assert(csv.includes("Studio,") && !csv.includes("Workshop,"));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.setViewportSize({
    width: 390,
    height: await page.evaluate(() => document.body.scrollHeight),
  });
  await page.screenshot({ path: ".codex/checks/mobile.png" });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  // Only the disposable trial changes. Keep passkey verification and account routing real.
  db.prepare("UPDATE subscriptions SET expires=?").run(Date.now() - 86400000);
  await page.reload();
  await page.getByText("Grace period", { exact: true }).waitFor();
  await pair("Retiring");
  await page.getByText("Sign out").click();
  await page.getByText("Sign in with a passkey").waitFor();
  const expired = Date.now() - 8 * 86400000;
  db.prepare("UPDATE subscriptions SET expires=?").run(expired);
  await page.getByText("Sign in with a passkey").click();
  await page.getByText("Monitoring paused", { exact: true }).waitFor();
  assert.equal(db.prepare("SELECT expires FROM subscriptions").get().expires, expired);
  assert.equal(await page.locator("tbody tr").getByText("Paused", { exact: true }).count(), 3);
  const [retained] = await Promise.all([
    page.waitForEvent("download"),
    page.getByText("Export CSV", { exact: false }).click(),
  ]);
  const history = await (await import("node:fs/promises")).readFile(await retained.path(), "utf8");
  assert(history.includes("Workshop,") && history.includes("Studio,"));
  page.once("dialog", (dialog) => dialog.accept());
  await page
    .locator("tbody tr")
    .filter({ hasText: "Retiring" })
    .getByRole("button", { name: "Revoke" })
    .click();
  await page.waitForFunction(() => document.querySelectorAll("tbody tr").length === 2);
  assert.equal(db.prepare("SELECT count(*) AS n FROM devices WHERE revoked IS NOT NULL").get().n, 1);
  await page.reload();
  await page.getByText("Monitoring paused", { exact: true }).waitFor();
  assert(await page.getByRole("button", { name: "+ Pair miner" }).isDisabled());
  await ctx.route("**/reference/subscription-renewal.html", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: "<title>Isolated renewal handoff</title>",
    }),
  );
  await page.getByRole("button", { name: "Renew account" }).click();
  const [work] = await Promise.all([
    ctx.waitForEvent("page", { timeout: 7000 }),
    page.getByRole("link", { name: "Review terms in Gate", exact: false }).click(),
  ]);
  await work.waitForLoadState();
  assert.equal(work.url(), `${origin}/reference/subscription-renewal.html`);
  const intent = await work.evaluate(async (claimantKey) => {
    const response = await fetch("/api/renewals", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ claimantKey }),
    });
    if (response.status !== 201) throw new Error("Expected active intent");
    return response.json();
  }, publicKey);
  await page.clock.install();
  await page.reload();
  await page.getByRole("button", { name: "Check renewal" }).waitFor();
  const progress = page.getByRole("progressbar", { name: "Work reported by Gate tab" });
  await work.evaluate((actionReference) => {
    const channel = new BroadcastChannel("bwg.renewal.progress.v1");
    const update = { actionReference, verifiedHashes: String(2 ** 45), worker: "Gamma 601" };
    channel.postMessage(update);
    channel.postMessage({ ...update, actionReference: "wrong", worker: "Unexpected" });
    channel.postMessage({ ...update, verifiedHashes: String(2 ** 46 + 1), worker: "Overflow" });
    channel.close();
  }, intent.action_reference);
  await page.getByText("Gate tab report · Gamma 601").waitFor();
  assert.equal(await progress.getAttribute("value"), String(2 ** 45));
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM renewal_receipts").get().n, 0);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.clock.fastForward(30_000);
  await progress.waitFor();
  await page.clock.fastForward(15_100);
  await progress.waitFor({ state: "detached" });
  await work.evaluate((actionReference) => {
    const channel = new BroadcastChannel("bwg.renewal.progress.v1");
    channel.postMessage({ actionReference, verifiedHashes: String(2 ** 46), worker: "Gamma 601" });
    channel.close();
  }, intent.action_reference);
  await progress.waitFor();
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM renewal_receipts").get().n, 0);
  await work.close();
  // Lose the work tab and restart the process while the original intent is pending.
  await stopServer();
  await launchServer(!rollback);
  if (rollback) {
    const verifyStopped = async () => {
      const status = await page.evaluate(
        async (claimantKey) =>
          (
            await fetch("/api/renewals", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ claimantKey }),
            })
          ).status,
        publicKey,
      );
      assert.equal(status, 503);
      assert.equal(db.prepare("SELECT expires FROM subscriptions").get().expires, expired);
    };
    await verifyStopped();
  }
  await page.reload();
  await page.getByText("Monitoring paused", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Check renewal" }).waitFor();
  assert.equal(
    db.prepare("SELECT ref FROM renewal_intents WHERE state='issued'").get().ref,
    intent.action_reference,
  );
  const result = {
    actionReference: intent.action_reference,
    claimantKeyThumbprint: thumb,
    redemptionId: `redemption_${randomBytes(16).toString("hex")}`,
    acceptedAtUnixSeconds: Math.floor(Date.now() / 1000),
    policyId: "subscription_renewal_v1",
    environment: "regtest",
  };
  if (rollback) {
    const identities = () => db.prepare("SELECT id,owner,counter FROM passkeys").all();
    const before = identities();
    const sessions = () => db.prepare("SELECT digest,account FROM sessions ORDER BY digest").all();
    const active = sessions();
    await stopServer();
    receivePending(temp, dbPath, secret, result);
    assert.deepEqual(identities(), before);
    assert.deepEqual(sessions(), active);
    assert.equal(db.prepare("SELECT count(*) n FROM removed_keys").get().n, 1);
    assert.equal(db.prepare("SELECT count(*) n FROM renewal_receipts").get().n, 1);
    await launchServer(false);
  }
  for (let i = 0; i < 2; i++) {
    const response = await fetch(`${origin}/api/internal/renewals`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${secret}`,
        "Idempotency-Key": result.actionReference,
      },
      body: JSON.stringify(result),
    });
    assert.equal(response.status, 200);
  }
  await page.clock.fastForward(10_100);
  await progress.waitFor({ state: "detached" });
  await page.getByText("Renewal receipts (1)").click();
  await page.getByText("verified expected hashes", { exact: false }).waitFor();
  assert(await page.getByRole("button", { name: "+ Pair miner" }).isEnabled());
  assert.equal(await page.locator("tbody tr").count(), 2);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM service_notices WHERE kind='receipt'").get().n, 1);
  assert.equal(
    db
      .prepare("SELECT COUNT(*) AS n FROM outbox JOIN service_notices USING(id) WHERE kind='receipt'")
      .get().n,
    1,
  );
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM devices WHERE revoked IS NOT NULL").get().n, 1);
  if (rollback) assert.equal(await page.getByRole("button", { name: "Renew account" }).count(), 0);
  assert.equal(
    db.prepare("SELECT expires FROM subscriptions").get().expires,
    result.acceptedAtUnixSeconds * 1000 + 30 * 86400000,
  );
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.getByText("Sign out").click();
  await page.getByText("Sign in with a passkey").click();
  await page.getByText("Your fleet").waitFor();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByText("Revoke", { exact: true }).first().click();
  await page.waitForFunction(() => document.querySelectorAll("tbody tr").length === 1);
  await verifyAccountData(page, db);
  assert.deepEqual(issues, []);
  if (rollback) console.log("Recovered one pending action on compatible receiver", predecessor);
  console.log(
    "Browser verified email, passkey registration and login, three signed pairings, scoped CSV, mobile width, grace, passkey sign-in after lapse, retained export, revocation during lapse, Gate tab progress and expiry, process restart, synthetic receipt replay and recovery.",
  );
} finally {
  await browser?.close();
  db?.close();
  await stopServer();
  gate.close();
  rmSync(temp, { recursive: true });
}
