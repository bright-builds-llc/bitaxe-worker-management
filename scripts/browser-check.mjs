// Isolated, synthetic data only. Both the callback and the USB transport require real signatures.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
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
const server = spawn("bun", ["src/main.ts"], {
  env: {
    ...process.env,
    BWG_GRANT_SECRET: secret,
    PUBLIC_ORIGIN: origin,
    PORT: String(port),
    BIND_ADDRESS: "127.0.0.1",
    DB_PATH: dbPath,
    MAIL_MODE: "local",
    MAIL_ENDPOINT: "",
  },
  stdio: ["ignore", "ignore", "inherit"],
});
let browser, db;
try {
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
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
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
  const keys = ["Gamma 601", "Ultra 205"].map(() => generateKeyPairSync("ed25519"));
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
  for (const name of ["Workshop", "Studio"]) {
    await page.getByRole("button", { name: "+ Pair miner" }).click();
    await page.getByLabel("Miner name").fill(name);
    await page.getByText("Confirm passkey").click();
    await page.getByText("Select USB miner").click();
    await page.getByText(name, { exact: true }).first().waitFor({ state: "attached" });
  }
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
  await page.getByText("Sign out").click();
  await page.getByText("Sign in with a passkey").click();
  await page.getByText("Your fleet").waitFor();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByText("Revoke", { exact: true }).first().click();
  await page.waitForFunction(() => document.querySelectorAll("tbody tr").length === 1);
  assert.deepEqual(issues, []);
  console.log(
    "Browser verified email, passkey registration and login, two signed pairings, scoped CSV, mobile width and revocation.",
  );
} finally {
  await browser?.close();
  db?.close();
  server.kill();
  rmSync(temp, { recursive: true });
}
