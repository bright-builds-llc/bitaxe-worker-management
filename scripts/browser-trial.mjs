// Bun only. Use an intercepted secure origin for WebAuthn. Every request terminates on loopback.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright-core";
import { startTrial, trialOrigin } from "../src/trial";
import { signature, ref } from "../test/helpers";
import { gateFixture } from "../test/renewal-helper";
import { authenticator } from "./browser-passkeys.mjs";

const root = mkdtempSync(join(tmpdir(), "work-browser-"));
const gate = gateFixture();
const recipient = "owner@journey.invalid";
const trial = startTrial({
  directory: join(root, "first"),
  recipient,
  renewalOrigin: gate.server.url.origin,
});
gate.state.maybeSecret = trial.renewalSecret;
gate.state.changes = { relying_service_audience: trialOrigin };
const db = trial.store.db;

async function send(path, secret, body) {
  return fetch(new URL(path, trial.server.url), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${secret}`,
      "Idempotency-Key": body.actionReference,
    },
    body: JSON.stringify(body),
  });
}

async function local(route) {
  const request = route.request();
  const url = new URL(request.url());
  if (url.origin !== trialOrigin || url.pathname.startsWith("/api/internal/")) return route.abort();
  if (url.pathname === "/reference/signup-bridge.js") {
    return route.fulfill({
      contentType: "text/javascript",
      body: "export const signSignup = window.testClaim;",
    });
  }
  if (url.pathname === "/reference/subscription-renewal.html") {
    return route.fulfill({ contentType: "text/html", body: "<title>Disposable Gate</title>" });
  }
  const headers = await request.allHeaders();
  const loopback = new URL(trial.server.url);
  loopback.pathname = url.pathname;
  loopback.search = url.search;
  const response = await fetch(loopback, {
    method: request.method(),
    redirect: "error",
    headers: {
      cookie: headers.cookie ?? "",
      origin: headers.origin ?? "",
      "content-type": headers["content-type"] ?? "",
    },
    body: request.postDataBuffer() ?? undefined,
  });
  return route.fulfill({
    status: response.status,
    headers: Object.fromEntries(response.headers),
    body: Buffer.from(await response.arrayBuffer()),
  });
}

let browser;
try {
  browser = await chromium.launch({
    channel: "chrome",
    headless: true,
    args: ["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
  });
  const context = await browser.newContext({ serviceWorkers: "block" });
  await context.route("**/*", local);
  const page = await context.newPage();
  page.setDefaultTimeout(7000);
  const button = (name) => page.getByRole("button", { name, exact: true });
  const cdp = await context.newCDPSession(page);
  const primary = await authenticator(cdp);
  const claim = signature();
  const grant = { actionReference: ref, claimantKeyThumbprint: claim.claimantKeyThumbprint };
  const path = "/api/internal/grants";
  assert.equal((await send(path, trial.signupSecret, grant)).status, 200);
  await page.exposeFunction("testClaim", (action, message) => {
    assert.equal(action, ref);
    return { publicKey: claim.publicKey, signature: claim.sign(message) };
  });
  await page.goto(`${trialOrigin}/signup?actionReference=${ref}`);
  await page.getByLabel("Email address").fill(recipient);
  await button("Send verification code").click();
  await page.getByLabel("Verification code").waitFor();
  await page.getByLabel("Verification code").fill(trial.verificationCode());
  await button("Verify email").click();
  await button("Create passkey").click();
  await page.getByText("30-day trial").waitFor();
  assert.throws(() => trial.verificationCode());
  assert.throws(() => trial.enableRenewal());
  const expires = db.query("SELECT expires FROM subscriptions").get().expires;
  assert.equal(await button("+ Pair miner").count(), 0);
  await button("Account settings").click();
  await page.getByLabel("Backup passkey name").fill("Trial backup");
  await button("Verify before adding").click();
  await button("Save backup passkey").waitFor();
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: primary });
  await authenticator(cdp);
  await button("Save backup passkey").click();
  await page.getByText("Backup saved.", { exact: false }).waitFor();
  assert.throws(() => trial.enableRenewal());
  await button("Sign out").click();
  await button("Sign in with a passkey").click();
  await page.getByText("Your fleet").waitFor();
  trial.enableRenewal();
  await page.reload();
  await button("Renew account").click();
  const [work] = await Promise.all([
    context.waitForEvent("page", { timeout: 7000 }),
    page.getByRole("link", { name: "Review terms in Gate", exact: false }).click(),
  ]);
  await work.waitForLoadState();
  const key = signature();
  const result = await work.evaluate(async (claimantKey) => {
    const res = await fetch("/api/renewals", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ claimantKey }),
    });
    if (res.status !== 201) throw new Error("Missing trial renewal");
    return res.json();
  }, key.publicKey);
  assert.equal(gate.requests.length, 1);
  trial.stopStarts();
  const callback = {
    actionReference: result.action_reference,
    claimantKeyThumbprint: key.claimantKeyThumbprint,
    redemptionId: `redemption_${"b".repeat(32)}`,
    acceptedAtUnixSeconds: Math.floor(Date.now() / 1000),
    policyId: "subscription_renewal_v1",
    environment: "regtest",
  };
  for (let i = 0; i < 2; i++)
    assert.equal((await send("/api/internal/renewals", trial.renewalSecret, callback)).status, 200);
  await page.reload();
  await page.getByText("Renewal receipts (1)").waitFor();
  assert.equal(
    db.query("SELECT expires FROM subscriptions").get().expires,
    Math.max(expires, callback.acceptedAtUnixSeconds * 1000) + 30 * 86400000,
  );
  assert.equal(db.query("SELECT count(*) n FROM devices").get().n, 0);
  assert.equal(await button("Renew account").count(), 0);
  console.log(
    "Verified loopback work-only signup, local code, backup sign-in, synthetic renewal and receipt replay.",
  );
} finally {
  await browser?.close();
  trial.close();
  gate.close();
  rmSync(root, { recursive: true });
}
