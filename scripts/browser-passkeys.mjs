import assert from "node:assert/strict";

export async function authenticator(cdp) {
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return authenticatorId;
}

/** Simulate losing the original authenticator, keeping its session and a separate negative login probe. */
export async function verifyBackup(page, cdp, primary, db) {
  const ctx = page.context();
  const settings = page.getByRole("button", { name: "Account settings" });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const trial = db.prepare("SELECT expires FROM subscriptions").get().expires;
  await settings.click();
  await page.getByLabel("Backup passkey name").fill("Travel key");
  await button("Verify before adding").click();
  await button("Save backup passkey").waitFor();
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId: primary });
  assert.equal(credentials.length, 1);
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: primary });
  await authenticator(cdp);
  await button("Save backup passkey").click();
  await page.getByText("Backup saved.", { exact: false }).waitFor();
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM passkeys").get().n, 2);
  assert.equal(db.prepare("SELECT expires FROM subscriptions").get().expires, trial);

  async function signInAgain() {
    const old = (await ctx.cookies()).find((cookie) => cookie.name === "fleet");
    assert(old);
    await ctx.clearCookies();
    await page.reload();
    await button("Sign in with a passkey").click();
    await page.getByText("Your fleet").waitFor();
    await settings.click();
    await page.getByText("Travel key · This session").waitFor();
    return async () =>
      (await fetch(new URL("/api/fleet", page.url()), { headers: { Cookie: `fleet=${old.value}` } }))
        .status;
  }
  const oldAccess = await signInAgain();
  assert.equal(await oldAccess(), 200);
  page.once("dialog", (d) => d.accept());
  await button("Remove Original passkey").click();
  await page.waitForFunction(
    () =>
      document.querySelector(".account-settings [role=alert]").textContent ||
      document.body.textContent.includes("Passkey removed."),
  );
  assert.equal(await page.locator(".account-settings [role=alert]").textContent(), "");
  assert.equal(await oldAccess(), 401);
  assert.equal(db.prepare("SELECT name FROM passkeys").get().name, "Travel key");
  const otherAccess = await signInAgain();
  assert.equal(await otherAccess(), 200);
  await button("End other sessions").click();
  await page.getByText("Other sessions ended.").waitFor();
  assert.equal(await otherAccess(), 401);
  await settings.click();

  const lost = await ctx.browser().newContext();
  try {
    const tab = await lost.newPage();
    tab.setDefaultTimeout(7000);
    const device = await lost.newCDPSession(tab);
    const id = await authenticator(device);
    await device.send("WebAuthn.addCredential", { authenticatorId: id, credential: credentials[0] });
    await tab.goto(new URL("/", page.url()).href);
    const denial = tab.waitForResponse((r) => r.url().endsWith("/api/passkey/finish"));
    await tab.getByRole("button", { name: "Sign in with a passkey" }).click();
    assert.equal((await denial).status(), 403);
    assert.equal(await tab.evaluate(async () => (await fetch("/api/fleet")).status), 401);
  } finally {
    await lost.close();
  }
  await page.reload();
  await page.getByText("Your fleet").waitFor();
  console.log(
    "Verified backup login, lost authenticator rejection, invalidation and ending other sessions.",
  );
}
