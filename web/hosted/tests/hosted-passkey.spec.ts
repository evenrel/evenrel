import { expect, test, type Page } from "@playwright/test";
import { join } from "node:path";

function fixture(name: string): string {
  const value = process.env["EVENREL_TEST_" + name];
  if (!value) throw new Error("Missing disposable Auth browser fixture: " + name);
  return value;
}

async function snapshot(page: Page, name: string) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const directory = process.env.EVENREL_HOSTED_BROWSER_SCREENSHOTS;
  if (directory) await page.screenshot({ path: join(directory, name + ".png"), fullPage: true });
}

async function openSignIn(page: Page, mode: "APPROVE" | "DENY") {
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.name));
  page.on("requestfailed", request => errors.push(request.method()));
  page.on("console", message => {
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) errors.push("console");
  });
  const session = await page.context().newCDPSession(page);
  await session.send("WebAuthn.enable");
  await session.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: mode === "APPROVE",
    },
  });
  await page.goto(fixture(mode + "_URL"));
  await page.getByLabel("Email address").fill(fixture(mode + "_EMAIL"));
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
  return errors;
}

async function enrollPasskey(page: Page) {
  // Playwright's API client owns this disposable enrollment session. The hosted app never sees its bearer.
  const url = new URL("/v1/me/factors", page.url()).href;
  const headers = { Authorization: "Bearer " + fixture("ENROLL_TOKEN") };
  const begin = await page.request.post(url, { headers, data: { kind: "passkey", name: "Browser" } });
  expect(begin.status()).toBe(200);
  const { challenge_id, options } = (await begin.json()).data.passkey;
  expect(options.publicKey.rp.id).toBe(new URL(url).hostname);
  expect(options.publicKey.authenticatorSelection.userVerification).toBe("required");
  const credential = await page.evaluate(async input => {
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(input);
    const created = await navigator.credentials.create({ publicKey });
    if (!(created instanceof PublicKeyCredential)) throw new Error("No passkey was registered");
    return created.toJSON();
  }, options.publicKey);
  const clientData = JSON.parse(Buffer.from(credential.response.clientDataJSON, "base64url").toString());
  expect(clientData.origin).toBe(new URL(url).origin);
  expect(clientData.type).toBe("webauthn.create");
  expect(clientData.challenge === options.publicKey.challenge).toBe(true);
  const finish = await page.request.post(url, { headers, data: { kind: "passkey", challenge_id, credential } });
  expect(finish.status()).toBe(200);
  expect((await finish.json()).data.factor_id.startsWith("fac_")).toBe(true);
}

async function submitPasskey(page: Page, label: string, expected: number) {
  const identified = page.waitForResponse(response => response.url().endsWith("/identify"));
  const authenticated = page.waitForResponse(response => response.url().endsWith("/authenticate"));
  await page.getByRole("button", { name: label }).click();
  const response = await identified;
  expect(response.status()).toBe(200);
  expect(response.request().postDataJSON().method).toBe("passkey");
  const { id, passkey_options } = (await response.json()).data;
  const request = passkey_options.publicKey;
  expect(request.rpId).toBe(new URL(page.url()).hostname);
  expect(request.userVerification).toBe("required");
  expect(request.allowCredentials?.length ?? 0).toBe(0);
  const result = await authenticated;
  expect(result.status()).toBe(expected);
  const submission = result.request().postDataJSON();
  expect(Object.keys(submission)).toEqual(["credential"]);
  const clientData = JSON.parse(Buffer.from(submission.credential.response.clientDataJSON, "base64url").toString());
  expect(clientData.origin).toBe(new URL(page.url()).origin);
  expect(clientData.type).toBe("webauthn.get");
  expect(clientData.challenge === request.challenge).toBe(true);
  expect(result.url().endsWith("/" + id + "/authenticate")).toBe(true);
  return { id, challenge: request.challenge };
}

test("desktop passkey enrollment and retry after expiry preserve the original OIDC callback", async ({ page }) => {
  const errors = await openSignIn(page, "APPROVE");
  await snapshot(page, "passkey-desktop");
  await enrollPasskey(page);
  const expired = await submitPasskey(page, "Sign in with a passkey", 400);
  await expect(page.getByRole("alert")).toContainText("expired");
  await snapshot(page, "passkey-expired");
  const retry = await submitPasskey(page, "Try passkey again", 200);
  expect(retry.id !== expired.id && retry.challenge !== expired.challenge).toBe(true);
  await expect(page.getByRole("heading", { name: "Allow sign-in?" })).toBeVisible();
  await expect(page.getByText(fixture("APPROVE_EMAIL"), { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Allow sign-in", exact: true }).click();
  await expect(page.getByText("Returned to the relying party.")).toBeVisible();
  expect((await page.context().cookies(fixture("APPROVE_URL"))).some(cookie => cookie.name === "__Host-evenrel-oidc")).toBe(false);
  expect(errors).toEqual([]);
});

test("mobile passkey cancellation submits no credential and restarts with password", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 });
  const errors = await openSignIn(page, "DENY");
  const attempts: string[] = [];
  let submissions = 0;
  page.on("request", request => {
    if (request.url().endsWith("/identify")) attempts.push(request.url());
    if (request.url().endsWith("/authenticate")) submissions++;
  });
  await snapshot(page, "passkey-mobile");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("alert")).toHaveText("Passkey sign-in canceled.");
  await snapshot(page, "passkey-canceled");
  await page.getByRole("button", { name: "Use password instead" }).click();
  const password = page.getByLabel("Password");
  await expect(password).toBeVisible();
  expect(attempts.length === 2 && attempts[0] !== attempts[1]).toBe(true);
  expect(submissions).toBe(0);
  await password.fill(fixture("DENY_PASSWORD"));
  await password.press("Enter");
  await expect(page.getByText(fixture("DENY_EMAIL"), { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByText("Returned to the relying party.")).toBeVisible();
  expect(submissions).toBe(1);
  expect(errors).toEqual([]);
});
