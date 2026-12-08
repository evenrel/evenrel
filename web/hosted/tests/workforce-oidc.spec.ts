import { expect, test } from "@playwright/test";
import { join } from "node:path";
import { fixture, identifiesWorkforceEmail, optionalWorkforceSignIn, submitWorkforceEmail } from "./workforce";

test("verified workforce email signs in at Keycloak and resumes Auth consent", async ({ page, browser }) => {
  const issuer = new URL(fixture("URL")).origin;
  const upstream = new URL(fixture("IDP"));
  expect(upstream.hostname).not.toBe(new URL(issuer).hostname);
  const pageErrors: Error[] = [];
  page.on("pageerror", error => pageErrors.push(error));
  if (optionalWorkforceSignIn) {
    await page.setViewportSize({ width: 375, height: 667 });
  }
  await page.goto(fixture("URL"));
  const redirected = page.waitForRequest(req => req.isNavigationRequest() && req.url().startsWith(upstream.href));
  await submitWorkforceEmail(page, "workforce-optional-mobile.png");
  expect((await (await redirected).allHeaders()).cookie ?? "").not.toContain("__Host-plystra-oidc");
  await expect(page.locator("#username")).toBeVisible();
  await page.locator("#username").fill(fixture("USER"));
  await page.locator("#password").fill(fixture("PASSWORD"));
  const callbackRequest = page.waitForRequest(req => req.isNavigationRequest() && req.url().startsWith(issuer + "/oidc/upstream?"));
  const callbackResponse = page.waitForResponse(res => res.url().startsWith(issuer + "/oidc/upstream?"));
  await page.locator("#kc-login").click();
  const upstreamCallback = await callbackRequest;
  expect((await callbackResponse).headers()).toMatchObject({
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
  });
  await expect(page.getByRole("heading", { name: "Allow sign-in?" })).toBeVisible();
  await expect(page.getByText("Test RP", { exact: true })).toBeVisible();
  await expect(page.getByText(fixture("EMAIL"), { exact: true })).toBeVisible();
  await expect(page).toHaveURL(issuer + "/oidc/upstream");
  await page.reload();
  await expect(page.getByRole("heading", { name: "Allow sign-in?" })).toBeVisible();

  const other = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    const foreign = await other.newPage();
    await foreign.goto(upstreamCallback.url());
    await expect(foreign.getByRole("heading", { name: "Sign-in unavailable" })).toBeVisible();
    await expect(foreign).toHaveURL(issuer + "/oidc/upstream");
  } finally {
    await other.close();
  }
  const screenshotDirectory = process.env.PLYSTRA_HOSTED_BROWSER_SCREENSHOTS;
  if (screenshotDirectory) {
    const screenshot = optionalWorkforceSignIn ? "workforce-optional-consent.png" : "workforce-consent.png";
    await page.screenshot({ path: join(screenshotDirectory, screenshot) });
  }
  await page.getByRole("button", { name: "Allow sign-in" }).click();
  await expect(page.getByText("Returned to the workforce application.")).toBeVisible();
  expect((await page.context().cookies(issuer)).some(cookie => cookie.name === "__Host-plystra-oidc")).toBe(false);
  expect(pageErrors).toHaveLength(0);
});

if (optionalWorkforceSignIn) {
  test("unavailable organization sign-in leaves the original interaction eligible for password sign-in", async ({ page }) => {
    const start = fixture("URL");
    const upstream = new URL(fixture("IDP")).origin;
    const navigationRequests: string[] = [];
    page.on("request", request => {
      if (request.isNavigationRequest() && new URL(request.url()).origin === upstream) {
        navigationRequests.push(new URL(request.url()).pathname);
      }
    });
    await page.setViewportSize({ width: 375, height: 667 });
    await page.goto(start);
    const email = page.getByLabel("Email address");
    const enterprise = page.getByRole("button", { name: "Sign in with your organization" });
    let interactionURL: string | undefined;
    for (const unavailable of ["employee@unconfigured.example.test", fixture("UNVERIFIED_EMAIL"), fixture("DISABLED_EMAIL")]) {
      await email.fill(unavailable);
      const identified = page.waitForResponse(response => identifiesWorkforceEmail(response.request()));
      await enterprise.click();
      const response = await identified;
      interactionURL ??= response.url();
      expect(response.url()).toBe(interactionURL);
      expect(response.request().postDataJSON()).toMatchObject({ method: "sso" });
      expect(response.status()).toBe(400);
      expect((await response.json()).error.code).toBe("login_required");
      await expect(page.getByRole("alert")).toHaveText(
        "Organization sign-in is unavailable for this email address. Check the address or choose Continue.");
      await expect(email).toHaveValue(unavailable);
      await expect(enterprise).toBeEnabled();
      await expect(page).toHaveURL(start);
    }
    expect(navigationRequests).toHaveLength(0);

    const screenshotDirectory = process.env.PLYSTRA_HOSTED_BROWSER_SCREENSHOTS;
    if (screenshotDirectory) {
      await page.screenshot({ path: join(screenshotDirectory, "workforce-optional-mobile-error.png") });
    }
    await email.fill(fixture("EMAIL"));
    const identified = page.waitForRequest(identifiesWorkforceEmail);
    await email.press("Enter");
    const password = await identified;
    expect(password.url()).toBe(interactionURL);
    expect(password.postDataJSON()).toMatchObject({ method: "password" });
    await expect(page.getByLabel("Password")).toBeVisible();
    await expect(enterprise).toHaveCount(0);
  });
}
