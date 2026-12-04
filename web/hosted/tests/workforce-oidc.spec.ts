import { expect, test } from "@playwright/test";
import { join } from "node:path";

function fixture(name: string): string {
  const value = process.env["PLYSTRA_TEST_WORKFORCE_" + name];
  if (!value) throw new Error("Missing workforce browser fixture: " + name);
  return value;
}

test("verified workforce email signs in at Keycloak and resumes Auth consent", async ({ page, browser }) => {
  const issuer = new URL(fixture("URL")).origin;
  const upstream = new URL(fixture("IDP"));
  expect(upstream.hostname).not.toBe(new URL(issuer).hostname);
  const pageErrors: Error[] = [];
  page.on("pageerror", error => pageErrors.push(error));
  await page.goto(fixture("URL"));
  await page.getByLabel("Email address").fill(fixture("EMAIL"));
  const redirected = page.waitForRequest(req => req.isNavigationRequest() && req.url().startsWith(upstream.href));
  await page.getByRole("button", { name: "Continue" }).click();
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
    await page.screenshot({ path: join(screenshotDirectory, "workforce-consent.png") });
  }
  await page.getByRole("button", { name: "Allow sign-in" }).click();
  await expect(page.getByText("Returned to the workforce application.")).toBeVisible();
  expect((await page.context().cookies(issuer)).some(cookie => cookie.name === "__Host-plystra-oidc")).toBe(false);
  expect(pageErrors).toHaveLength(0);
});
