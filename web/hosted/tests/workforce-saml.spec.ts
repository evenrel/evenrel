import { expect, test } from "@playwright/test";

function fixture(name: string): string {
  const value = process.env["PLYSTRA_TEST_WORKFORCE_" + name];
  if (!value) throw new Error("Missing workforce browser fixture: " + name);
  return value;
}

test("signs in at Keycloak with SAML and resumes the original Auth consent", async ({ page, browser }) => {
  const issuer = new URL(fixture("URL")).origin;
  const upstream = new URL(fixture("IDP") + "/protocol/saml");
  expect(upstream.hostname).not.toBe(new URL(issuer).hostname);

  const pageErrors: Error[] = [];
  page.on("pageerror", error => pageErrors.push(error));
  const authorizationPage = await page.goto(fixture("URL"));
  expect(authorizationPage?.headers()["content-security-policy"]).toContain("form-action https:");
  await page.getByLabel("Email address").fill(fixture("EMAIL"));
  const upstreamNavigation = page.waitForRequest(request =>
    request.isNavigationRequest() && request.url().split("?")[0] === upstream.href, { timeout: 10_000 });
  await page.getByRole("button", { name: "Continue" }).click();
  const navigation = await upstreamNavigation;
  expect(navigation.method()).toBe(fixture("SAML_METHOD"));
  expect(((await navigation.allHeaders()).cookie ?? "").includes("__Host-plystra-oidc")).toBe(false);
  const start = navigation.method() === "POST"
    ? new URLSearchParams(navigation.postData() ?? "")
    : new URL(navigation.url()).searchParams;
  expect(start.getAll("SAMLRequest").length).toBe(1);
  expect(start.getAll("RelayState").length).toBe(1);

  await page.locator("#username").fill(fixture("USER"));
  await page.locator("#password").fill(fixture("PASSWORD"));
  const acsPrefix = issuer + "/oidc/upstream/saml/";
  const acsResponse = page.waitForResponse(response => response.url().startsWith(acsPrefix));
  const completeRequest = page.waitForRequest(request =>
    request.url().startsWith(issuer + "/v1/auth/oidc-interactions/") && request.url().endsWith("/sso/saml/complete"));
  await page.locator("#kc-login").click();
  const acs = await acsResponse;
  expect(acs.status()).toBe(303);
  expect(acs.request().method()).toBe("POST");
  const acsHeaders = await acs.request().allHeaders();
  expect(acsHeaders["sec-fetch-site"]).toBe("cross-site");
  expect(acsHeaders["sec-fetch-mode"]).toBe("navigate");
  expect((acsHeaders.cookie ?? "").includes("__Host-plystra-oidc")).toBe(false);
  expect(acs.headers()).toMatchObject({ "cache-control": "no-store", "referrer-policy": "no-referrer" });
  const resume = new URL(acs.headers().location, issuer);
  expect(resume.origin).toBe(issuer);
  expect(resume.pathname).toBe("/oidc/upstream");
  expect(resume.search === "").toBe(true);
  const resumeFields = new URLSearchParams(resume.hash.slice(1));
  expect([...resumeFields.keys()]).toEqual(["interaction"]);

  const confirmation = await completeRequest;
  expect(confirmation.method()).toBe("POST");
  expect(confirmation.postData() === null).toBe(true);
  expect(confirmation.url()).toBe(
    issuer + "/v1/auth/oidc-interactions/" + resumeFields.get("interaction") + "/sso/saml/complete");
  const confirmationHeaders = await confirmation.allHeaders();
  expect(confirmationHeaders.origin).toBe(issuer);
  expect((confirmationHeaders.cookie ?? "").includes("__Host-plystra-oidc")).toBe(true);
  await expect(page.getByRole("heading", { name: "Allow sign-in?" })).toBeVisible();
  await expect(page.getByText(fixture("EMAIL"), { exact: true })).toBeVisible();
  await expect(page).toHaveURL(issuer + "/oidc/upstream");
  const returnPage = await page.reload();
  expect(returnPage?.headers()["content-security-policy"]).toContain("form-action 'none'");
  await expect(page.getByRole("heading", { name: "Allow sign-in?" })).toBeVisible();

  const mixed = new URL(resume);
  mixed.search = "?code=unexpected&state=unexpected";
  await page.goto(mixed.href);
  await expect(page.getByRole("heading", { name: "Sign-in unavailable" })).toBeVisible();
  await expect(page).toHaveURL(issuer + "/oidc/upstream");
  await page.reload();
  await expect(page.getByRole("heading", { name: "Allow sign-in?" })).toBeVisible();

  const other = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    const foreign = await other.newPage();
    await foreign.goto(resume.href);
    await expect(foreign.getByRole("heading", { name: "Sign-in unavailable" })).toBeVisible();
    await expect(foreign).toHaveURL(issuer + "/oidc/upstream");
  } finally {
    await other.close();
  }

  await page.getByRole("button", { name: "Allow sign-in" }).click();
  await expect(page.getByText("Returned to the workforce application.")).toBeVisible();
  expect((await page.context().cookies(issuer)).some(cookie => cookie.name === "__Host-plystra-oidc")).toBe(false);
  expect(pageErrors).toHaveLength(0);
});
