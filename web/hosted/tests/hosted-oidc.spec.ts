import { expect, test, type Page } from "@playwright/test";
import { join } from "node:path";

function fixture(name: string): string {
  const value = process.env["PLYSTRA_TEST_" + name];
  if (!value) throw new Error("Missing disposable Auth browser fixture: " + name);
  return value;
}

async function signIn(page: Page, mode: "APPROVE" | "DENY") {
  const pageErrors: Error[] = [];
  page.on("pageerror", (error) => pageErrors.push(error));
  const response = await page.goto(fixture(mode + "_URL"));
  const headers = response?.headers();
  expect(headers?.["content-type"]).toContain("text/html");
  expect(headers?.["cache-control"]).toBe("no-store");
  expect(headers?.["vary"]?.toLowerCase()).toContain("accept");
  expect(headers?.["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(headers?.["content-security-policy"]).not.toContain("unsafe-inline");
  await expect(page).toHaveTitle("Sign in · EvenRel");
  await expect(page.getByRole("region", { name: "EvenRel sign-in" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await expect(page.getByText("Example Relying Party")).toBeVisible();
  await expect(page.getByRole("button", { name: "Create an account" })).toHaveCount(0);
  const script = await page.locator("script[src]").getAttribute("src");
  expect(script).toMatch(/^\/oidc\/assets\//);
  for (const plane of ["SERVER_URL", "OPS_URL"]) {
    expect((await page.request.get(fixture(plane) + script)).status()).toBe(404);
    expect((await page.request.get(fixture(plane) + "/oauth/authorize")).status()).toBe(404);
    expect((await page.request.get(fixture(plane) + "/oidc/upstream")).status()).toBe(404);
  }

  const cookies = await page.context().cookies(page.url());
  expect(cookies).toEqual(expect.arrayContaining([expect.objectContaining({
    name: "__Host-plystra-oidc",
    httpOnly: true,
    secure: true,
    sameSite: "Lax",
    path: "/",
  })]));
  expect(await page.evaluate(() => document.cookie)).not.toContain("__Host-plystra-oidc");

  await page.getByLabel("Email address").fill(fixture(mode + "_EMAIL"));
  await page.getByRole("button", { name: "Continue" }).click();
  const password = page.getByLabel("Password");
  if (mode === "APPROVE") {
    await password.fill("incorrect-synthetic-password");
    await password.press("Enter");
    await expect(page.getByRole("alert")).toHaveText("Check your password and try again.");
    await expect(password).toHaveValue("");
  }
  await password.fill(fixture(mode + "_PASSWORD"));
  await password.press("Enter");
  if (mode === "APPROVE") {
    await expect(page.getByRole("heading", { name: "Verify it’s you" })).toBeVisible();
    await page.getByLabel("Verification code").fill(fixture("APPROVE_TOTP"));
    await page.getByRole("button", { name: "Verify code" }).click();
  }
  await expect(page.getByRole("heading", { name: "Allow sign-in?" })).toBeVisible();
  await expect(page.getByText(fixture(mode + "_EMAIL"), { exact: true })).toBeVisible();
  await expect(page.getByText("Your email address and verification status")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const screenshotDirectory = process.env.PLYSTRA_HOSTED_BROWSER_SCREENSHOTS;
  if (screenshotDirectory) {
    await page.screenshot({ path: join(screenshotDirectory, mode.toLowerCase() + "-consent.png") });
  }

  await page.getByRole("button", { name: mode === "APPROVE" ? "Allow sign-in" : "Deny" }).click();
  await expect(page.getByText("Returned to the relying party.")).toBeVisible();
  expect(page.url().startsWith(fixture("RP_CALLBACK") + "?")).toBe(true);
  expect((await page.context().cookies(fixture(mode + "_URL"))).some(cookie => cookie.name === "__Host-plystra-oidc")).toBe(false);
  expect(pageErrors).toHaveLength(0);
}

test("desktop password and TOTP sign-in approves at the relying party", async ({ page }) => {
  await signIn(page, "APPROVE");
});

test("mobile password sign-in denies at the relying party", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 });
  await signIn(page, "DENY");
});
