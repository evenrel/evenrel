import { expect, test, type Page } from "@playwright/test";
import { join } from "node:path";

function fixture(name: string): string {
  const value = process.env["EVENREL_TEST_" + name];
  if (!value) throw new Error("Missing disposable Auth browser fixture: " + name);
  return value;
}

async function signIn(page: Page, mode: "APPROVE" | "DENY") {
  const reduced = mode === "DENY";
  await page.emulateMedia({ reducedMotion: reduced ? "reduce" : "no-preference" });
  const entryAnimation = reduced ? "none" : "sign-in-arrive";
  const pageErrors: Error[] = [];
  page.on("pageerror", (error) => pageErrors.push(error));
  const response = await page.goto(fixture(mode + "_URL"));
  const headers = response?.headers();
  expect(headers?.["content-type"]).toContain("text/html");
  expect(headers?.["cache-control"]).toBe("no-store");
  expect(headers?.["vary"]?.toLowerCase()).toContain("accept");
  expect(headers?.["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(headers?.["content-security-policy"]).toContain("font-src 'self'");
  expect(headers?.["content-security-policy"]).not.toContain("unsafe-inline");
  await expect(page).toHaveTitle("Sign in · EvenRel");
  await expect(page.getByRole("region", { name: "EvenRel sign-in" })).toBeVisible();
  const wordmark = page.getByText("EvenRel", { exact: true });
  await expect(wordmark).toBeVisible();
  await expect(wordmark).toHaveCSS("font-family", /\bNoto Sans\b/);
  await expect(wordmark).toHaveCSS("font-weight", "900");
  const wordmarkFont = await page.evaluate(async () => {
    const faces = await document.fonts.load('900 1em "Noto Sans"', "EvenRel");
    if (!faces.some(face => face.weight === "900" && face.status === "loaded")) return null;
    return performance.getEntriesByType("resource")
      .map(entry => new URL(entry.name))
      .find(url => url.origin === location.origin && /^\/oidc\/assets\/noto-sans-latin-900-normal-[\w-]+\.woff2$/.test(url.pathname))?.href ?? null;
  });
  expect(wordmarkFont).not.toBeNull();
  expect((await page.request.get(wordmarkFont!)).headers()["content-type"]).toBe("font/woff2");
  const notice = await page.request.get(new URL("/oidc/assets/noto-sans-OFL.txt", page.url()).href);
  expect(await notice.text()).toContain("SIL OPEN FONT LICENSE Version 1.1");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await expect(page.getByText("Example Relying Party")).toBeVisible();
  await expect(page.getByRole("button", { name: "Create an account" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Continue with Example" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue with Example" })).toHaveCSS("animation-name", entryAnimation);
  await expect(page.getByRole("button", { name: "Continue", exact: true })).toBeInViewport({ ratio: 1 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const signInShots = process.env.EVENREL_HOSTED_BROWSER_SCREENSHOTS;
  if (signInShots) {
    await page.screenshot({ path: join(signInShots, mode.toLowerCase() + "-provider.png"), fullPage: true, animations: "disabled" });
  }
  const script = await page.locator("script[src]").getAttribute("src");
  expect(script).toMatch(/^\/oidc\/assets\//);
  for (const plane of ["SERVER_URL", "OPS_URL"]) {
    expect((await page.request.get(fixture(plane) + script)).status()).toBe(404);
    expect((await page.request.get(fixture(plane) + "/oauth/authorize")).status()).toBe(404);
    expect((await page.request.get(fixture(plane) + "/oidc/upstream")).status()).toBe(404);
  }

  const cookies = await page.context().cookies(page.url());
  expect(cookies).toEqual(expect.arrayContaining([expect.objectContaining({
    name: "__Host-evenrel-oidc",
    httpOnly: true,
    secure: true,
    sameSite: "Lax",
    path: "/",
  })]));
  expect(await page.evaluate(() => document.cookie)).not.toContain("__Host-evenrel-oidc");

  await page.getByLabel("Email address").fill(fixture(mode + "_EMAIL"));
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const password = page.getByLabel("Password");
  await expect(password).toBeVisible();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeFocused();
  await expect(page.locator("form")).toHaveCSS("animation-name", entryAnimation);
  await page.keyboard.press("Tab");
  await expect(password).toBeFocused();
  await expect(password).toBeInViewport({ ratio: 1 });
  if (mode === "APPROVE") {
    await password.fill("incorrect-synthetic-password");
    await password.press("Enter");
    await expect(page.getByRole("alert")).toHaveText("Check your password and try again.");
    await expect(page.getByRole("alert")).toHaveCSS("animation-name", entryAnimation);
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
  await expect(page.getByRole("list")).toHaveCSS("animation-name", entryAnimation);
  await expect(page.getByText(fixture(mode + "_EMAIL"), { exact: true })).toBeVisible();
  await expect(page.getByText("Your email address and verification status")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const screenshotDirectory = process.env.EVENREL_HOSTED_BROWSER_SCREENSHOTS;
  if (screenshotDirectory) {
    await page.screenshot({ path: join(screenshotDirectory, mode.toLowerCase() + "-consent.png"), animations: "disabled" });
  }

  await page.getByRole("button", { name: mode === "APPROVE" ? "Allow sign-in" : "Deny" }).click();
  await expect(page.getByText("Returned to the relying party.")).toBeVisible();
  expect(page.url().startsWith(fixture("RP_CALLBACK") + "?")).toBe(true);
  expect((await page.context().cookies(fixture(mode + "_URL"))).some(cookie => cookie.name === "__Host-evenrel-oidc")).toBe(false);
  expect(pageErrors).toHaveLength(0);
}

test("desktop password and TOTP sign-in approves at the relying party", async ({ page }) => {
  await signIn(page, "APPROVE");
});

test("mobile password sign-in denies at the relying party", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 });
  await signIn(page, "DENY");
});

test("the hosted shell explains how to restart on an unmatched path", async ({ page }) => {
  await page.addInitScript(() => history.replaceState(null, "", "/oidc/"));
  await page.goto(fixture("DENY_URL"));
  await expect(page.getByRole("heading", { name: "Sign-in unavailable" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveText("Open the application you want to use and start sign-in there.");
  await expect(page.getByRole("textbox")).toHaveCount(0);
});

test("installed providers preserve the hosted interaction and require a compatible request", async ({ page }) => {
  const entry = new URL(fixture("DENY_URL"));
  entry.searchParams.set("state", crypto.randomUUID());
  entry.searchParams.set("max_age", "0");
  await page.goto(entry.href);
  await expect(page.getByLabel("Email address")).toBeVisible();
  const button = page.getByRole("button", { name: "Continue with Example" });
  await expect(button).toHaveCount(0);
  entry.searchParams.delete("max_age");
  entry.searchParams.set("state", crypto.randomUUID());
  await page.goto(entry.href);
  await page.route("https://id.example.org/**", (route) => route.fulfill({ status: 200, body: "Provider reached" }));
  await button.click();
  await expect(page.getByText("Provider reached")).toBeVisible();
  const destination = new URL(page.url());
  expect(destination.pathname).toBe("/authorize");
  expect(destination.searchParams.get("code_challenge_method")).toBe("S256");
  expect(destination.searchParams.has("client_secret")).toBe(false);
  const callback = new URL(destination.searchParams.get("redirect_uri")!);
  expect(callback.origin).toBe(entry.origin);
  expect(callback.pathname).toMatch(/^\/oidc\/providers\/[a-f0-9-]{36}\/callback$/);
  callback.searchParams.set("code", "unused");
  callback.searchParams.set("state", "a".repeat(43));
  await page.goto(callback.href);
  await expect(page.getByRole("alert")).toBeVisible();
  expect(new URL(page.url()).search).toBe("");
});
