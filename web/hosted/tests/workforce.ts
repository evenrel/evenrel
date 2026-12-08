import { expect, type Page, type Request } from "@playwright/test";
import { join } from "node:path";

export const optionalWorkforceSignIn = process.env.PLYSTRA_TEST_WORKFORCE_FORCE_SSO === "false";

export function fixture(name: string): string {
  const value = process.env["PLYSTRA_TEST_WORKFORCE_" + name];
  if (!value) throw new Error("Missing workforce browser fixture: " + name);
  return value;
}

export function identifiesWorkforceEmail(request: Request): boolean {
  return request.method() === "POST" && request.url().endsWith("/identify")
    && request.url().startsWith(new URL(fixture("URL")).origin + "/v1/auth/oidc-interactions/");
}

export async function submitWorkforceEmail(page: Page, screenshotName: string): Promise<void> {
  const email = page.getByLabel("Email address");
  const continueButton = page.getByRole("button", { name: "Continue", exact: true });
  await email.fill(fixture("EMAIL"));
  const identified = page.waitForRequest(identifiesWorkforceEmail);
  if (optionalWorkforceSignIn) {
    const enterprise = page.getByRole("button", { name: "Sign in with your organization" });
    await expect(enterprise).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await email.press("Tab");
    await expect(continueButton).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(enterprise).toBeFocused();
    const screenshotDirectory = process.env.PLYSTRA_HOSTED_BROWSER_SCREENSHOTS;
    if (screenshotDirectory) {
      await page.screenshot({ path: join(screenshotDirectory, screenshotName) });
    }
    await page.keyboard.press("Enter");
  } else {
    await continueButton.click();
  }
  expect((await identified).postDataJSON().method).toBe(optionalWorkforceSignIn ? "sso" : "password");
}
