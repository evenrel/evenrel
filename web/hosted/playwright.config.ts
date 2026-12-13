import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  use: {
    channel: process.env.EVENREL_TEST_BROWSER_CHANNEL || undefined,
    ignoreHTTPSErrors: true,
  },
});
