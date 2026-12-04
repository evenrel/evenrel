import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  use: {
    channel: process.env.PLYSTRA_TEST_BROWSER_CHANNEL || undefined,
    ignoreHTTPSErrors: true,
  },
});
