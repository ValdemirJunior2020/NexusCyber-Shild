import { defineConfig } from "@playwright/test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const baseURL = "http://127.0.0.1:18942";
export default defineConfig({
  testDir: "tests",
  testMatch: "**/*.spec.js",
  workers: 1,
  use: {
    baseURL,
    launchOptions: { executablePath: process.env.CHROMIUM_PATH || undefined },
  },
  webServer: {
    command: "node --import ./tests/github-replay.js server/index.js",
    url: baseURL,
    env: {
      PORT: "18942",
      GITHUB_CLIENT_ID: "fixture-client",
      GITHUB_CLIENT_SECRET: "fixture-secret",
      APP_ORIGIN: baseURL,
      DATA_DIR: mkdtempSync(join(tmpdir(), "nexus-test-")),
      AI_PROVIDER: "ollama",
      OLLAMA_BASE_URL: "http://127.0.0.1:1",
    },
    reuseExistingServer: false,
  },
});
