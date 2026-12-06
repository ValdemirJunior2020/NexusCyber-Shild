import { test, expect } from "@playwright/test";
const origin = "http://127.0.0.1:18942";
test("audit, evidence, export, offline AI, persistence and owner isolation", async ({
  page,
  browser,
}) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Security overview" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "New audit", exact: true })
    .last()
    .click();
  await page.getByRole("button", { name: "Start audit" }).click();
  await expect(
    page.getByText("Container explicitly runs as root"),
  ).toBeVisible();
  await expect(page.getByText("HttpOnly explicitly disabled")).toBeVisible();
  await page.getByRole("button", { name: "Explain finding" }).first().click();
  await expect(page.getByRole("alert")).toContainText("Analyst unavailable");
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON" }).click();
  expect((await downloading).suggestedFilename()).toMatch(/\.json$/);
  await page.reload();
  await page
    .getByRole("button", { name: "Audit history", exact: true })
    .click();
  await expect(page.getByText("training/session-service")).toBeVisible();
  const [audit] = await (await page.request.get("/api/audits")).json();
  const stranger = await browser.newContext({ baseURL: origin });
  expect(await (await stranger.request.get("/api/audits")).json()).toEqual([]);
  expect(
    (
      await stranger.request.delete("/api/audits/" + audit.id, {
        headers: { origin },
      })
    ).status(),
  ).toBe(404);
  expect(
    (
      await stranger.request.post("/api/audits/" + audit.id + "/explain", {
        headers: { origin },
        data: {},
      })
    ).status(),
  ).toBe(404);
  expect(
    (
      await page.request.delete("/api/audits/" + audit.id, {
        headers: { origin: "https://example.org" },
      })
    ).status(),
  ).toBe(403);
  expect(
    (await stranger.request.get("/api/refs?repo=private/example")).status(),
  ).toBe(403);
  await stranger.close();
});
test("mobile navigation and theme", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto("/");
  await page.getByRole("button", { name: "Toggle navigation" }).click();
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(page.getByText("Analyst configuration")).toBeVisible();
  await page.getByRole("button", { name: "Toggle color theme" }).click();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
});

test("GitHub flow with replayed provider responses pins commits, restricts access and cancels a running scan", async ({
  request,
}) => {
  const scope = {
    repo: "training-owner/service",
    branch: "main",
    sha: "a".repeat(40),
  };
  const login = await request.get("/api/login", { maxRedirects: 0 });
  const state = new URL(login.headers().location).searchParams.get("state");
  expect(
    (
      await request.get("/api/callback?code=test&state=" + state, {
        maxRedirects: 0,
      })
    ).status(),
  ).toBe(302);
  expect(
    (await request.get("/api/refs?repo=outside/installation")).status(),
  ).toBe(403);
  expect(
    (
      await request.post("/api/audits", {
        headers: { origin },
        data: { ...scope, sha: "b".repeat(40) },
      })
    ).status(),
  ).toBe(403);
  const run = async () => {
    const response = await request.post("/api/audits", {
      headers: { origin },
      data: scope,
    });
    expect(response.status()).toBe(202);
    return (await response.json()).id;
  };
  const first = await run();
  const report = async (id) =>
    (await (await request.get("/api/audits")).json()).find((a) => a.id === id);
  await expect.poll(async () => (await report(first)).status).toBe("complete");
  expect(await report(first)).toMatchObject({
    sha: scope.sha,
    files: 1,
    skipped: 1,
    skippedFiles: [{ path: "link.js", reason: "Non-regular file (link)" }],
    findings: [{ path: "server.js", line: 1 }],
  });
  const second = await run();
  expect(
    (
      await request.post("/api/audits/" + second + "/cancel", {
        headers: { origin },
      })
    ).status(),
  ).toBe(204);
  await expect
    .poll(async () => (await report(second)).status)
    .toBe("cancelled");
});

test("paste a repository from either page and select it for audit", async ({
  page,
}) => {
  const name = "ValdemirJunior2020/the-good-Side";
  await page.route("**/api/repos", (route) =>
    route.fulfill({
      json: [
        { name: "training/session-service", branch: "main", training: true },
        { name, branch: "main" },
      ],
    }),
  );
  await page.route("**/api/refs?**", (route) =>
    route.fulfill({
      json: new URL(route.request().url()).searchParams.has("branch")
        ? [{ sha: "b".repeat(40), title: "Selected commit" }]
        : ["main"],
    }),
  );
  await page.goto("/");
  await page.getByRole("button", { name: "Repositories", exact: true }).click();
  await page
    .getByLabel("GitHub repository link")
    .fill("https://github.com/" + name + ".git");
  await page.getByRole("button", { name: "Use repository" }).click();
  await expect(
    page.getByRole("combobox", { name: "Repository", exact: true }),
  ).toHaveValue(name);
  const start = page.getByRole("button", { name: "Start audit" });
  await expect(start).toBeEnabled();
  await page
    .getByLabel("GitHub repository link")
    .fill("https://example.org/a/b");
  await page.getByRole("button", { name: "Use repository" }).click();
  await expect(page.getByRole("alert")).toContainText("Paste a GitHub");
  await expect(start).toBeDisabled();
  await page.getByLabel("GitHub repository link").fill(name);
  await page.getByRole("button", { name: "Use repository" }).click();
  await expect(start).toBeEnabled();
});

test("saved zero-finding report shows coverage, checks and the automatic analyst readout", async ({
  page,
}) => {
  const audit = {
    id: "saved",
    repo: "example/news",
    branch: "main",
    sha: "a".repeat(40),
    date: "2026-12-05T12:00:00Z",
    status: "complete",
    stage: "Report ready",
    files: 48,
    inventory: 69,
    skipped: 21,
    controls: ["private-key", "cookie-httponly"],
    findings: [],
    limited: false,
  };
  await page.route("**/api/audits", (route) =>
    route.fulfill({ json: [audit] }),
  );
  await page.route("**/api/audits/saved/summary", (route) =>
    route.fulfill({
      json: {
        explanation: "The two applied checks found no matches in 48 files.",
      },
    }),
  );
  await page.goto("/");
  await page.getByRole("button", { name: /example\/news/ }).click();
  await expect(
    page.getByRole("heading", { name: "No findings detected" }),
  ).toBeVisible();
  await expect(page.getByText("70%", { exact: true })).toBeVisible();
  await expect(page.getByText("48 of 69")).toBeVisible();
  await expect(page.getByText("Untested", { exact: true })).toBeVisible();
  await expect(
    page.getByText("The two applied checks found no matches in 48 files."),
  ).toBeVisible();
  await page.setViewportSize({ width: 375, height: 812 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
});
