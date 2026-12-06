import { describe, it, expect, vi } from "vitest";
import { checkJavaScript } from "../server/bugs.js";
import { dependencyReview } from "../server/dependencies.js";
import { analyze, supported, skipReason } from "../server/scanner.js";
import { explain, config, summarize } from "../server/ai.js";
import { authorize } from "../server/github.js";
const scan = (content) => analyze([{ path: "app.js", content }]).findings;
const finding = scan("const cookie = {httpOnly: false}")[0];
describe("deterministic rules", () => {
  it("reports the observed line and accepts the corrected setting", () => {
    expect(scan("\nconst cookie = {httpOnly: false}")[0].line).toBe(2);
    expect(scan("const cookie = {httpOnly: true}")).toEqual([]);
  });
  it("skips commented examples", () =>
    expect(scan("// httpOnly: false")).toEqual([]));
  it("keeps private key contents out of the report", () => {
    const result = scan(
      "-----BEGIN PRIVATE KEY-----\nsynthetic-private-material",
    );
    expect(result).toHaveLength(1);
    expect(JSON.stringify(result)).not.toContain("synthetic-private-material");
  });
  it("does not infer a runtime user from a comment", () =>
    expect(
      analyze([{ path: "Dockerfile", content: "# USER root\nUSER node" }])
        .findings,
    ).toEqual([]));
});
describe("AI boundary", () => {
  it("uses local Ollama by default and sends only catalog fields", async () => {
    const request = vi.fn(async () =>
      Response.json({
        message: { content: '{"explanation":"Enable HttpOnly."}' },
      }),
    );
    const f = { ...finding, path: "UNTRUSTED_PROMPT", evidence: "DO_NOT_SEND" };
    expect(await explain(f, "English", false, {}, request)).toBe(
      "Enable HttpOnly.",
    );
    const [url, { body }] = request.mock.calls[0];
    expect(url).toContain("127.0.0.1:11434/api/chat");
    expect(body).not.toMatch(/UNTRUSTED_PROMPT|DO_NOT_SEND/);
  });
  it("rejects non-loopback Ollama", () =>
    expect(() => config({ OLLAMA_BASE_URL: "https://example.com" })).toThrow());
  const hosted = {
    AI_PROVIDER: "nvidia",
    NVIDIA_MODEL: "configured",
    NVIDIA_API_KEY: "test",
    NVIDIA_FALLBACK_MODEL: "alternate",
  };
  it("requires consent for hosted inference", async () => {
    const request = vi.fn();
    await expect(
      explain(finding, "English", false, hosted, request),
    ).rejects.toThrow();
    expect(request).not.toHaveBeenCalled();
  });
  it("uses configured NVIDIA fallback and validates JSON", async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce(new Response("", { status: 404 }))
      .mockResolvedValueOnce(
        Response.json({
          choices: [
            { message: { content: '{"explanation":"Review this cookie."}' } },
          ],
        }),
      );
    expect(await explain(finding, "English", true, hosted, request)).toContain(
      "cookie",
    );
    expect(JSON.parse(request.mock.calls[1][1].body).model).toBe("alternate");
  });
  it("rejects malformed model output", async () =>
    await expect(
      explain(finding, "English", false, {}, async () =>
        Response.json({ message: { content: "{}" } }),
      ),
    ).rejects.toThrow());
  it("surfaces unavailable inference", async () =>
    await expect(
      explain(finding, "English", false, {}, async () => {
        throw Error("offline");
      }),
    ).rejects.toThrow());
});
it("denies an unauthenticated GitHub source", async () =>
  await expect(authorize(undefined, "owner/repo")).rejects.toThrow("denied"));
it("summarizes actual coverage with no source or repository identifiers in the model request", async () => {
  const mock = vi.fn(async () =>
    Response.json({
      message: { content: '{"explanation":"review"}' },
    }),
  );
  const result = await summarize(
    {
      repo: "PRIVATE_REPO",
      files: 2,
      inventory: 4,
      skipped: 2,
      limited: false,
      controls: ["private-key"],
      findings: [
        { rule: "private-key", path: "PRIVATE_PATH", evidence: "SECRET_VALUE" },
      ],
    },
    "English",
    false,
    {},
    mock,
  );
  expect(result).toContain("2 of 4 files");
  const body = JSON.parse(mock.mock.calls[0][1].body);
  const stats = JSON.parse(body.messages[1].content);
  expect(stats.analyzed).toBe(2);
  expect(stats.checks[0]).toMatchObject({ applied: true, matches: 1 });
  expect(JSON.stringify(body)).not.toMatch(
    /PRIVATE_REPO|PRIVATE_PATH|SECRET_VALUE/,
  );
});

describe("expanded coverage", () => {
  it("checks credentials in all seven previously skipped file types without revealing their values", () => {
    const token = "ghp_" + "X".repeat(36);
    const files = [
      ".gitignore",
      "README.md",
      "START.bat",
      "startup.ps1",
      "start2.bat",
      "index.html",
      "style.css",
    ].map((path) => ({ path, content: "# " + token }));
    expect(files.every((f) => supported(f.path))).toBe(true);
    const report = analyze(files);
    expect(report.findings).toHaveLength(7);
    expect(JSON.stringify(report)).not.toContain(token);
  });
  it("identifies why each metadata limit excludes a file", () => {
    const blob = { mode: "100644", path: "app.js", size: 64 };
    expect(skipReason(blob, 80, 0)).toContain("80-file");
    expect(skipReason(blob, 0, 1048576)).toContain("1 MiB");
    expect(skipReason({ ...blob, mode: "120000" }, 0, 0)).toContain("link");
    expect(skipReason({ ...blob, path: "pic.png" }, 0, 0)).toContain("type");
    expect(skipReason({ ...blob, size: 66000 }, 0, 0)).toContain("64 KiB");
    expect(
      skipReason({ ...blob, path: "package-lock.json", size: 66000 }, 0, 0),
    ).toBe("");
  });
  it("runs fixed ESLint rules and ignores in-file attempts to disable them", () => {
    const { findings, unparsed } = checkJavaScript(
      [
        {
          path: "a.js",
          content:
            "/* eslint-disable */\nconst obj={x:1,x:2};function demo(x){switch(x){case 0:break;case 0:break;}return; x++;}",
        },
        { path: "bad.js", content: "function {error" },
      ],
      20,
    );
    expect(findings.map((f) => f.evidence).sort()).toEqual([
      "no-dupe-keys",
      "no-duplicate-case",
      "no-unreachable",
    ]);
    expect(unparsed).toEqual(["bad.js"]);
  });
  it("deduplicates OSV requests, records matches, and handles lookup failure", async () => {
    const content = JSON.stringify({
      lockfileVersion: 3,
      packages: { "node_modules/demo": { version: "1.0.0" } },
    });
    const files = ["package-lock.json", "inner/package-lock.json"].map(
      (path) => ({ path, content }),
    );
    const request = vi.fn(async () =>
      Response.json({ results: [{ vulns: [{ id: "TEST-123" }] }] }),
    );
    const signal = new AbortController().signal;
    expect((await dependencyReview(files, false, signal, request)).status).toBe(
      "Off",
    );
    expect(request).not.toHaveBeenCalled();
    const report = await dependencyReview(files, true, signal, request);
    expect(report.checked).toBe(1);
    expect(report.matches[0].paths).toHaveLength(2);
    expect(JSON.parse(request.mock.calls[0][1].body).queries).toHaveLength(1);
    expect(
      (
        await dependencyReview(
          files,
          true,
          signal,
          async () => new Response(null, { status: 503 }),
        )
      ).status,
    ).toBe("Incomplete");
  });
});
