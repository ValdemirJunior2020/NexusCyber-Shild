import { describe, it, expect, vi } from "vitest";
import { analyze } from "../server/scanner.js";
import { explain, config } from "../server/ai.js";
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
