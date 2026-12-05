import { z } from "zod";
export function config(env = process.env) {
  const hosted = env.AI_PROVIDER === "nvidia";
  const base = hosted
    ? env.NVIDIA_BASE_URL || "https://integrate.api.nvidia.com/v1"
    : env.OLLAMA_BASE_URL || "http://127.0.0.1:11434";
  const url = new URL(base);
  if (
    hosted
      ? url.origin !== "https://integrate.api.nvidia.com"
      : !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)
  )
    throw Error("Unsupported AI endpoint");
  return {
    hosted,
    base: base.replace(/\/$/, ""),
    model: hosted ? env.NVIDIA_MODEL : env.OLLAMA_MODEL || "qwen3:8b",
    key: env.NVIDIA_API_KEY,
    fallback: env.NVIDIA_FALLBACK_MODEL,
  };
}
export async function explain(
  finding,
  lang,
  consent,
  env = process.env,
  request = fetch,
) {
  const c = config(env);
  if (c.hosted && (!consent || !c.key || !c.model))
    throw Error("NVIDIA requires consent, a model and a server-side key.");
  // Only scanner-authored catalog fields enter inference. Paths, source, tokens and user prompts never enter messages.
  const messages = [
    {
      role: "system",
      content:
        "Explain the supplied static rule in " +
        lang +
        ". Return JSON with one string field explanation. Focus on defensive remediation. Do not assert a breach.",
    },
    {
      role: "user",
      content: JSON.stringify({
        title: finding.title,
        impact: finding.impact,
        fix: finding.fix,
      }),
    },
  ];
  const budget = Math.min(
    1500,
    Math.max(100, Number(env.AI_MAX_TOKENS) || 500),
  );
  for (const model of new Set([
    c.model,
    ...(c.hosted && c.fallback ? [c.fallback] : []),
  ])) {
    for (let i = 0; i < 2; i++) {
      const body = c.hosted
        ? {
            model,
            messages,
            max_tokens: budget,
            response_format: { type: "json_object" },
          }
        : {
            model,
            messages,
            stream: false,
            think: false,
            format: "json",
            options: { num_predict: budget },
          };
      const res = await request(
        c.base + (c.hosted ? "/chat/completions" : "/api/chat"),
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(c.hosted ? { Authorization: "Bearer " + c.key } : {}),
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(60000),
        },
      );
      if (res.ok) {
        const data = await res.json();
        return z
          .object({ explanation: z.string().trim().min(1).max(8000) })
          .parse(
            JSON.parse(
              c.hosted ? data.choices[0].message.content : data.message.content,
            ),
          ).explanation;
      }
      if (res.status !== 429 && res.status < 500) break;
      await new Promise((r) => setTimeout(r, 300 * 2 ** i));
    }
  }
  throw Error("AI unavailable. The static report is still available.");
}
