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
  return infer(messages, consent, env, request);
}

export async function summarize(
  report,
  lang,
  consent,
  env = process.env,
  request = fetch,
) {
  const rules = {
    "private-key": "Private key headers",
    "cookie-httponly": "HttpOnly explicitly disabled",
    "container-root": "Explicit root container user",
    "credential-token": "Credential token patterns",
    "eslint-bugs": "ESLint bug checks",
    osv: "npm advisory matches",
  };
  const stats = {
    analyzed: report.files,
    inventoried: report.inventory,
    skipped: report.skipped,
    findingCount: report.findings.length,
    findingLimitReached: report.limited,
    checks: Object.entries(rules).map(([id, name]) => ({
      name,
      applied: report.controls.includes(id),
      matches: report.findings.filter((f) => f.rule === id).length,
    })),
  };
  const actions = {
    review: [
      "Review the highest-severity finding and its code location first.",
      "Revise primeiro a ocorrência mais grave e o trecho de código indicado.",
      "Revisa primero el hallazgo más grave y su ubicación en el código.",
    ],
    skipped: [
      "Review which skipped files belong in the next audit.",
      "Verifique quais arquivos ignorados devem entrar na próxima auditoria.",
      "Revisa qué archivos omitidos conviene incluir en la próxima auditoría.",
    ],
    dependencies: [
      "Check dependency versions against known advisories in a separate review.",
      "Compare as versões das dependências com os avisos de segurança em uma revisão separada.",
      "Compara las versiones de las dependencias con los avisos de seguridad en una revisión aparte.",
    ],
    followup: [
      "Repeat this audit after the next code change to compare findings.",
      "Repita a auditoria após a próxima alteração para comparar as ocorrências.",
      "Repite la auditoría tras el próximo cambio para comparar los hallazgos.",
    ],
  };
  const choices = stats.findingCount
    ? ["review", "followup"]
    : ["dependencies", "followup"];
  if (stats.skipped) choices.push("skipped");
  const selected = await infer(
    [
      {
        role: "system",
        content:
          "Prioritize one defensive next step for a beginner based on these observed scan results. Return JSON with the field explanation set to one of these action IDs: " +
          choices.join(", ") +
          ". review means review highest severity finding; skipped means review omitted files; dependencies means check dependency advisories separately; followup means rerun after code changes.",
      },
      { role: "user", content: JSON.stringify(stats) },
    ],
    consent,
    env,
    request,
    choices,
  );
  if (!choices.includes(selected)) throw Error("Unsupported summary action.");
  const index = ["English", "Português", "Español"].indexOf(lang);
  const { analyzed, inventoried, skipped, findingCount } = stats;
  const scope = [
    `The scanner analyzed ${analyzed} of ${inventoried} files and skipped ${skipped}. Findings recorded: ${findingCount}. Next step: `,
    `A auditoria analisou ${analyzed} de ${inventoried} arquivos e ignorou ${skipped}. Ocorrências registradas: ${findingCount}. Próximo passo: `,
    `La auditoría analizó ${analyzed} de ${inventoried} archivos y omitió ${skipped}. Hallazgos registrados: ${findingCount}. Siguiente paso: `,
  ];
  return scope[index] + actions[selected][index];
}
async function infer(messages, consent, env, request, choices) {
  const c = config(env);
  if (c.hosted && (!consent || !c.key || !c.model))
    throw Error("NVIDIA requires consent, a model and a server-side key.");
  // Only scanner-authored catalog fields enter inference. Paths, source, tokens and user prompts never enter messages.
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
            format: {
              type: "object",
              properties: {
                explanation: choices
                  ? { type: "string", enum: choices }
                  : { type: "string" },
              },
              required: ["explanation"],
              additionalProperties: false,
            },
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
