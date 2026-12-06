import { Linter } from "eslint";
import { createHash } from "node:crypto";
const linter = new Linter();
const rules = {
  "no-unreachable": [
    "Unreachable JavaScript code",
    "Move required work before the return or remove unreachable code.",
  ],
  "no-dupe-keys": [
    "Duplicate object key",
    "Keep a single intended value for each key.",
  ],
  "no-duplicate-case": [
    "Duplicate switch case",
    "Review the case values and combine equivalent branches.",
  ],
};
export function checkJavaScript(files, capacity) {
  const findings = [],
    unparsed = [];
  let checked = 0;
  for (const { path, content } of files) {
    if (!/\.(?:[cm]?js|jsx)$/i.test(path)) continue;
    let messages;
    try {
      messages = linter.verify(
        content,
        {
          languageOptions: {
            ecmaVersion: "latest",
            sourceType: path.endsWith(".cjs") ? "commonjs" : "module",
            parserOptions: { ecmaFeatures: { jsx: true } },
          },
          rules: Object.fromEntries(
            Object.keys(rules).map((key) => [key, "error"]),
          ),
        },
        { allowInlineConfig: false },
      );
    } catch {
      unparsed.push(path);
      continue;
    }
    if (messages.some((m) => m.fatal)) {
      unparsed.push(path);
      continue;
    }
    checked++;
    for (const m of messages) {
      if (!Object.hasOwn(rules, m.ruleId)) continue;
      if (findings.length >= capacity)
        return { findings, checked, unparsed, limited: true };
      const [title, fix] = rules[m.ruleId];
      findings.push({
        id: createHash("sha256")
          .update(JSON.stringify([path, m.line, m.column, m.ruleId]))
          .digest("hex")
          .slice(0, 16),
        rule: "eslint-bugs",
        title,
        severity: "Low",
        category: "Code quality",
        cwe: "",
        engine: "ESLint",
        path,
        line: m.line,
        evidence: m.ruleId,
        fix,
        impact:
          "This code pattern can produce behavior different from what the developer intended.",
        classification: "Code review",
      });
    }
  }
  return { findings, checked, unparsed, limited: false };
}
