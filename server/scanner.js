import { createHash } from "node:crypto";

import { isNpmLock } from "./dependencies.js";
const rules = [
  {
    id: "credential-token",
    title: "Possible credential in source",
    category: "Secrets",
    severity: "High",
    cwe: "CWE-798",
    applies: () => true,
    match:
      /\b(?:gh[pousr]_[A-Za-z0-9]{36}|npm_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{24,})\b/,
    evidence: "[credential pattern redacted]",
    fix: "Verify the match privately, rotate any active credential and remove it from source.",
    impact:
      "An exposed active token may grant access under the token owner's permissions.",
  },

  {
    id: "container-root",
    title: "Container explicitly runs as root",
    category: "Infrastructure",
    severity: "Medium",
    cwe: "CWE-250",
    applies: (p) => /(^|\/)Dockerfile(?:\.[\w-]+)?$/i.test(p),
    match: /^\s*USER\s+(?:root|0)(?:[:\s]|$)/i,
    evidence: "USER root or UID 0",
    fix: "Select a non-root runtime user and verify required file permissions.",
    impact:
      "A compromised process could modify resources writable by the container root user.",
  },
  {
    id: "cookie-httponly",
    title: "HttpOnly explicitly disabled",
    category: "Session security",
    severity: "Medium",
    cwe: "CWE-1004",
    applies: (p) => /\.[cm]?[jt]sx?$/i.test(p),
    match: /\bhttpOnly\s*:\s*false\b/,
    evidence: "httpOnly: false",
    fix: "Enable httpOnly on session cookies. Verify the Set-Cookie header in a test.",
    impact:
      "If the setting reaches a session cookie, scripts running in the same origin can read its value.",
  },
  {
    id: "private-key",
    title: "Private key header in source",
    category: "Secrets",
    severity: "High",
    cwe: "CWE-321",
    applies: () => true,
    match: /^\s*-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
    evidence: "[private key marker redacted]",
    fix: "Check ownership, rotate any active key and move it into a secret manager.",
    impact:
      "A valid exposed private key could allow impersonation of its owner.",
  },
];
export const limits = { files: 80, bytes: 65536, total: 1048576 };
export const supported = (p) =>
  /\.(?:[cm]?[jt]sx?|pem|key|env|conf|ya?ml|json|txt|ps1|psm1|bat|cmd|html?|css|md|sh|py|rb|go|java|php)$|(?:^|\/)(?:\.gitignore|Dockerfile(?:\.[\w-]+)?|\.env(?:\.[\w-]+)?)$/i.test(
    p,
  );
export function skipReason(blob, count, bytes) {
  if (!["100644", "100755"].includes(blob.mode))
    return "Non-regular file (link)";
  if (!supported(blob.path)) return "Unsupported file type";
  const cap = isNpmLock(blob.path) ? 524288 : limits.bytes;
  if (blob.size > cap) return "Exceeds " + cap / 1024 + " KiB file limit";
  if (count >= limits.files) return "80-file audit limit";
  if (bytes + blob.size > limits.total) return "1 MiB audit limit";
  return "";
}
export function analyze(files) {
  const findings = [],
    controls = new Set();
  for (const { path, content } of files) {
    const lines = content.split(/\r?\n/);
    for (const rule of rules.filter((r) => r.applies(path))) {
      controls.add(rule.id);
      for (const [index, line] of lines.entries()) {
        if (
          !rule.match.test(line) ||
          (rule.category !== "Secrets" && /^\s*(?:\/\/|\*|#)/.test(line))
        )
          continue;
        const { id, title, category, severity, cwe, evidence, fix, impact } =
          rule;
        findings.push({
          id: createHash("sha256")
            .update(JSON.stringify([path, index + 1, id]))
            .digest("hex")
            .slice(0, 16),
          rule: id,
          title,
          category,
          severity,
          cwe,
          path,
          line: index + 1,
          evidence,
          fix,
          impact,
          classification: "Requires manual verification",
          engine: "CyberShield static rules",
        });
        if (findings.length >= 500)
          return { findings, controls: [...controls], limited: true };
      }
    }
  }
  return { findings, controls: [...controls], limited: false };
}
