import "dotenv/config";
import { checkJavaScript } from "./bugs.js";
import { dependencyReview, isNpmLock } from "./dependencies.js";
import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import { DatabaseSync } from "node:sqlite";
import { mkdirSync, readdirSync, readFileSync } from "node:fs";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import { analyze, skipReason, supported } from "./scanner.js";
import { github, authorize, commits, repositories } from "./github.js";
import { config, explain, summarize } from "./ai.js";

const app = express(),
  port = Number(process.env.PORT || 8792),
  origin = process.env.APP_ORIGIN || "http://127.0.0.1:" + port;
const dir = process.env.DATA_DIR || "data";
mkdirSync(dir, { recursive: true, mode: 0o700 });
const db = new DatabaseSync(dir + "/audits.sqlite");
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS audits(id TEXT PRIMARY KEY,owner TEXT NOT NULL,report TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS owner_idx ON audits(owner);
CREATE TABLE IF NOT EXISTS training_sessions(digest TEXT PRIMARY KEY, owner TEXT NOT NULL, expires INTEGER NOT NULL);`);
const sessions = new Map(),
  jobs = new Map(),
  ttl = 8 * 3600000;
const fixture = "training/session-service",
  fixtureDir = new URL("../fixtures/training/", import.meta.url);
const fixtureSha = readFileSync(
  new URL("../fixtures/training.sha", import.meta.url),
  "utf8",
).trim();
const touchReport = db.prepare("INSERT OR REPLACE INTO audits VALUES (?,?,?)");
const owned = db.prepare("SELECT report FROM audits WHERE id=? AND owner=?");
function save(owner, report) {
  touchReport.run(report.id, owner, JSON.stringify(report));
}
for (const row of db.prepare("SELECT owner,report FROM audits").all()) {
  const r = JSON.parse(row.report);
  if (r.status === "running")
    save(row.owner, { ...r, status: "interrupted", stage: "Server restarted" });
}
app.disable("x-powered-by");
app.use((req, res, next) => {
  if (req.get("host") !== new URL(origin).host) return res.sendStatus(403);
  next();
});
app.use(
  helmet({
    strictTransportSecurity: origin.startsWith("https:") ? undefined : false,
    contentSecurityPolicy: {
      directives: {
        "upgrade-insecure-requests": origin.startsWith("https:") ? [] : null,
      },
    },
  }),
);
app.use(
  "/api",
  rateLimit({ windowMs: 60000, limit: 150 }),
  express.json({ limit: "4kb" }),
  (req, res, next) => {
    res.set("Cache-Control", "no-store");
    if (!["GET", "HEAD"].includes(req.method) && req.get("origin") !== origin)
      return res.sendStatus(403);
    const raw = (req.headers.cookie || "").match(
      /(?:^|; *)nexus=([a-f0-9]{64})(?:;|$)/,
    )?.[1];
    let s = sessions.get(raw);
    if (raw && !s) {
      const row = db
        .prepare(
          "SELECT owner, expires FROM training_sessions WHERE digest=? AND expires>?",
        )
        .get(digest(raw), Date.now());
      if (row) {
        s = { key: raw, owner: row.owner, until: row.expires };
        sessions.set(raw, s);
      }
    }
    if (!s || s.until < Date.now()) {
      if (raw) sessions.delete(raw);
      s = newSession(res);
    }
    req.session = s;
    next();
  },
);
function digest(value) {
  return createHash("sha256").update(value).digest("hex");
}
function newSession(res, training = true) {
  const key = randomBytes(32).toString("hex");
  const s = { key, owner: "local:" + randomUUID(), until: Date.now() + ttl };
  sessions.set(key, s);
  if (training)
    db.prepare("INSERT INTO training_sessions VALUES (?,?,?)").run(
      digest(key),
      s.owner,
      s.until,
    );
  res.cookie("nexus", key, {
    httpOnly: true,
    secure: origin.startsWith("https:"),
    sameSite: "lax",
    maxAge: ttl,
    path: "/",
  });
  return s;
}
setInterval(() => {
  db.prepare(
    "DELETE FROM audits WHERE owner IN (SELECT owner FROM training_sessions WHERE expires<=?)",
  ).run(Date.now());
  db.prepare("DELETE FROM training_sessions WHERE expires<=?").run(Date.now());
  for (const [key, s] of sessions)
    if (s.until < Date.now()) sessions.delete(key);
}, 600000).unref();
app.get("/api/session", (req, res) =>
  res.json({
    user: req.session.login || null,
    githubReady: Boolean(
      process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET,
    ),
    provider: config().hosted ? "NVIDIA Nemotron" : "Ollama",
    model: config().model || null,
  }),
);
app.get("/api/health", async (req, res) => {
  const c = config();
  let inference = "unavailable";
  try {
    const r = await fetch(c.base + (c.hosted ? "/models" : "/api/tags"), {
      headers: c.hosted ? { Authorization: "Bearer " + c.key } : {},
      signal: AbortSignal.timeout(1500),
    });
    if (r.ok) {
      const d = await r.json();
      inference = (c.hosted ? d.data : d.models).some(
        (m) => (m.id || m.name) === c.model,
      )
        ? "ready"
        : "model missing";
    }
  } catch {}
  res.json({
    api: "ready",
    database: db.prepare("SELECT 1 AS ok").get().ok ? "ready" : "unavailable",
    scanner: "ready",
    inference,
  });
});
app.get("/api/login", (req, res) => {
  if (!process.env.GITHUB_CLIENT_ID || !process.env.GITHUB_CLIENT_SECRET)
    return res.status(503).send("Configure GitHub App credentials first.");
  const state = randomBytes(32).toString("hex");
  req.session.oauth = { state, until: Date.now() + 600000 };
  res.redirect(
    "https://github.com/login/oauth/authorize?" +
      new URLSearchParams({
        client_id: process.env.GITHUB_CLIENT_ID,
        state,
        redirect_uri: origin + "/api/callback",
      }),
  );
});
app.get("/api/callback", async (req, res) => {
  const oauth = req.session.oauth;
  delete req.session.oauth;
  if (
    !oauth ||
    oauth.until < Date.now() ||
    req.query.state !== oauth.state ||
    typeof req.query.code !== "string"
  )
    return res.sendStatus(403);
  const r = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({
      client_id: process.env.GITHUB_CLIENT_ID,
      client_secret: process.env.GITHUB_CLIENT_SECRET,
      code: req.query.code,
      redirect_uri: origin + "/api/callback",
    }),
    signal: AbortSignal.timeout(15000),
  });
  const { access_token: token } = await r.json();
  if (!token) return res.sendStatus(403);
  const user = await github(token, "/user");
  if (req.session.owner.startsWith("local:")) {
    db.prepare("UPDATE audits SET owner=? WHERE owner=?").run(
      "github:" + user.id,
      req.session.owner,
    );
    db.prepare("DELETE FROM training_sessions WHERE digest=?").run(
      digest(req.session.key),
    );
  }
  sessions.delete(req.session.key);
  Object.assign(newSession(res, false), {
    token,
    owner: "github:" + user.id,
    login: user.login,
  });
  res.redirect("/");
});
app.post("/api/logout", (req, res) => {
  db.prepare("DELETE FROM training_sessions WHERE digest=?").run(
    digest(req.session.key),
  );
  if (req.session.owner.startsWith("local:"))
    db.prepare("DELETE FROM audits WHERE owner=?").run(req.session.owner);
  sessions.delete(req.session.key);
  res.clearCookie("nexus");
  res.sendStatus(204);
});
app.get("/api/repos", async (req, res) =>
  res.json([
    { name: fixture, branch: "main", training: true },
    ...(req.session.token ? await repositories(req.session.token) : []),
  ]),
);
const name = z
  .string()
  .regex(/^[\w.-]+\/[\w.-]+$/)
  .refine((n) => !n.split("/").some((v) => v === "." || v === ".."));
app.get("/api/refs", async (req, res) => {
  const repo = name.parse(req.query.repo),
    branch = z.string().min(1).max(255).optional().parse(req.query.branch);
  if (repo === fixture)
    return res.json(
      branch ? [{ sha: fixtureSha, title: "Training snapshot" }] : ["main"],
    );
  await authorize(req.session.token, repo);
  res.json(
    branch
      ? await commits(req.session.token, repo, branch)
      : (
          await github(
            req.session.token,
            "/repos/" + repo + "/branches?per_page=100",
          )
        ).map((b) => b.name),
  );
});
const scope = z.object({
  checkDependencies: z.boolean().default(false),
  repo: name,
  branch: z.string().min(1).max(255),
  sha: z.string().regex(/^[0-9a-f]{40}$/),
});
app.post("/api/audits", async (req, res) => {
  const { repo, branch, sha, checkDependencies } = scope.parse(req.body),
    { owner, token } = req.session;
  if (repo === fixture) {
    if (branch !== "main" || sha !== fixtureSha) return res.sendStatus(400);
  } else {
    await authorize(token, repo);
    if (!(await commits(token, repo, branch)).some((c) => c.sha === sha))
      return res.sendStatus(403);
  }
  if (jobs.size >= 2 || [...jobs.values()].some((j) => j.owner === owner))
    return res
      .status(429)
      .json({ error: "An audit is already running. Try again shortly." });
  if (
    db.prepare("SELECT count(*) AS n FROM audits WHERE owner=?").get(owner).n >=
    50
  )
    return res
      .status(429)
      .json({ error: "Delete an older audit before starting another." });
  const report = {
    id: randomUUID(),
    repo,
    branch,
    sha,
    date: new Date().toISOString(),
    status: "running",
    stage: "Inventory",
    files: 0,
    inventory: 0,
    skipped: 0,
    skippedFiles: [],
    findings: [],
    controls: [],
    limited: false,
  };
  const controller = new AbortController();
  jobs.set(report.id, { owner, controller });
  save(owner, report);
  res.status(202).json(report);
  try {
    const files = [];
    let bytes = 0;
    if (repo === fixture) {
      for (const path of readdirSync(fixtureDir)) {
        report.inventory++;
        if (supported(path))
          files.push({
            path,
            content: readFileSync(new URL(path, fixtureDir), "utf8"),
          });
        else
          report.skippedFiles.push({ path, reason: "Unsupported file type" });
      }
    } else {
      const get = (path) =>
        github(token, "/repos/" + repo + path, controller.signal);
      const commit = await get("/git/commits/" + sha);
      const tree = await get("/git/trees/" + commit.tree.sha + "?recursive=1");
      if (tree.truncated)
        throw Error(
          "GitHub returned a partial tree. Choose a smaller repository.",
        );
      const blobs = tree.tree.filter((b) => b.type === "blob");
      if (checkDependencies)
        blobs.sort(
          (a, b) => Number(isNpmLock(b.path)) - Number(isNpmLock(a.path)),
        );
      report.inventory = blobs.length;
      for (const b of blobs) {
        const reason = skipReason(b, files.length, bytes);
        if (reason) {
          report.skippedFiles.push({ path: b.path, reason });
          continue;
        }
        report.stage = "Reading selected files";
        save(owner, { ...report, skippedFiles: [] });
        const blob = await get("/git/blobs/" + b.sha);
        if (blob.encoding !== "base64" || blob.size !== b.size)
          throw Error("Unexpected GitHub blob format.");
        const buf = Buffer.from(blob.content, "base64");
        if (buf.includes(0)) {
          report.skippedFiles.push({
            path: b.path,
            reason: "Binary or NUL-encoded content",
          });
          continue;
        }
        bytes += buf.length;
        files.push({ path: b.path, content: buf.toString("utf8") });
        report.files = files.length;
      }
    }
    controller.signal.throwIfAborted();
    report.files = files.length;
    report.skipped = report.inventory - files.length;
    Object.assign(report, analyze(files));
    const bugs = checkJavaScript(files, 500 - report.findings.length);
    report.findings.push(...bugs.findings);
    report.limited ||= bugs.limited;
    if (bugs.checked) report.controls.push("eslint-bugs");
    report.javascript = { checked: bugs.checked, unparsed: bugs.unparsed };
    report.stage = "Checking dependency advisories";
    save(owner, report);
    report.dependencies = await dependencyReview(
      files,
      checkDependencies,
      controller.signal,
    );
    for (const match of report.dependencies.matches) {
      if (report.findings.length >= 500) {
        report.limited = true;
        break;
      }
      report.findings.push({
        id: randomUUID(),
        rule: "osv",
        title: "Locked dependency has a matching advisory",
        category: "Dependencies",
        severity: "Review",
        cwe: "",
        path: match.paths[0],
        line: null,
        engine: "OSV",
        evidence:
          match.name + "@" + match.version + " · " + match.ids.join(", "),
        impact:
          "The locked version matches a known advisory. Review its use and applicability.",
        fix: "Review the linked advisories, update the lockfile to a fixed version where available and rerun tests.",
        classification: "Advisory match",
      });
    }
    if (report.dependencies.checked) report.controls.push("osv");
    controller.signal.throwIfAborted();
    Object.assign(report, { stage: "Report ready", status: "complete" });
  } catch (e) {
    report.status = controller.signal.aborted ? "cancelled" : "failed";
    report.stage = controller.signal.aborted
      ? "Cancelled"
      : String(e.message).slice(0, 200);
  } finally {
    save(owner, report);
    jobs.delete(report.id);
  }
});
app.get("/api/audits", (req, res) =>
  res.json(
    db
      .prepare("SELECT report FROM audits WHERE owner=? ORDER BY rowid DESC")
      .all(req.session.owner)
      .map((v) => JSON.parse(v.report)),
  ),
);
app.post("/api/audits/:id/cancel", (req, res) => {
  const j = jobs.get(req.params.id);
  if (j?.owner !== req.session.owner) return res.sendStatus(404);
  j.controller.abort();
  res.sendStatus(204);
});
app.delete("/api/audits/:id", (req, res) => {
  if (
    jobs.has(req.params.id) &&
    jobs.get(req.params.id).owner === req.session.owner
  )
    return res.sendStatus(409);
  res.sendStatus(
    db
      .prepare("DELETE FROM audits WHERE id=? AND owner=?")
      .run(req.params.id, req.session.owner).changes
      ? 204
      : 404,
  );
});
app.post(
  "/api/audits/:id/summary",
  rateLimit({ windowMs: 60000, limit: 10 }),
  async (req, res) => {
    const row = owned.get(req.params.id, req.session.owner);
    if (!row) return res.sendStatus(404);
    const report = JSON.parse(row.report);
    if (report.status !== "complete") return res.sendStatus(409);
    const { language, consent } = z
      .object({
        language: z.enum(["English", "Português", "Español"]),
        consent: z.boolean(),
      })
      .parse(req.body);
    try {
      const c = config();
      if (c.hosted && !consent)
        return res
          .status(403)
          .json({ error: "Allow NVIDIA to receive scan counts first." });
      const cacheKey = JSON.stringify([c.base, c.model, c.fallback, language]);
      if (report.summary?.key === cacheKey)
        return res.json({ explanation: report.summary.text });
      const explanation = await summarize(report, language, consent);
      db.prepare(
        "UPDATE audits SET report=json_set(report,'$.summary',json(?)) WHERE id=? AND owner=?",
      ).run(
        JSON.stringify({ key: cacheKey, text: explanation }),
        report.id,
        req.session.owner,
      );
      res.json({ explanation });
    } catch {
      res.status(503).json({
        error:
          "Summary unavailable. Check the model in Settings and try again.",
      });
    }
  },
);
app.post(
  "/api/audits/:id/explain",
  rateLimit({ windowMs: 60000, limit: 6 }),
  async (req, res) => {
    const row = owned.get(req.params.id, req.session.owner);
    if (!row) return res.sendStatus(404);
    const { finding, language, consent } = z
      .object({
        finding: z.string(),
        language: z.enum(["English", "Português", "Español"]),
        consent: z.boolean(),
      })
      .parse(req.body);
    const f = JSON.parse(row.report).findings.find((v) => v.id === finding);
    if (!f) return res.sendStatus(404);
    try {
      res.json({ explanation: await explain(f, language, consent) });
    } catch {
      res.status(503).json({
        error:
          "Analyst unavailable. Check the model settings. Your static findings are available below.",
      });
    }
  },
);
app.use("/api", (req, res) => res.sendStatus(404));
app.use(express.static("dist"));
app.use((error, req, res, next) => {
  res.status(error instanceof z.ZodError ? 400 : 403).json({
    error:
      error instanceof z.ZodError
        ? "Invalid request."
        : "Request failed. Verify repository access and connection.",
  });
});
app.listen(port, "127.0.0.1", () =>
  console.log("NEXUS CyberShield AI • " + origin),
);
