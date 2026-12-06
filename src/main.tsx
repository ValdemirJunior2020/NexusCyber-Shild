import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowRight,
  Box,
  Sparkles,
  ChevronRight,
  CircleDot,
  Clock,
  Download,
  FileText,
  FolderGit2,
  GitBranch,
  History,
  Layers,
  Menu,
  Plus,
  ScanLine,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import "./style.css";

type Finding = {
  rule: string;
  id: string;
  title: string;
  category: string;
  severity: string;
  path: string;
  line: number | null;
  evidence: string;
  fix: string;
  impact: string;
  cwe: string;
  classification: string;
};
type Audit = {
  id: string;
  repo: string;
  branch: string;
  sha: string;
  date: string;
  status: string;
  stage: string;
  files: number;
  inventory: number;
  skipped: number;
  limited: boolean;
  skippedFiles?: { path: string; reason: string }[];
  javascript?: { checked: number; unparsed: string[] };
  dependencies?: {
    status: string;
    checked: number;
    notes: string[];
    matches: {
      name: string;
      version: string;
      ids: string[];
      paths: string[];
    }[];
  };
  controls: string[];
  findings: Finding[];
};
type Session = {
  githubReady: boolean;
  user: string | null;
  provider: string;
  model: string;
};
type Repo = { name: string; branch: string; training?: boolean };
const nav = [
  ["Overview", Activity],
  ["New audit", ScanLine],
  ["Repositories", FolderGit2],
  ["Audit history", History],
  ["Reports", FileText],
  ["Settings", Settings],
] as const;
async function api<T>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  const r = await fetch("/api/" + path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) {
    const message = await r.json().catch(() => ({}));
    throw Error(message.error || "Request failed (" + r.status + ")");
  }
  return r.status === 204 ? (undefined as T) : r.json();
}
function exportReport(a: Audit) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(a, null, 2)], { type: "application/json" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = "cybershield-" + a.sha.slice(0, 8) + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function ReportResults({
  audit,
  provider,
}: {
  audit: Audit;
  provider: string;
}) {
  const [language, setLanguage] = useState("English");
  const [attempt, retry] = useState(0);
  const [allowed, setAllowed] = useState(false);
  const [summary, setSummary] = useState({ text: "", error: "" });
  const hosted = provider === "NVIDIA Nemotron";
  useEffect(() => {
    let active = true;
    setSummary({ text: "", error: "" });
    if (provider && (!hosted || allowed)) {
      api<{ explanation: string }>("audits/" + audit.id + "/summary", "POST", {
        language,
        consent: hosted && allowed,
      })
        .then((data) => {
          if (active) setSummary({ text: data.explanation, error: "" });
        })
        .catch((e) => {
          if (active) setSummary({ text: "", error: e.message });
        });
    }
    return () => {
      active = false;
    };
  }, [audit.id, provider, hosted, allowed, language, attempt]);
  const count = audit.findings.length;
  const percent = audit.inventory
    ? Math.round((100 * audit.files) / audit.inventory)
    : 0;
  const checks = [
    ["private-key", "Private key headers"],
    ["cookie-httponly", "Cookie HttpOnly setting"],
    ["container-root", "Container runtime user"],
    ...(audit.skippedFiles
      ? [
          ["credential-token", "Credential token patterns"],
          ["eslint-bugs", "JavaScript bug checks"],
        ]
      : []),
  ];
  return (
    <div className="result-board">
      <section className={"result-verdict " + (count ? "attention" : "")}>
        <Shield size={34} />
        <div>
          <h2>
            {count
              ? count + " finding" + (count === 1 ? "" : "s") + " to review"
              : "No findings detected"}
          </h2>
          <p>
            {count
              ? "Review the flagged code and remediation below."
              : audit.files
                ? "The applied checks found no matches in the analyzed files."
                : "No files were analyzed in this audit."}
          </p>
        </div>
      </section>
      <div className="report-grid">
        <section className="report-tile">
          <h3>
            <Layers /> File coverage
          </h3>
          <strong className="coverage-number">{percent}%</strong>
          <progress
            aria-label="File coverage"
            value={audit.files}
            max={audit.inventory || 1}
          />
          <div className="legend-line">
            <span>Analyzed</span>
            <b>
              {audit.files} of {audit.inventory}
            </b>
          </div>
          {audit.skipped ? (
            <details className="skip-list">
              <summary>Skipped files ({audit.skipped})</summary>
              {audit.skippedFiles ? (
                <ul>
                  {audit.skippedFiles.map((f) => (
                    <li key={f.path}>
                      <code>{f.path}</code> · {f.reason}
                    </li>
                  ))}
                </ul>
              ) : (
                <p>
                  Run a new audit to record the skipped filenames and reasons.
                </p>
              )}
            </details>
          ) : (
            <div className="legend-line">
              Skipped <b>0</b>
            </div>
          )}
        </section>
        <section className="report-tile">
          <h3>
            <ScanLine /> Security checks
          </h3>
          {checks.map(([id, label]) => {
            const n = audit.findings.filter((f) => f.rule === id).length;
            const ran = audit.controls.includes(id);
            return (
              <div className="legend-line" key={id}>
                <span>{label}</span>
                <b className={"chip " + (n ? "warn" : ran ? "clear" : "idle")}>
                  {n ? n + " flagged" : ran ? "No match" : "Untested"}
                </b>
              </div>
            );
          })}
        </section>
      </div>
      {audit.javascript && (
        <section className="report-tile">
          <h3>ESLint</h3>
          <p>
            {audit.javascript.checked} JavaScript files checked for duplicate
            keys, duplicate cases and unreachable code.
          </p>
          {!!audit.javascript.unparsed.length && (
            <details className="skip-list">
              <summary>
                Could not parse ({audit.javascript.unparsed.length})
              </summary>
              <ul>
                {audit.javascript.unparsed.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </details>
          )}
        </section>
      )}
      {audit.dependencies && (
        <section className="report-tile">
          <h3>Dependency advisories · OSV</h3>
          <p>
            {audit.dependencies.status} · {audit.dependencies.checked} package
            versions checked · {audit.dependencies.matches.length} affected
            versions
          </p>
          {audit.dependencies.notes.map((n) => (
            <p key={n}>{n}</p>
          ))}
          {audit.dependencies.matches.map((m) => (
            <details className="skip-list" key={m.name + "@" + m.version}>
              <summary>
                {m.name}@{m.version} · {m.ids.length} advisories
              </summary>
              <p>{m.paths.join(", ")}</p>
              {m.ids.map((id) => (
                <a
                  key={id}
                  href={
                    "https://osv.dev/vulnerability/" + encodeURIComponent(id)
                  }
                  target="_blank"
                  rel="noreferrer"
                >
                  {id}{" "}
                </a>
              ))}
            </details>
          ))}
        </section>
      )}
      <section className="analyst-panel">
        <div className="analyst-heading">
          <h3>
            <Sparkles /> {provider || "AI"} summary
          </h3>
          <select
            aria-label="Summary language"
            value={language}
            onChange={(e) => setLanguage(e.target.value)}
          >
            {["English", "Português", "Español"].map((l) => (
              <option key={l}>{l}</option>
            ))}
          </select>
        </div>
        {hosted && !allowed ? (
          <button onClick={() => setAllowed(true)}>
            Share scan counts with NVIDIA for a summary
          </button>
        ) : (
          <div aria-live="polite">
            {summary.text ? (
              <p>{summary.text}</p>
            ) : summary.error ? (
              <>
                <p>{summary.error}</p>
                <button onClick={() => retry((n) => n + 1)}>
                  Retry summary
                </button>
              </>
            ) : (
              <p>Preparing your summary…</p>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
function App() {
  const [page, go] = useState("Overview"),
    [mobile, menu] = useState(false),
    [light, theme] = useState(localStorage.getItem("theme") === "light");
  const [session, sessionSet] = useState<Session>(),
    [health, healthSet] = useState<Record<string, string>>({}),
    [audits, setAudits] = useState<Audit[]>([]),
    [repos, setRepos] = useState<Repo[]>([]);
  const [repo, setRepo] = useState(""),
    [branches, setBranches] = useState<string[]>([]),
    [branch, setBranch] = useState(""),
    [commits, setCommits] = useState<{ sha: string; title: string }[]>([]),
    [sha, setSha] = useState("");
  const [id, select] = useState(""),
    [error, err] = useState(""),
    [busy, lock] = useState(false),
    [language, lang] = useState("English"),
    [consent, allow] = useState(false),
    [answers, setAnswers] = useState<Record<string, string>>({});
  const [checkDependencies, setCheckDependencies] = useState(false);
  const [repoLink, setRepoLink] = useState("");
  function chooseRepository(name: string) {
    if (name !== repo) {
      setBranch("");
      setSha("");
      setCommits([]);
      setBranches([]);
    }
    setRepo(name);
    setRepoLink("");
    navigate("New audit");
  }
  const linkForm = (
    <form
      className="repository-link"
      onSubmit={(event) => {
        event.preventDefault();
        const match = repoLink
          .trim()
          .match(
            /^(?:https:\/\/github\.com\/)?([\w.-]+\/[\w.-]+?)\/?(?:[?#].*)?$/i,
          );
        if (!match)
          return err("Paste a GitHub repository URL or owner/repository.");
        const name = match[1].replace(/\.git$/i, "").toLowerCase();
        const selected = repos.find(
          (r) => !r.training && r.name.toLowerCase() === name,
        );
        if (!selected)
          return err(
            session?.user
              ? "This repository is unavailable. Check its link and your GitHub App repository access."
              : "Connect GitHub from Repositories to use this link.",
          );
        chooseRepository(selected.name);
      }}
    >
      <label>
        GitHub repository link
        <input
          type="text"
          placeholder="https://github.com/owner/repository"
          value={repoLink}
          onChange={(e) => {
            setRepoLink(e.target.value);
            err("");
          }}
        />
      </label>
      <button type="submit" disabled={!repoLink.trim() || !repos.length}>
        Use repository
      </button>
    </form>
  );
  const refresh = async () => setAudits(await api<Audit[]>("audits"));
  useEffect(() => {
    (async () => {
      const s = await api<Session>("session");
      sessionSet(s);
      await Promise.all([
        refresh(),
        api<Record<string, string>>("health").then(healthSet),
        api<Repo[]>("repos").then((v) => {
          setRepos(v);
          setRepo(v[0]?.name || "");
        }),
      ]);
    })().catch((e) => err(e.message));
  }, []);
  useEffect(() => {
    if (!audits.some((a) => a.status === "running")) return;
    const t = setInterval(() => refresh().catch((e) => err(e.message)), 1000);
    return () => clearInterval(t);
  }, [audits]);
  useEffect(() => {
    let live = true;
    setBranches([]);
    setBranch("");
    setCommits([]);
    setSha("");
    if (repo)
      api<string[]>("refs?repo=" + encodeURIComponent(repo))
        .then((v) => {
          if (live) {
            setBranches(v);
            setBranch(
              v.includes(repos.find((r) => r.name === repo)?.branch || "")
                ? repos.find((r) => r.name === repo)!.branch
                : v[0] || "",
            );
          }
        })
        .catch((e) => {
          if (live) err(e.message);
        });
    return () => {
      live = false;
    };
  }, [repo, repos]);
  useEffect(() => {
    let live = true;
    setCommits([]);
    setSha("");
    if (branch)
      api<{ sha: string; title: string }[]>(
        "refs?" + new URLSearchParams({ repo, branch }),
      )
        .then((v) => {
          if (live) {
            setCommits(v);
            setSha(v[0]?.sha || "");
          }
        })
        .catch((e) => {
          if (live) err(e.message);
        });
    return () => {
      live = false;
    };
  }, [repo, branch]);
  useEffect(() => {
    document.documentElement.dataset.theme = light ? "light" : "dark";
    localStorage.setItem("theme", light ? "light" : "dark");
  }, [light]);
  const navigate = (p: string) => {
    go(p);
    menu(false);
    err("");
  };
  const act = async (fn: () => Promise<void>) => {
    lock(true);
    err("");
    try {
      await fn();
    } catch (e) {
      err((e as Error).message);
    } finally {
      lock(false);
    }
  };
  const latest = audits.find((a) => a.status === "complete"),
    chosen = audits.find((a) => a.id === id);
  const open = (a: Audit) => {
    select(a.id);
    navigate("Audit report");
  };
  function list(items: Audit[]) {
    return items.length ? (
      <div>
        {items.map((a) => (
          <button className="row" key={a.id} onClick={() => open(a)}>
            <FolderGit2 />
            <span>
              <b>{a.repo}</b>
              <small>
                {a.branch} · {a.sha.slice(0, 7)} ·{" "}
                {new Date(a.date).toLocaleString()}
              </small>
            </span>
            {a.status === "complete" ? (
              <>
                <b className={"chip " + (a.findings.length ? "warn" : "clear")}>
                  {a.findings.length} findings
                </b>
                <em>View results</em>
              </>
            ) : (
              <em>{a.status}</em>
            )}
            <ChevronRight size={16} />
          </button>
        ))}
      </div>
    ) : (
      <div className="empty">
        <Layers />
        <b>No audits yet</b>
        <p>Run an audit to see commit-level findings here.</p>
      </div>
    );
  }
  const newBtn = (
    <button className="primary" onClick={() => navigate("New audit")}>
      <Plus size={17} /> New audit
    </button>
  );
  return (
    <div className="shell">
      <aside className={mobile ? "shown" : ""}>
        <div className="brand">
          <img src="/shield.png" alt="" />
          <div>
            <strong>NEXUS</strong>
            <small>CyberShield AI</small>
          </div>
        </div>
        <label>WORKSPACE</label>
        <nav>
          {nav.map(([p, I]) => (
            <button
              className={page === p ? "active" : ""}
              key={p}
              onClick={() => navigate(p)}
            >
              <I size={18} />
              {p}
            </button>
          ))}
        </nav>
        <div className="asideBottom">
          <Terminal size={18} />
          <span>
            Local workspace<small>{session?.user || "Training access"}</small>
          </span>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="mobile"
            aria-label="Toggle navigation"
            onClick={() => menu(!mobile)}
          >
            {mobile ? <X /> : <Menu />}
          </button>
          <span>
            Workspace <ChevronRight size={14} /> <b>{page}</b>
          </span>
          <button aria-label="Toggle color theme" onClick={() => theme(!light)}>
            <Sun size={17} />
          </button>
        </header>
        <div className="content">
          <div className="pagehead">
            <div>
              <div className="eyebrow">
                <i /> SECURITY OPERATIONS
              </div>
              <h1>{page === "Overview" ? "Security overview" : page}</h1>
            </div>
            {page === "Overview" && newBtn}
          </div>
          {error && (
            <div role="alert" className="alert">
              {error}
            </div>
          )}
          {page === "Overview" && (
            <>
              <section className="hero">
                <div>
                  <small className="sectioncode">NEXUS CYBERSHIELD AI</small>
                  <h2>
                    Discover. Protect.
                    <br />
                    <span>Secure.</span>
                  </h2>
                  <p>Repository security, down to the commit.</p>
                </div>
                <div className="radar">
                  <div />
                  <img src="/shield.png" alt="NEXUS shield" />
                </div>
              </section>
              <div className="metrics">
                {[
                  [
                    ShieldAlert,
                    "High findings",
                    latest?.findings.filter((f) => f.severity === "High")
                      .length,
                  ],
                  [
                    CircleDot,
                    "Medium findings",
                    latest?.findings.filter((f) => f.severity === "Medium")
                      .length,
                  ],
                  [Box, "Files analyzed", latest?.files],
                  [
                    FolderGit2,
                    "Repositories audited",
                    new Set(
                      audits
                        .filter((a) => a.status === "complete")
                        .map((a) => a.repo),
                    ).size,
                  ],
                ].map(([Icon, label, n]) => {
                  const I = Icon as typeof Shield;
                  return (
                    <article key={String(label)}>
                      <I size={17} />
                      <span>{String(label)}</span>
                      <strong>{n === undefined ? "—" : String(n)}</strong>
                    </article>
                  );
                })}
              </div>
              <div className="split">
                <section className="panel">
                  <div className="panelhead">
                    <h3>
                      <History /> Recent audits
                    </h3>
                    <button
                      aria-label="View audit history"
                      onClick={() => navigate("Audit history")}
                    >
                      <ArrowRight />
                    </button>
                  </div>
                  {list(audits.slice(0, 4))}
                </section>
                <section className="panel">
                  <div className="panelhead">
                    <h3>
                      <Activity /> Engine status
                    </h3>
                  </div>
                  {[
                    ["Static scanner", health.scanner],
                    [session?.provider || "Ollama", health.inference],
                    ["Audit storage", health.database],
                  ].map(([k, v]) => (
                    <div className="status" key={k}>
                      {k}
                      <em className={v === "ready" ? "ok" : ""}>
                        {v || "Checking"}
                      </em>
                    </div>
                  ))}
                </section>
              </div>
            </>
          )}
          {page === "New audit" && (
            <section className="panel form">
              <h3>
                <ScanLine /> Audit scope
              </h3>
              {linkForm}
              <label>
                Repository
                <select
                  value={repo}
                  onChange={(e) => chooseRepository(e.target.value)}
                >
                  {repos.map((r) => (
                    <option key={r.name}>{r.name}</option>
                  ))}
                </select>
              </label>
              <label>
                Branch
                <select
                  value={branch}
                  onChange={(e) => setBranch(e.target.value)}
                >
                  {branches.map((b) => (
                    <option key={b}>{b}</option>
                  ))}
                </select>
              </label>
              <label>
                Commit
                <select value={sha} onChange={(e) => setSha(e.target.value)}>
                  {commits.map((c) => (
                    <option key={c.sha} value={c.sha}>
                      {c.sha.slice(0, 8)} · {c.title}
                    </option>
                  ))}
                </select>
              </label>
              <label className="advisory-opt">
                <input
                  type="checkbox"
                  checked={checkDependencies}
                  onChange={(e) => setCheckDependencies(e.target.checked)}
                />{" "}
                Check npm advisories with OSV (shares eligible package names and
                versions)
              </label>
              <p>
                {repos.find((r) => r.name === repo)?.training
                  ? "Bundled training repository. Findings come from scanning the fixture files."
                  : "Read-only static analysis of this commit."}{" "}
                Ollama summarizes the results when you open the completed
                report.
              </p>
              <button
                className="primary"
                disabled={!sha || busy || Boolean(repoLink.trim())}
                onClick={() =>
                  act(async () => {
                    const a = await api<Audit>("audits", "POST", {
                      repo,
                      branch,
                      sha,
                      checkDependencies,
                    });
                    await refresh();
                    open(a);
                  })
                }
              >
                <ScanLine size={17} /> Start audit
              </button>
            </section>
          )}
          {page === "Repositories" && (
            <section className="panel form">
              <h3>
                <GitBranch /> Repository access
              </h3>
              {linkForm}
              {repos.map((r) => (
                <div className="status" key={r.name}>
                  {r.name}
                  <button
                    onClick={() => chooseRepository(r.name)}
                    aria-label={"Audit " + r.name}
                  >
                    Audit
                  </button>
                </div>
              ))}
              {session?.githubReady ? (
                <a href="/api/login">Connect GitHub</a>
              ) : (
                <p>
                  Add your GitHub App credentials in .env to connect installed
                  repositories.
                </p>
              )}
              {session?.user && (
                <button
                  onClick={() =>
                    act(async () => {
                      await api("logout", "POST");
                      location.reload();
                    })
                  }
                >
                  Disconnect GitHub session
                </button>
              )}
            </section>
          )}
          {["Audit history", "Reports"].includes(page) && (
            <section className="panel">
              <div className="panelhead">
                <h3>
                  <FileText />
                  {page === "Reports" ? "Completed reports" : "All audits"}
                </h3>
              </div>
              {list(
                page === "Reports"
                  ? audits.filter((a) => a.status === "complete")
                  : audits,
              )}
            </section>
          )}
          {page === "Settings" && (
            <section className="panel form">
              <h3>
                <Settings /> Analyst configuration
              </h3>
              <div className="status">
                Provider <b>{session?.provider}</b>
              </div>
              <div className="status">
                Model <code>{session?.model || "Unconfigured"}</code>
              </div>
              <div className="status">
                Inference <em>{health.inference}</em>
              </div>
              <p>
                Change the provider in the server’s .env file and restart. The
                analyst uses scan counts and scanner rule descriptions.
              </p>
              <button
                onClick={() => act(async () => healthSet(await api("health")))}
              >
                Refresh health
              </button>
            </section>
          )}
          {page === "Audit report" && chosen && (
            <section className="panel form">
              <h3>
                <FolderGit2 /> {chosen.repo}
              </h3>
              <p>
                {chosen.branch} · <code>{chosen.sha}</code>
              </p>
              <div className="status">
                {chosen.stage}
                <em>{chosen.status}</em>
              </div>
              {chosen.status === "complete" ? (
                <ReportResults
                  key={chosen.id}
                  audit={chosen}
                  provider={session?.provider || ""}
                />
              ) : (
                <p>{chosen.files} files analyzed so far</p>
              )}
              {chosen.limited && (
                <p>Finding cap reached. Coverage is partial.</p>
              )}
              {chosen.findings.length > 0 && (
                <>
                  <label>
                    Explanation language
                    <select
                      value={language}
                      onChange={(e) => lang(e.target.value)}
                    >
                      {["English", "Português", "Español"].map((l) => (
                        <option key={l}>{l}</option>
                      ))}
                    </select>
                  </label>
                  {session?.provider === "NVIDIA Nemotron" && (
                    <label>
                      <input
                        type="checkbox"
                        checked={consent}
                        onChange={(e) => allow(e.target.checked)}
                      />{" "}
                      Allow rule descriptions to be sent to NVIDIA
                    </label>
                  )}
                </>
              )}
              {chosen.findings.map((f) => (
                <article
                  className="finding"
                  data-severity={f.severity}
                  key={f.id}
                >
                  <small>
                    {f.severity} · {f.cwe} · {f.classification}
                  </small>
                  <h3>{f.title}</h3>
                  <code>
                    {f.path}
                    {f.line ? ":" + f.line : ""} · {f.evidence}
                  </code>
                  <p>{f.impact}</p>
                  <p>
                    <b>Remediation</b> {f.fix}
                  </p>
                  <button
                    disabled={
                      busy ||
                      (session?.provider === "NVIDIA Nemotron" && !consent)
                    }
                    onClick={() =>
                      act(async () => {
                        const a = await api<{ explanation: string }>(
                          "audits/" + chosen.id + "/explain",
                          "POST",
                          { finding: f.id, language, consent },
                        );
                        setAnswers({
                          ...answers,
                          [chosen.id + f.id + language]: a.explanation,
                        });
                      })
                    }
                  >
                    Explain finding <ArrowRight size={14} />
                  </button>
                  {answers[chosen.id + f.id + language] && (
                    <p>{answers[chosen.id + f.id + language]}</p>
                  )}
                </article>
              ))}
              {chosen.status === "running" ? (
                <button
                  onClick={() =>
                    act(async () => {
                      await api("audits/" + chosen.id + "/cancel", "POST");
                      await refresh();
                    })
                  }
                >
                  Cancel audit
                </button>
              ) : (
                <div className="actions">
                  <button onClick={() => exportReport(chosen)}>
                    <Download size={16} /> Export JSON
                  </button>
                  <button
                    onClick={() => {
                      if (confirm("Delete this audit report?"))
                        act(async () => {
                          await api("audits/" + chosen.id, "DELETE");
                          await refresh();
                          navigate("Audit history");
                        });
                    }}
                  >
                    Delete audit
                  </button>
                </div>
              )}
            </section>
          )}
          <footer>
            <Shield size={13} /> NEXUS CyberShield AI{" "}
            <span>
              <Clock size={12} /> Local workspace
            </span>
          </footer>
        </div>
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
