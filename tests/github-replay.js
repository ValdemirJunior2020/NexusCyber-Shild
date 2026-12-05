// Test-only fetch transport, loaded by the Playwright server subprocess.
const realFetch = globalThis.fetch;
export const sampleCommit = "a".repeat(40);
const repo = "/repos/training-owner/service";
globalThis.fetch = async (input, options = {}) => {
  const url = new URL(input);
  if (url.href === "https://github.com/login/oauth/access_token")
    return Response.json({ access_token: "fixture-access" });
  if (url.origin !== "https://api.github.com") return realFetch(input, options);
  if (options.headers.Authorization !== "Bearer fixture-access")
    return new Response("", { status: 401 });
  const path = url.pathname;
  const data = {
    "/user": { id: 9, login: "fixture-user" },
    "/user/installations": { installations: [{ id: 42 }] },
    "/user/installations/42/repositories": {
      repositories: [
        { full_name: "training-owner/service", default_branch: "main" },
      ],
    },
    [repo + "/branches"]: [{ name: "main" }],
    [repo + "/commits"]: [
      { sha: sampleCommit, commit: { message: "Test snapshot" } },
    ],
    [repo + "/git/commits/" + sampleCommit]: { tree: { sha: "fixture-tree" } },
    [repo + "/git/trees/fixture-tree"]: {
      tree: [
        {
          path: "server.js",
          type: "blob",
          mode: "100644",
          size: 15,
          sha: "fixture-blob",
        },
        {
          path: "link.js",
          type: "blob",
          mode: "120000",
          size: 15,
          sha: "must-not-fetch",
        },
      ],
    },
    [repo + "/git/blobs/fixture-blob"]: {
      encoding: "base64",
      size: 15,
      content: Buffer.from("httpOnly: false").toString("base64"),
    },
  };
  if (path.endsWith("/fixture-blob")) {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(resolve, 500);
      options.signal.addEventListener(
        "abort",
        () => {
          clearTimeout(timer);
          reject(Error("Cancelled"));
        },
        { once: true },
      );
    });
  }
  return path in data
    ? Response.json(data[path])
    : new Response("", { status: 404 });
};
