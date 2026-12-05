const root = "https://api.github.com";
export async function github(token, path, signal) {
  const res = await fetch(root + path, {
    headers: {
      Authorization: "Bearer " + token,
      Accept: "application/vnd.github+json",
    },
    redirect: "error",
    signal: signal
      ? AbortSignal.any([signal, AbortSignal.timeout(15000)])
      : AbortSignal.timeout(15000),
  });
  if (!res.ok)
    throw Error(
      "GitHub request failed (" +
        res.status +
        "). Check installation access or sign in again.",
    );
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.length;
    if (total > 4 * 1024 * 1024)
      throw Error("GitHub metadata exceeds the 4 MiB local limit.");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}
async function pages(token, url, key) {
  const out = [];
  for (let page = 1; page <= 10; page++) {
    const data = await github(token, url + "?per_page=100&page=" + page);
    out.push(...data[key]);
    if (data[key].length < 100) return out;
  }
  throw Error("Installation inventory exceeds the supported limit.");
}
export async function repositories(token) {
  const installations = await pages(
    token,
    "/user/installations",
    "installations",
  );
  const repos = new Map();
  for (const { id } of installations) {
    for (const repo of await pages(
      token,
      "/user/installations/" + id + "/repositories",
      "repositories",
    ))
      repos.set(repo.full_name, {
        name: repo.full_name,
        branch: repo.default_branch,
      });
  }
  return [...repos.values()];
}
export async function authorize(token, repo) {
  if (!token || !(await repositories(token)).some((r) => r.name === repo))
    throw Error("Repository access denied.");
}
export async function commits(token, repo, branch) {
  return (
    await github(
      token,
      "/repos/" +
        repo +
        "/commits?per_page=30&sha=" +
        encodeURIComponent(branch),
    )
  ).map((c) => ({
    sha: c.sha,
    title: c.commit.message.split("\n")[0].slice(0, 100),
  }));
}
