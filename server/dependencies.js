// Only registry names and exact versions from npm lockfiles enter the OSV request.
export const isNpmLock = (path) =>
  /(?:^|\/)(?:package-lock|npm-shrinkwrap)\.json$/.test(path);

export async function dependencyReview(
  files,
  enabled,
  signal,
  request = fetch,
) {
  const result = {
    status: enabled ? "No analyzed npm lockfile" : "Off",
    checked: 0,
    matches: [],
    notes: [],
  };
  if (!enabled) return result;
  const packages = new Map();
  const locks = files.filter((f) => isNpmLock(f.path));
  if (!locks.length) return result;
  for (const { path, content } of locks) {
    let lock;
    try {
      lock = JSON.parse(content);
    } catch {
      /* reported below */
    }
    if (
      ![2, 3].includes(lock?.lockfileVersion) ||
      !lock.packages ||
      typeof lock.packages !== "object" ||
      Array.isArray(lock.packages)
    ) {
      result.notes.push(path + ": requires a valid npm v2 or v3 lockfile.");
      continue;
    }
    let omitted = 0;
    for (const [location, entry] of Object.entries(lock.packages)) {
      if (!location) continue;
      const match = location.match(
        /(?:^|\/)node_modules\/((?:@[\w.-]+\/)?[\w.-]+)$/,
      );
      const name = entry?.name ?? match?.[1];
      if (
        !match ||
        !entry ||
        entry.link ||
        entry.inBundle ||
        typeof name !== "string" ||
        !/^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/.test(name) ||
        typeof entry.version !== "string" ||
        !/^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/.test(entry.version) ||
        (entry.resolved &&
          !/^https:\/\/registry\.npmjs\.org\//.test(entry.resolved))
      ) {
        omitted++;
        continue;
      }
      const key = name + "@" + entry.version;
      if (!packages.has(key))
        packages.set(key, { name, version: entry.version, paths: new Set() });
      packages.get(key).paths.add(path);
    }
    if (omitted)
      result.notes.push(
        path +
          ": " +
          omitted +
          " non-registry, linked or unsupported entries omitted.",
      );
  }
  const all = [...packages.values()];
  if (all.length > 500)
    result.notes.push("Lookup limited to 500 unique package versions.");
  const selected = all.slice(0, 500);
  if (!selected.length) {
    result.status = "No eligible package versions";
    return result;
  }
  try {
    for (let i = 0; i < selected.length; i += 100) {
      const batch = selected.slice(i, i + 100);
      const res = await request("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        redirect: "error",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
        body: JSON.stringify({
          queries: batch.map(({ name, version }) => ({
            package: { ecosystem: "npm", name },
            version,
          })),
        }),
      });
      if (!res.ok) throw Error();
      const { results } = await res.json();
      if (!Array.isArray(results) || results.length !== batch.length)
        throw Error();
      for (const [j, row] of results.entries()) {
        if (
          !row ||
          typeof row !== "object" ||
          row.next_page_token ||
          (row.vulns !== undefined && !Array.isArray(row.vulns))
        )
          throw Error();
        const ids = (row.vulns || []).map((v) => v.id);
        if (ids.some((id) => typeof id !== "string" || !/^[\w.-]+$/.test(id)))
          throw Error();
        result.checked++;
        if (ids.length)
          result.matches.push({
            name: batch[j].name,
            version: batch[j].version,
            paths: [...batch[j].paths],
            ids,
          });
      }
    }
    result.status = result.notes.length ? "Partial" : "Complete";
  } catch {
    signal.throwIfAborted();
    result.status = "Incomplete";
    result.notes.push(
      "OSV lookup did not finish. Unchecked packages have unknown advisory status.",
    );
  }
  return result;
}
