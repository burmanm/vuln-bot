/** A Dependabot alert in the shape of GitHub's REST API, for tests. */
export function alert(o: { number?: number; cve?: string | null; ghsa?: string; severity?: string; pkg?: string; version?: string; patched?: string | null; manifest?: string; score?: number; range?: string } = {}): Record<string, unknown> {
  const number = o.number ?? 1;
  const pkg = o.pkg ?? "semver";
  return {
    number,
    state: "open",
    dependency: { package: { ecosystem: "npm", name: pkg }, manifest_path: o.manifest ?? "ui/package-lock.json", scope: "development", version_requirement: o.version ?? "7.8.5" },
    security_advisory: {
      ghsa_id: o.ghsa ?? "GHSA-aaaa-bbbb-cccc",
      cve_id: o.cve === undefined ? "CVE-2026-1" : o.cve,
      summary: "A summary",
      cvss_severities: { cvss_v3: { score: o.score ?? 7.5 }, cvss_v4: { score: 0 } },
      published_at: "2026-12-15T21:16:58Z",
    },
    security_vulnerability: { package: { ecosystem: "npm", name: pkg }, severity: o.severity ?? "high", first_patched_version: o.patched === null ? null : { identifier: o.patched ?? "7.8.6" }, ...(o.range !== undefined ? { vulnerable_version_range: o.range } : {}) },
    html_url: `https://github.test/o/r/security/dependabot/${number}`,
  };
}

/** A Dependabot commit message, with the metadata block it ends in. */
export function bumpMessage(...packages: Array<[name: string, version: string]>): string {
  const deps = packages.map(([name, version]) => `- dependency-name: ${JSON.stringify(name)}\n  dependency-version: ${version}\n  dependency-type: indirect\n`).join("");
  return `Bump ${packages.map(([n]) => n).join(", ")}\n\nBumps it.\n\n---\nupdated-dependencies:\n${deps}...\n\nSigned-off-by: dependabot[bot] <support@github.com>`;
}

/** A package-lock.json with one package per line group, as npm lays it out. */
export function lockfile(packages: Record<string, string>): string {
  const entries = Object.entries(packages).map(([path, version]) => [`node_modules/${path}`, { version, resolved: `https://registry.test/${path}/${version}`, integrity: `sha512-${path}-${version}`, dev: true }]);
  return `${JSON.stringify({ name: "ui", lockfileVersion: 3, packages: { "": { name: "ui" }, ...Object.fromEntries(entries) } }, null, 2)}\n`;
}
