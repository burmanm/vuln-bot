/** A Dependabot alert in the shape of GitHub's REST API, for tests. */
export function alert(o: { number?: number; cve?: string | null; ghsa?: string; severity?: string; pkg?: string; version?: string; patched?: string | null; manifest?: string; score?: number } = {}): Record<string, unknown> {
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
    security_vulnerability: { package: { ecosystem: "npm", name: pkg }, severity: o.severity ?? "high", first_patched_version: o.patched === null ? null : { identifier: o.patched ?? "7.8.6" } },
    html_url: `https://github.test/o/r/security/dependabot/${number}`,
  };
}
