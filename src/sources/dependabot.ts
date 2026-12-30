/**
 * The Dependabot source (S-3): the repository's open Dependabot alerts, as
 * GitHub's REST API lists them, into Findings, and those merged with Mend's
 * by ID, so that a vulnerability both report has one issue.
 *
 * Like the Mend reader it fails closed: an alert that cannot be read makes
 * the scan unusable, because a missing alert would close its issue.
 *
 * - The ID is the alert's CVE, or its GHSA ID when it has none.
 * - Severity is the highest of the ID's alerts.
 * - There is a fix when every alert of the ID has a patched version.
 * - An alert under `.github/` (an action in a workflow) is `manual`: no patch
 *   may touch that directory, so the issue names the version and no agent
 *   is started for it.
 */
import { canonicalId, type Finding, type Library, SEVERITIES, type Severity } from "../core/schemas.ts";

export type DependabotResult = { usable: true; findings: Finding[] } | { usable: false; reason: string };

class Malformed extends Error {}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string => (typeof v === "string" ? v.trim() : "");
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const sorted = (v: Iterable<string>): string[] => [...new Set(v)].sort(byText);
const highest = (a: Severity, b: Severity): Severity => (SEVERITIES.indexOf(a) >= SEVERITIES.indexOf(b) ? a : b);

interface Alert {
  id: string;
  ghsa: string;
  severity: Severity;
  score: number;
  summary: string;
  published: string;
  url: string;
  package: string;
  /** The version in use, or "" when the alert gives a range or nothing. */
  version: string;
  manifest: string;
  patched: string;
  /** The vulnerable versions, as `>= 7.0.0, < 7.8.6`, or "". */
  range: string;
}

function readAlert(raw: unknown): Alert {
  const a = obj(raw);
  const advisory = obj(a.security_advisory);
  const vulnerability = obj(a.security_vulnerability);
  const dependency = obj(a.dependency);
  const name = `alert ${typeof a.number === "number" ? a.number : "without a number"}`;
  const ghsa = str(advisory.ghsa_id);
  const id = canonicalId(str(advisory.cve_id) || ghsa);
  if (!/^[A-Z0-9][A-Z0-9._:-]{0,99}$/.test(id)) throw new Malformed(`${name} has no usable CVE or GHSA ID`);
  const severity = str(vulnerability.severity).toLowerCase() as Severity;
  if (!SEVERITIES.includes(severity)) throw new Malformed(`${name} (${id}) has an unknown severity ${JSON.stringify(vulnerability.severity)}`);
  const pkg = str(obj(dependency.package).name) || str(obj(vulnerability.package).name);
  if (pkg === "") throw new Malformed(`${name} (${id}) names no package`);
  const cvss = obj(advisory.cvss_severities);
  const version = str(dependency.version_requirement).replace(/^=\s*/, "");
  return {
    id,
    ghsa,
    severity,
    score: num(obj(cvss.cvss_v3).score) || num(obj(cvss.cvss_v4).score) || num(obj(advisory.cvss).score),
    summary: str(advisory.summary),
    published: str(advisory.published_at),
    url: str(a.html_url),
    package: pkg,
    version: /^v?\d[\w.+-]*$/.test(version) ? version : "",
    manifest: str(dependency.manifest_path).replace(/^\/+/, ""),
    patched: str(obj(vulnerability.first_patched_version).identifier),
    range: str(vulnerability.vulnerable_version_range),
  };
}

/** The open alerts as findings, one per ID, in ID order. */
export function readAlerts(raw: readonly unknown[]): DependabotResult {
  const byId = new Map<string, Alert[]>();
  try {
    for (const r of raw) {
      const a = readAlert(r);
      byId.set(a.id, [...(byId.get(a.id) ?? []), a]);
    }
  } catch (e) {
    if (e instanceof Malformed) return { usable: false, reason: `the Dependabot alerts are malformed: ${e.message}` };
    throw e;
  }
  return { usable: true, findings: [...byId.values()].map(toFinding).sort((a, b) => byText(a.id, b.id)) };
}

function toFinding(alerts: Alert[]): Finding {
  // The API's order may change between runs; the texts must not.
  const all = [...alerts].sort((a, b) => byText(a.package, b.package) || byText(a.manifest, b.manifest) || byText(a.version, b.version) || byText(a.url, b.url));
  const first = all[0]!;
  const libraries = new Map<string, Library>();
  for (const a of all) {
    const file = a.version === "" ? a.package : `${a.package} ${a.version}`;
    const files = [...(libraries.get(file)?.dependencyFiles ?? []), ...(a.manifest !== "" ? [a.manifest] : [])];
    libraries.set(file, { file, sha1: "", dependencyFiles: sorted(files) });
  }
  const manual = all.some((a) => /^\.github\//i.test(a.manifest));
  const patched = all.every((a) => a.patched !== "");
  return {
    id: first.id,
    severity: all.map((a) => a.severity).reduce(highest),
    score: Math.max(...all.map((a) => a.score)),
    url: first.ghsa === "" ? "" : `https://github.com/advisories/${first.ghsa}`,
    description: first.summary,
    published: first.published,
    libraries: [...libraries.values()],
    fix: { available: patched && !manual, text: sorted(all.filter((a) => a.patched !== "").map((a) => `${a.package} ${a.patched}`)).join(", "), url: "", ...(manual && patched ? { manual } : {}) },
    dependabot: {
      alerts: sorted(all.map((a) => a.url).filter((u) => u !== "")),
      alone: true,
      ...(all.every((a) => a.range !== "" && a.manifest !== "") ? { vulnerable: all.map((a) => ({ package: a.package, manifest: a.manifest, range: a.range })) } : {}),
    },
  };
}

/** `semver-7.8.5.tgz` (Mend) and `semver 7.8.5` (Dependabot) as the same key; groups, scopes and a leading `v` are dropped. */
function libraryKey(file: string): string {
  return file
    .replace(/\.(?:tgz|tar\.gz|jar|aar|whl|zip|gem|nupkg|crate)$/i, "")
    .replace(/^.*[/:]/, "")
    .replace(/[ -]v?(?=\d)/, "-")
    .toLowerCase();
}

/**
 * Mend's findings and Dependabot's, one per ID. Mend's text is kept for an
 * ID both report; a library both name is listed once, with the files of both.
 */
export function mergeFindings(mend: readonly Finding[], dependabot: readonly Finding[]): Finding[] {
  const out = new Map(mend.map((f) => [f.id, f]));
  for (const d of dependabot) {
    const m = out.get(d.id);
    out.set(d.id, m === undefined ? d : mergeOne(m, d));
  }
  return [...out.values()].sort((a, b) => byText(a.id, b.id));
}

function mergeOne(m: Finding, d: Finding): Finding {
  const libraries = m.libraries.map((l) => ({ ...l }));
  for (const extra of d.libraries) {
    const same = libraries.filter((l) => libraryKey(l.file) === libraryKey(extra.file));
    if (same.length === 0) libraries.push(extra);
    for (const l of same) l.dependencyFiles = sorted([...l.dependencyFiles, ...extra.dependencyFiles]);
  }
  // Dependabot's change fixes the ID only when it reports every library that Mend does.
  const known = new Set(d.libraries.map((l) => libraryKey(l.file)));
  const vulnerable = m.libraries.every((l) => known.has(libraryKey(l.file))) ? d.dependabot?.vulnerable : undefined;
  const manual = d.fix.manual === true;
  const tokens = [m.fix.text, d.fix.text].flatMap((t) => t.split(", ")).filter((t) => t !== "");
  return {
    ...m,
    severity: highest(m.severity, d.severity),
    score: Math.max(m.score, d.score),
    url: m.url || d.url,
    description: m.description || d.description,
    published: m.published || d.published,
    libraries,
    fix: { available: !manual && (m.fix.available || d.fix.available), text: sorted(tokens).join(", "), url: m.fix.url, ...(manual ? { manual } : {}) },
    dependabot: { alerts: d.dependabot?.alerts ?? [], alone: false, ...(vulnerable !== undefined ? { vulnerable } : {}) },
  };
}
