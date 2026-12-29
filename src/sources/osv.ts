/**
 * The osv-scanner report reader (item 49): one `osv-scanner scan image
 * --format json` report into the image's vulnerabilities. Like the Mend
 * reader it fails closed: anything unexpected throws OsvReportError, and the
 * scan is not usable.
 *
 * Seen in osv-scanner 2.8.1 reports of Mission Control's images:
 * - distribution advisories have IDs such as `ALPINE-CVE-2026-1` and
 *   `DEBIAN-CVE-2026-1`, with no plain CVE alias, so the CVE is read out of
 *   the ID;
 * - `groups[].max_severity` is a CVSS score as text, or empty;
 * - one vulnerability is listed again for each binary package of a source
 *   package and for each executable in the image.
 */
import { readFileSync } from "node:fs";
import { canonicalId, type ImageVulnerability, SEVERITIES, type Severity } from "../core/schemas.ts";

export class OsvReportError extends Error {
  override name = "OsvReportError";
}

/** 0: no vulnerabilities; 1: vulnerabilities found; 128: no packages found (a `scratch` image). */
export const OSV_EXIT = { clean: 0, found: 1, noPackages: 128 } as const;

export interface ImageScan {
  /** One entry per vulnerability ID, worst first. */
  vulnerabilities: ImageVulnerability[];
  /** Groups with no CVSS score: counted as `low`, and in the record so they are not lost silently. */
  unscored: number;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function list(v: unknown, what: string): unknown[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new OsvReportError(`${what} is not a list`);
  return v;
}

/** The CVE a group stands for, also inside a distribution's own ID; else its first ID. */
export function groupId(ids: readonly string[]): string {
  const all = ids.map(canonicalId).filter((i) => i !== "");
  const cves = all.flatMap((i) => /^(?:[A-Z]+-)?(CVE-\d{4}-\d+)$/.exec(i)?.[1] ?? []);
  return (cves.length > 0 ? cves : all).sort(byText)[0] ?? "";
}

export function severityOf(score: number): Severity {
  return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
}

/** The fixed versions a vulnerability's records give for the package; information only (I-4). */
function fixedVersions(records: readonly unknown[], names: readonly string[]): string {
  const out = new Set<string>();
  for (const r of records) {
    if (!isObject(r)) continue;
    for (const a of list(r.affected, "affected")) {
      if (!isObject(a) || !isObject(a.package) || !names.includes(str(a.package.name))) continue;
      for (const range of list(a.ranges, "ranges")) {
        if (!isObject(range) || range.type === "GIT") continue;
        for (const e of list(range.events, "events")) if (isObject(e) && str(e.fixed) !== "") out.add(str(e.fixed));
      }
    }
  }
  return [...out].sort(byText).slice(0, 5).join(", ");
}

export function parseOsv(data: unknown): ImageScan {
  if (!isObject(data) || !("results" in data)) throw new OsvReportError("the report has no results");
  const byId = new Map<string, ImageVulnerability>();
  let unscored = 0;
  for (const result of list(data.results, "results")) {
    if (!isObject(result)) throw new OsvReportError("a result is not an object");
    for (const p of list(result.packages, "packages")) {
      if (!isObject(p) || !isObject(p.package)) throw new OsvReportError("a package entry has no package");
      const name = str(p.package.name);
      const names = [name, str(p.package.os_package_name)].filter((n) => n !== "");
      const vulnerabilities = list(p.vulnerabilities, "vulnerabilities");
      const groups = list(p.groups, "groups");
      if (vulnerabilities.length > 0 && groups.length === 0) throw new OsvReportError(`${name} has vulnerabilities but no groups`);
      for (const g of groups) {
        if (!isObject(g)) throw new OsvReportError(`a group of ${name} is not an object`);
        const ids = [...list(g.ids, "ids"), ...list(g.aliases, "aliases")].map(str);
        const id = groupId(ids);
        if (id === "") throw new OsvReportError(`a group of ${name} has no ID`);
        const text = str(g.max_severity).trim();
        const score = text === "" ? 0 : Number(text);
        if (!Number.isFinite(score)) throw new OsvReportError(`${id} has an unknown severity ${JSON.stringify(g.max_severity)}`);
        if (text === "") unscored++;
        const known = byId.get(id);
        if (known !== undefined && known.score >= score) continue;
        byId.set(id, { id, severity: severityOf(score), score, package: name, version: str(p.package.version), fixed: fixedVersions(vulnerabilities.filter((v) => isObject(v) && ids.includes(str(v.id))), names) });
      }
    }
  }
  const rank = (v: ImageVulnerability) => SEVERITIES.indexOf(v.severity);
  return { vulnerabilities: [...byId.values()].sort((a, b) => rank(b) - rank(a) || b.score - a.score || byText(a.id, b.id)), unscored };
}

/** Read one report, given osv-scanner's exit code. Throws OsvReportError. */
export function readOsv(path: string, exitCode: number): ImageScan {
  if (exitCode === OSV_EXIT.noPackages) return { vulnerabilities: [], unscored: 0 };
  if (exitCode !== OSV_EXIT.clean && exitCode !== OSV_EXIT.found) throw new OsvReportError(`osv-scanner exited with ${exitCode}`);
  let data: unknown;
  try {
    data = JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    throw new OsvReportError(`the report cannot be read: ${e instanceof Error ? e.message : String(e)}`);
  }
  const scan = parseOsv(data);
  if (exitCode === OSV_EXIT.found && scan.vulnerabilities.length === 0) throw new OsvReportError("osv-scanner reported vulnerabilities, but the report lists none");
  return scan;
}
