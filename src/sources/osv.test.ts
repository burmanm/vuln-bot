import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { groupId, OsvReportError, parseOsv, readOsv, severityOf } from "./osv.ts";

const fixture = (n: string) => join(dirname(fileURLToPath(import.meta.url)), "fixtures", n);
const load = (n: string) => JSON.parse(readFileSync(fixture(n), "utf8"));

test("a real Grafana report: one entry per CVE, worst first, distribution IDs read as CVEs", () => {
  const s = parseOsv(load("osv-grafana.json"));
  const ids = s.vulnerabilities.map((v) => v.id);
  assert.equal(new Set(ids).size, ids.length, "busybox is listed three times, its CVEs once");
  assert.deepEqual(s.vulnerabilities[0], { id: "CVE-2026-140044", severity: "high", score: 8.7, package: "busybox", version: "1.37.0-r31", fixed: s.vulnerabilities[0]!.fixed });
  assert.ok(ids.includes("CVE-2020-8912"), "a Go advisory is named by its CVE alias");
  assert.equal(s.unscored, 2);
  assert.equal(s.vulnerabilities.find((v) => v.id === "CVE-2020-8912")?.severity, "low");
});

test("a real Vector report: a Debian advisory with no CVE keeps its own ID", () => {
  const s = parseOsv(load("osv-vector.json"));
  assert.ok(s.vulnerabilities.some((v) => v.id === "DSA-6682-1" && v.severity === "low"));
  assert.ok(s.vulnerabilities.some((v) => v.id === "CVE-2026-102010" && v.severity === "high"));
});

test("IDs and severities", () => {
  assert.equal(groupId(["GHSA-x", "GO-2026-1", "CVE-2026-2", "ALPINE-CVE-2026-10"]), "CVE-2026-10");
  assert.equal(groupId(["go-2026-1", "GHSA-x"]), "GHSA-X");
  assert.deepEqual([9, 7, 6.9, 4, 3.9].map(severityOf), ["critical", "high", "medium", "medium", "low"]);
});

test("anything unexpected throws: exit codes, JSON, shapes", () => {
  const dir = mkdtempSync(join(tmpdir(), "vuln-bot-osv-"));
  const file = (text: string) => (writeFileSync(join(dir, "r.json"), text), join(dir, "r.json"));
  assert.deepEqual(readOsv("/missing", 128), { vulnerabilities: [], unscored: 0 });
  assert.deepEqual(readOsv(file('{"results":[]}'), 0), { vulnerabilities: [], unscored: 0 });
  assert.throws(() => readOsv(file('{"results":[]}'), 127), OsvReportError);
  assert.throws(() => readOsv(file('{"results":[]}'), 1), /lists none/);
  assert.throws(() => readOsv(file("not json"), 1), OsvReportError);
  for (const bad of [{}, { results: {} }, { results: [{ packages: [{}] }] }, { results: [{ packages: [{ package: { name: "a" }, vulnerabilities: [{ id: "X" }] }] }] }, { results: [{ packages: [{ package: { name: "a" }, groups: [{ ids: ["X"], max_severity: "bad" }] }] }] }]) {
    assert.throws(() => parseOsv(bad), OsvReportError, JSON.stringify(bad));
  }
});
