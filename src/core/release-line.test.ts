import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { candidates, chartCandidates, judge, parseTag } from "./release-line.ts";

describe("tags", () => {
  test("prefix, version and variant", () => {
    assert.deepEqual(parseTag("v1.33.2"), { prefix: "v", major: 1, minor: 33, patch: 2, variant: "" });
    assert.deepEqual(parseTag("0.64.0-distroless-libc")?.variant, "-distroless-libc");
    for (const t of ["latest", "1.31-alpine3.24-slim", "13.4", "sha-0123abc", "mission-control-1.19.0"]) assert.equal(parseTag(t), undefined, t);
  });
  test("a custom pattern, for a two-part tag", () => {
    const p = "(?<major>\\d+)\\.(?<minor>\\d+)(?<variant>-alpine[\\d.]+-slim)";
    assert.deepEqual(parseTag("1.31-alpine3.24-slim", p), { prefix: "", major: 1, minor: 31, patch: 0, variant: "-alpine3.24-slim" });
    assert.deepEqual(candidates("1.31-alpine3.24-slim", ["1.32-alpine3.24-slim", "1.33-alpine3.25-slim", "1.33"], p).minor, { tag: "1.32-alpine3.24-slim" });
  });
});

describe("candidates", () => {
  test("the design's Grafana example: version order, never a beta or another major", () => {
    const tags = ["13.0.1", "12.4.15", "12.4.17", "12.5.0-beta1", "12.5.3", "13.0.0", "12.4.9", "12.4.17-ubuntu", "12.5", "latest"];
    assert.deepEqual(candidates("12.4.14", tags), { patch: { tag: "12.4.17" }, minor: { tag: "12.5.3" }, newestMajor: "13.0.1" });
  });
  test("numbers, not text: 3.7.11 is newer than 3.7.9", () => assert.deepEqual(candidates("3.7.9", ["3.7.10", "3.7.11"]).patch, { tag: "3.7.11" }));
  test("the variant and prefix must match exactly", () => {
    assert.deepEqual(candidates("4.0.20-ubi", ["4.0.21", "4.0.22-ubi8", "4.0.21-ubi", "v4.0.23-ubi"]), { patch: { tag: "4.0.21-ubi" } });
    assert.deepEqual(candidates("v1.0.0", ["1.0.1"]), {});
  });
  test("a tag that is not a version has none", () => assert.deepEqual(candidates("latest", ["1.0.0"]), {}));
});

describe("chart candidates", () => {
  const index = [
    { version: "11.6.2", appVersion: "12.4.15" },
    { version: "11.6.3", appVersion: "12.4.15" },
    { version: "11.7.0", appVersion: "12.5.3" },
    { version: "11.8.0-rc.1", appVersion: "12.6.0" },
    { version: "12.0.0", appVersion: "12.7.0" },
    { version: "11.5.0", appVersion: "12.9.0" },
  ];
  test("newer charts on the same major; the highest chart for an app version", () => {
    assert.deepEqual(chartCandidates("12.4.14", "11.6.1", index), { patch: { tag: "12.4.15", chart: "11.6.3" }, minor: { tag: "12.5.3", chart: "11.7.0" } });
  });
  test("the image tag keeps its prefix and variant", () => {
    assert.deepEqual(chartCandidates("v12.4.14-ubi", "11.6.1", index).patch, { tag: "v12.4.15-ubi", chart: "11.6.3" });
  });
});

test("a candidate must clear something and add nothing", () => {
  const s = (...x: string[]) => new Set(x);
  assert.deepEqual(judge(s("A", "B"), s("B")), { ok: true, clears: ["A"], adds: [], remaining: 1 });
  assert.equal(judge(s("A"), s("A")).ok, false);
  assert.deepEqual(judge(s("A", "B"), s("C")), { ok: false, clears: ["A", "B"], adds: ["C"], remaining: 1 });
});
