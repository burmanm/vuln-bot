import assert from "node:assert/strict";
import { test } from "node:test";
import { inRange } from "./version-range.ts";

test("versions inside and outside GitHub's ranges", () => {
  const cases: Array<[string, string, boolean]> = [
    ["7.8.5", ">= 7.0.0, < 7.8.6", true],
    ["7.8.6", ">= 7.0.0, < 7.8.6", false],
    ["6.1.0", ">= 7.0.0, < 7.8.6", false],
    ["7.10.0", "< 7.9.0", false],
    ["1.0.8", "<= 1.0.8", true],
    ["1.0.9", "<= 1.0.8", false],
    ["1.2.3", "= 1.2.3", true],
    ["1.2", "= 1.2.0", true],
    ["2.0.0", "> 1", true],
    ["v0.38.0", "< 0.39.0", true],
    ["2.0.0-rc.1", "< 2.0.0", true],
    ["2.0.0-rc.2", "< 2.0.0-rc.10", true],
    ["2.0.0-alpha", ">= 2.0.0-1", true],
    ["2.0.0+incompatible", ">= 2.0.0", true],
    ["v0.0.0-20240101000000-abcdef123456", "< 0.1.0", true],
  ];
  for (const [version, range, want] of cases) assert.equal(inRange(version, range), want, `${version} in ${range}`);
});

test("what cannot be read is undefined, not outside", () => {
  assert.equal(inRange("latest", "< 1.0.0"), undefined);
  assert.equal(inRange("1.0.0", ""), undefined);
  assert.equal(inRange("1.0.0", "~> 1.0"), undefined);
  assert.equal(inRange("2.0.0", "< 1.0.0, nonsense"), undefined);
});
