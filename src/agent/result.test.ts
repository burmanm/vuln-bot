import assert from "node:assert/strict";
import { test } from "node:test";
import { checkClaims, extractResult } from "./result.ts";

const entry = (id: string, status = "fixed") => ({ id, status, from: "1", to: "2", files: ["gradle.properties"], note: "n" });
const block = (data: unknown, info = "json") => `\`\`\`${info}\n${JSON.stringify(data)}\n\`\`\``;

test("the last json block wins over an earlier diff block and an earlier json block", () => {
  const text = [
    "I changed it:",
    "```diff\n-guava = 1\n+guava = 2\n```json not a fence opener inside? no\n```",
    block({ results: [entry("CVE-OLD")] }),
    "Then:",
    "````diff\n```json\n{\"results\": []}\n```\n````",
    block({ results: [entry("cve-1")] }),
  ].join("\n\n");
  assert.deepEqual(extractResult(text), { results: [entry("CVE-1")] });
});

test("a json block inside another fence is not taken", () => {
  const text = `\`\`\`\`markdown\n${block({ results: [entry("CVE-9")] })}\n\`\`\`\``;
  assert.deepEqual(extractResult(text), { error: "there is no ```json block" });
});

test("schema errors and bad JSON", () => {
  assert.match((extractResult(block({ results: [{ id: "X", status: "done" }] })) as { error: string }).error, /does not match the result format/);
  assert.match((extractResult("```json\n{oops\n```") as { error: string }).error, /not valid JSON/);
  assert.match((extractResult("no block") as { error: string }).error, /no ```json block/);
  assert.match((extractResult(block({ results: [], extra: 1 })) as { error: string }).error, /does not match/);
});

test("IDs that were not requested are errors; missing IDs are reported, not rejected", () => {
  const r = { results: [entry("CVE-1"), entry("CVE-3"), entry("CVE-1", "not-fixed")] } as const;
  assert.deepEqual(checkClaims({ results: [...r.results] as never }, ["CVE-1", "cve-2"]), {
    errors: ["CVE-3 was not requested", "CVE-1 is listed more than once"],
    missingIds: ["CVE-2"],
  });
  assert.deepEqual(checkClaims({ results: [entry("CVE-1") as never] }, ["CVE-1"]), { errors: [], missingIds: [] });
});
