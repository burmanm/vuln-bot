import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { appendSummary, redact, REDACTED, runKey, writeOutputs, writeRecord } from "./record.ts";

const ENV = {
  BOB_API_KEY: "bob-key-0123456789",
  VULN_BOT_TOKEN: "ghs_appTokenValue123",
  GITHUB_TOKEN: "ghs_jobTokenValue456",
  ACTIONS_RUNTIME_TOKEN: "runtime-token-value",
  ACTIONS_CACHE_URL: "https://cache.example/abcdef/",
  ACTIONS_STEP_DEBUG: "true",
  OTHER: "not-a-secret-value",
};

test("redact removes key, token and ACTIONS_* values from nested data", () => {
  const data = { a: [`key ${ENV.BOB_API_KEY}`, { b: `Bearer ${ENV.VULN_BOT_TOKEN}` }], [ENV.GITHUB_TOKEN]: ENV.ACTIONS_CACHE_URL, c: ENV.OTHER, d: true, e: 1 };
  const out = redact(data, ENV);
  const text = JSON.stringify(out);
  for (const k of ["BOB_API_KEY", "VULN_BOT_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_CACHE_URL"] as const) assert.ok(!text.includes(ENV[k]), k);
  assert.ok(text.includes(ENV.OTHER));
  assert.equal(out.d, true, "short values such as ACTIONS_STEP_DEBUG=true are not treated as secrets");
  assert.deepEqual(out.a, [`key ${REDACTED}`, { b: `Bearer ${REDACTED}` }]);
});

test("redact works on transcript lines", () => {
  const lines = [`{"jsonrpc":"2.0","params":{"text":"echo ${ENV.BOB_API_KEY}"}}`, "plain"];
  assert.deepEqual(redact(lines, ENV), [`{"jsonrpc":"2.0","params":{"text":"echo ${REDACTED}"}}`, "plain"]);
});

test("the record goes to <runs>/<run id>-<attempt>/<job>.json, redacted", () => {
  const runs = mkdtempSync(join(tmpdir(), "vuln-bot-record-"));
  const env = { ...ENV, GITHUB_RUN_ID: "987", GITHUB_RUN_ATTEMPT: "2" };
  const file = writeRecord(runs, "plan", { token: ENV.GITHUB_TOKEN }, env);
  assert.equal(file, join(runs, "987-2", "plan.json"));
  assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), { token: REDACTED });
  assert.equal(runKey({ GITHUB_RUN_ID: "5" }), "5-1");
  assert.equal(runKey({}, () => 42), "local-42");
});

test("summary and outputs are appended to the Actions files", () => {
  const d = mkdtempSync(join(tmpdir(), "vuln-bot-record-"));
  const env = { GITHUB_STEP_SUMMARY: join(d, "summary.md"), GITHUB_OUTPUT: join(d, "output") };
  writeFileSync(env.GITHUB_OUTPUT, "before=1\n");
  appendSummary({ title: "t", rows: [] }, env);
  writeOutputs({ mode: "full", ids: "A,B", reason: "two\nlines" }, env);
  assert.match(readFileSync(env.GITHUB_STEP_SUMMARY, "utf8"), /^### t\n/);
  assert.equal(readFileSync(env.GITHUB_OUTPUT, "utf8"), "before=1\nmode=full\nids=A,B\nreason=two lines\n");
});
