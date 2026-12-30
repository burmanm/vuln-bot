import assert from "node:assert/strict";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { DEFAULT_SETTINGS, parseOptions, readAgentConfig, UsageError } from "./config.ts";

function dir(files: Record<string, unknown>): string {
  const d = mkdtempSync(join(tmpdir(), "vuln-bot-config-"));
  for (const [name, data] of Object.entries(files)) writeFileSync(join(d, name), typeof data === "string" ? data : JSON.stringify(data));
  return d;
}
const DEFAULT = {
  "settings.json": { vulnBot: { fixer: "bob", commitPrefix: "chore(deps):", limits: { sessionMinutes: 45, idleMinutes: 20 } } },
  "acp.json": { agents: { bob: { command: "node", args: ["${ACTION_ROOT}/node_modules/@ibm/bob/dist/bob.js", "acp"] } } },
};

describe("agent directories", () => {
  test("the default: ${ACTION_ROOT} and node replaced", () => {
    const c = readAgentConfig(undefined, { defaultDir: dir(DEFAULT), root: "/opt/vuln-bot" });
    assert.deepEqual(c.settings, DEFAULT_SETTINGS);
    assert.deepEqual(c.fixer, { command: process.execPath, args: ["/opt/vuln-bot/node_modules/@ibm/bob/dist/bob.js", "acp"] });
  });

  test("a repository directory is merged over it: settings key by key, agents by name", () => {
    const repo = dir({
      "settings.json": { vulnBot: { fixer: "other", reviewers: ["alice"], limits: { idleMinutes: 5 } }, unrelated: true },
      "acp.json": { agents: { other: { command: "/usr/bin/other-agent", env: { A: "1" }, model: "m-1" } } },
    });
    const c = readAgentConfig(repo, { defaultDir: dir(DEFAULT), root: "/r" });
    assert.deepEqual(c.settings, { fixer: "other", commitPrefix: "chore(deps):", reviewers: ["alice"], issueLabels: [], tracker: "issues", dependabot: false, checks: [], limits: { sessionMinutes: 45, idleMinutes: 5 } });
    assert.deepEqual(Object.keys(c.agents).sort(), ["bob", "other"]);
    assert.deepEqual(c.fixer, { command: "/usr/bin/other-agent", env: { A: "1" }, model: "m-1" });
  });

  test("a repository agent of the same name replaces the default one", () => {
    const repo = dir({ "acp.json": { agents: { bob: { command: "/bin/bob" } } } });
    assert.deepEqual(readAgentConfig(repo, { defaultDir: dir(DEFAULT) }).fixer, { command: "/bin/bob" });
  });

  test("invalid configuration is a usage error", () => {
    const base = dir(DEFAULT);
    for (const files of [
      { "acp.json": { agents: { "bad name": { command: "x" } } } },
      { "acp.json": { agents: { bob: { command: "" } } } },
      { "acp.json": { agents: { bob: { command: "x", args: [1] } } } },
      { "acp.json": "{not json" },
      { "settings.json": { vulnBot: { fixer: "nobody" } } },
      { "settings.json": { vulnBot: { limits: { sessionMinutes: -1 } } } },
      { "settings.json": { vulnBot: { reviewers: ["@x y"] } } },
      { "settings.json": { vulnBot: { commitPrefix: "a\nb" } } },
    ]) {
      assert.throws(() => readAgentConfig(dir(files), { defaultDir: base }), UsageError, JSON.stringify(files));
    }
    assert.throws(() => readAgentConfig(join(base, "missing"), { defaultDir: base }), /does not exist/);
  });
});

describe("command-line options", () => {
  test("defaults, and empty values count as unset", () => {
    const o = parseOptions(["--ids", "", "--agent-dir", "", "--mode", ""], {});
    assert.equal(o.mode, "dry-run");
    assert.equal(o.severity, "high");
    assert.equal(o.ids, undefined);
    assert.equal(o.agentDir, undefined);
    assert.equal(o.onDefaultBranch, true);
  });

  test("every option", () => {
    const o = parseOptions(
      ["--mode", "full", "--severity", "Critical", "--ids", "cve-1, CVE-2,cve-1", "--repo", "o/r", "--on-default-branch", "false", "--sha", "a".repeat(40), "--run-url", "https://github.com/o/r/actions/runs/1", "--deadline", "1800000000", "--checkout", "/c", "--report", "/r.json", "--plan", "/p.json", "--fix-dir", "/f", "--runs-dir", "/runs", "--agent-dir", "/a"],
      {},
    );
    assert.deepEqual(o, {
      mode: "full",
      severity: "critical",
      ids: ["CVE-1", "CVE-2"],
      repo: "o/r",
      retry: false, onDefaultBranch: false,
      sha: "a".repeat(40),
      runUrl: "https://github.com/o/r/actions/runs/1",
      deadline: 1_800_000_000_000,
      checkout: "/c",
      report: "/r.json",
      plan: "/p.json",
      fixDir: "/f",
      runsDir: "/runs",
      agentDir: "/a",
    });
  });

  test("--repo overrides GITHUB_REPOSITORY", () => {
    assert.equal(parseOptions([], { GITHUB_REPOSITORY: "env/repo" }).repo, "env/repo");
    assert.equal(parseOptions(["--repo", "flag/repo"], { GITHUB_REPOSITORY: "env/repo" }).repo, "flag/repo");
  });

  test("an invalid value is a usage error", () => {
    for (const args of [["--mode", "yolo"], ["--severity", "urgent"], ["--ids", "a b;c"], ["--repo", "x"], ["--on-default-branch", "yes"], ["--sha", "abc"], ["--run-url", "http://x/y"], ["--deadline", "soon"], ["--unknown", "1"], ["positional"]]) {
      assert.throws(() => parseOptions(args, {}), UsageError, args.join(" "));
    }
  });
});

test("the shipped agent directory starts bob from this install", () => {
  const c = readAgentConfig();
  assert.deepEqual(c.settings, DEFAULT_SETTINGS);
  assert.equal(c.fixer.command, process.execPath);
  assert.ok(existsSync(c.fixer.args![0]!), c.fixer.args![0]);
  assert.match(c.fixer.args![0]!, /node_modules\/@ibm\/bob\/dist\/bob\.js$/);
  assert.deepEqual(c.fixer.args!.slice(1), ["acp", "--accept-license", "--disable-mcp", "--log-level", "warn"]);
});

test("vulnBot.images: checked before anything runs", () => {
  const read = (images: unknown) => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-images-config-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ vulnBot: { images } }));
    return readAgentConfig(dir).settings.images;
  };
  const tag = { images: ["a/b"], tags: [{ file: "v.yaml", path: "x" }], patch: "tag", minor: "none" };
  assert.deepEqual(read({ skip: ["a/own"], components: { b: tag } }), { skip: ["a/own"], components: { b: tag } });
  const bad: Array<[unknown, RegExp]> = [
    [{ components: { b: { ...tag, minor: "major" } } }, /not valid/],
    [{ components: { b: { ...tag, tags: undefined } } }, /"tag" needs "tags"/],
    [{ components: { b: { ...tag, minor: "chart" } } }, /"chart" needs "chart"/],
    [{ components: { b: tag, c: tag } }, /already in the component b/],
    [{ components: { b: { ...tag, tagPattern: "(" } } }, /not a regular expression/],
    [{ components: { b: { ...tag, tagPattern: "1" } } }, /named groups/],
    ...["../v.yaml", "/etc/v.yaml", ".github/x.yml", "a/.git/config"].map((file): [unknown, RegExp] => [{ components: { b: { ...tag, tags: [{ file }] } } }, /not a path inside/]),
  ];
  for (const [images, why] of bad) assert.throws(() => read(images), why);
});

test("vulnBot.issueLabels, dependabot and images.severity", () => {
  const read = (vulnBot: unknown) => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-settings-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ vulnBot }));
    return readAgentConfig(dir).settings;
  };
  const s = read({ issueLabels: ["cve", "cve", "area: deps"], dependabot: true, images: { severity: "critical" } });
  assert.deepEqual(s.issueLabels, ["cve", "area: deps"]);
  assert.equal(s.dependabot, true);
  assert.equal(s.images?.severity, "critical");
  for (const issueLabels of ["cve", [""], [" cve"], ["a,b"], ["a\nb"], ["x".repeat(51)], [1], ["vuln-bot/retry-update"], ["Vuln-Bot"], Array.from({ length: 11 }, (_, i) => `l${i}`)]) assert.throws(() => read({ issueLabels }), /issueLabels/, JSON.stringify(issueLabels));
  assert.throws(() => read({ dependabot: "yes" }), /dependabot must be true or false/);
  assert.throws(() => read({ images: { severity: "urgent" } }), /vulnBot\.images is not valid/);
});

test("vulnBot.tracker and --retry (T-1, T-8)", () => {
  const read = (vulnBot: unknown) => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-tracker-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ vulnBot }));
    return readAgentConfig(dir).settings.tracker;
  };
  assert.equal(read({}), "issues");
  assert.equal(read({ tracker: "alerts" }), "alerts");
  assert.throws(() => read({ tracker: "jira" }), /tracker must be one of issues, alerts/);
  assert.equal(parseOptions([], {}).retry, false);
  assert.equal(parseOptions(["--retry", "", "--ids", ""], {}).retry, false);
  assert.equal(parseOptions(["--retry", "true", "--ids", "CVE-1"], {}).retry, true);
  assert.throws(() => parseOptions(["--retry", "true"], {}), /--retry needs --ids/);
  assert.throws(() => parseOptions(["--retry", "yes", "--ids", "CVE-1"], {}), /true or false/);
});

test("vulnBot.checks (W-1)", () => {
  const read = (checks: unknown) => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-settings-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ vulnBot: { checks } }));
    return readAgentConfig(dir).settings.checks;
  };
  const ok = [{ name: "UI build", run: "npm run build", directory: "ui", minutes: 15 }, { name: "Go", run: "go build ./...", directory: ".", paths: ["go.mod", "pkg"] }];
  assert.deepEqual(read(ok), ok);
  const one = { name: "a", run: "true" };
  for (const bad of ["x", [{ name: "a" }], [{ ...one, name: "a\nb" }], [one, one], [{ ...one, directory: "../x" }], [{ ...one, paths: ["/etc"] }], [{ ...one, paths: [".github/x"] }], [{ ...one, minutes: 0 }], [{ ...one, timeout: 1 }]]) {
    assert.throws(() => read(bad), UsageError, JSON.stringify(bad));
  }
});

test("vulnBot.ci and --pr (C-1, C-3)", () => {
  const read = (ci: unknown) => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-settings-"));
    writeFileSync(join(dir, "settings.json"), JSON.stringify({ vulnBot: { ci } }));
    return readAgentConfig(dir).settings.ci;
  };
  assert.deepEqual(read({ CI: ["Build *", "Unit tests"] }), { CI: ["Build *", "Unit tests"] });
  for (const bad of [[], "CI", { CI: "Build" }, { CI: [] }, { CI: [""] }, { "": ["x"] }, { CI: ["a\nb"] }]) assert.throws(() => read(bad), UsageError, JSON.stringify(bad));

  assert.equal(parseOptions(["--pr", "12"], {}).pr, 12);
  assert.equal(parseOptions(["--pr", "vuln-bot/0a-1", "--retry", "true"], {}).pr, "vuln-bot/0a-1");
  assert.equal(parseOptions(["--pr", ""], {}).pr, undefined);
  for (const bad of ["0", "x", "vuln-bot/", "vuln-bot/a b", "vuln-bot/a/../b", "main"]) assert.throws(() => parseOptions(["--pr", bad], {}), UsageError, bad);
});
