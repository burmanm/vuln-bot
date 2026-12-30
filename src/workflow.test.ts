/**
 * Static checks of the reference workflow and the action (item 41), based
 * on review-bot src/ci/workflow.test.ts at commit 7fcb9d0. Not a substitute
 * for actionlint: these pin down the security properties (G-5, R-1, D-1)
 * so a later edit cannot drop one silently.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { parse, stringify } from "yaml";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

interface Step {
  id?: string;
  name?: string;
  if?: string;
  uses?: string;
  run?: string;
  with?: Record<string, unknown>;
  env?: Record<string, string>;
  "continue-on-error"?: boolean;
}
interface Job {
  if?: string;
  needs?: string | string[];
  "runs-on": string;
  permissions?: Record<string, string>;
  "timeout-minutes"?: number;
  outputs?: Record<string, string>;
  steps: Step[];
}
interface Workflow {
  on: { schedule: Array<{ cron: string }>; workflow_dispatch: { inputs: Record<string, { description?: string; type?: string; options?: string[]; default?: string; required?: boolean }> } };
  permissions: Record<string, string>;
  concurrency: { group: string; "cancel-in-progress": boolean };
  jobs: Record<string, Job>;
}

const wf = parse(read("workflows/vuln-bot.yml")) as Workflow;
const action = parse(read("action/action.yml")) as { inputs: Record<string, unknown>; outputs: Record<string, { value: string }>; runs: { using: string; steps: Step[] } };
const VULN_BOT_ACTION = /^VULN_BOT_OWNER\/vuln-bot\/action@[0-9a-f]{40}$/;
const PINNED = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+(\/[A-Za-z0-9._/-]+)?@[0-9a-f]{40}$/;
const job = (name: string) => wf.jobs[name]!;
const stepUsing = (j: Job, prefix: string) => j.steps.filter((s) => s.uses?.startsWith(prefix));
const vulnBotStep = (name: string) => {
  const steps = job(name).steps.filter((s) => s.uses !== undefined && VULN_BOT_ACTION.test(s.uses));
  assert.equal(steps.length, 1, `${name}: one vuln-bot step`);
  return steps[0]!;
};

test("triggers: a nightly schedule and a manual dispatch with mode and ids", () => {
  assert.deepEqual(Object.keys(wf.on).sort(), ["schedule", "workflow_dispatch"]);
  assert.deepEqual(wf.on.schedule.map((s) => s.cron), ["23 2 * * *"]);
  const inputs = wf.on.workflow_dispatch.inputs;
  assert.deepEqual(inputs.mode, { description: inputs.mode!.description, type: "choice", options: ["dry-run", "issues", "full"], default: "dry-run" });
  assert.equal(inputs.ids?.type, "string");
  assert.equal(inputs.ids?.required, false);
  assert.equal(inputs.retry?.type, "boolean");
  assert.equal(inputs.retry?.default, false);
  assert.equal(inputs.pr?.type, "string");
});

test("workflow level: no permissions, one concurrency group that does not cancel", () => {
  assert.deepEqual(wf.permissions, {});
  assert.equal(wf.concurrency["cancel-in-progress"], false);
  // A PR's CI has its own group: in the nightly run's, it would replace a pending one.
  assert.equal(wf.concurrency.group, "vuln-bot${{ github.event_name == 'workflow_run' && format('-{0}', github.event.workflow_run.head_branch) || inputs.pr && format('-pr-{0}', inputs.pr) || '' }}");
});

test("each job's permissions exactly, and no job requests workflows (G-5, R-1)", () => {
  assert.deepEqual(Object.keys(wf.jobs), ["scan-plan", "ci-plan", "fix", "publish"]);
  assert.deepEqual(job("scan-plan").permissions, { contents: "read", issues: "write", "pull-requests": "read" });
  assert.deepEqual(job("ci-plan").permissions, { contents: "read", actions: "read", "pull-requests": "read" });
  assert.deepEqual(job("fix").permissions, { contents: "read" });
  assert.deepEqual(job("publish").permissions, { contents: "read", issues: "read", "pull-requests": "read" });
  for (const [name, j] of Object.entries(wf.jobs)) {
    assert.ok(!Object.keys(j.permissions ?? {}).includes("workflows"), name);
    assert.equal(j["runs-on"], "ubuntu-24.04", name);
  }
  assert.ok(!/workflows:\s*write|permission-workflows/.test(read("workflows/vuln-bot.yml")));
});

test("the App token: only in publish, with contents, pull-requests and issues write, skipped in dry-run", () => {
  for (const name of ["scan-plan", "ci-plan", "fix"]) assert.deepEqual(stepUsing(job(name), "actions/create-github-app-token@"), [], name);
  const [app] = stepUsing(job("publish"), "actions/create-github-app-token@");
  assert.ok(app);
  assert.equal(app.if, "(needs.scan-plan.outputs.mode || needs.ci-plan.outputs.mode) != 'dry-run'");
  // app-id is deprecated in create-github-app-token; the App is named by its client ID.
  assert.equal(app.with?.["client-id"], "${{ vars.VULN_BOT_APP_CLIENT_ID }}");
  assert.equal(app.with?.["app-id"], undefined);
  const perms = Object.entries(app.with ?? {}).filter(([k]) => k.startsWith("permission-"));
  assert.deepEqual(Object.fromEntries(perms), { "permission-contents": "write", "permission-pull-requests": "write", "permission-issues": "write" });
  assert.ok(!/VULN_BOT_APP_PRIVATE_KEY/.test(stringify(job("scan-plan"))) && !/VULN_BOT_APP_PRIVATE_KEY/.test(stringify(job("fix"))));
});

test("the fix job holds no secret but BOB_API_KEY, gives the agent no token, and checks out without credentials", () => {
  const text = stringify(job("fix"));
  assert.deepEqual([...new Set([...text.matchAll(/secrets\.([A-Za-z0-9_]+)/g)].map((m) => m[1]))], ["BOB_API_KEY"]);
  assert.ok(!/github\.token|GITHUB_TOKEN/.test(text), "no token is handed to the stage or bob");
  const fix = vulnBotStep("fix");
  assert.equal(fix.with?.token, undefined);
  assert.deepEqual(fix.env, { BOB_API_KEY: "${{ secrets.BOB_API_KEY }}" });
  for (const s of stepUsing(job("fix"), "actions/checkout@")) assert.equal(s.with?.["persist-credentials"], false);
  for (const s of stepUsing(job("scan-plan"), "actions/checkout@")) assert.equal(s.with?.["persist-credentials"], false);
  assert.equal(job("fix")["timeout-minutes"], 60);
  assert.match(job("fix").steps[0]!.run ?? "", /\(60 - 3\) \* 60/);
});

test("every uses: is pinned by a 40-character SHA, in the workflow and the action", () => {
  const uses = [...Object.values(wf.jobs).flatMap((j) => j.steps), ...action.runs.steps].flatMap((s) => (s.uses ? [s.uses] : []));
  assert.ok(uses.length > 10);
  for (const u of uses) assert.ok(PINNED.test(u) || VULN_BOT_ACTION.test(u), u);
});

test("the jobs run when the design says", () => {
  assert.equal(job("scan-plan").if, "(github.event_name == 'schedule' && vars.VULN_BOT_MODE != '') || (github.event_name == 'workflow_dispatch' && inputs.pr == '')");
  // R-3: after a plan job that failed, neither of the others runs.
  const work = "${{ !cancelled() && ((needs.scan-plan.result == 'success' && needs.scan-plan.outputs.has-fix-work == 'true') || (needs.ci-plan.result == 'success' && needs.ci-plan.outputs.has-fix-work == 'true')) }}";
  assert.deepEqual(job("fix").needs, ["scan-plan", "ci-plan"]);
  assert.equal(job("fix").if, work);
  assert.deepEqual(job("publish").needs, ["scan-plan", "ci-plan", "fix"]);
  assert.equal(job("publish").if, work);
  assert.equal(job("scan-plan")["timeout-minutes"], 60);
  assert.equal(job("publish")["timeout-minutes"], 15);
});

test("ci-plan runs for this repository's bot PRs only, holds no secret, and gives the PR's head to the other jobs (C-3)", () => {
  const j = job("ci-plan");
  for (const part of ["github.event.workflow_run.head_repository.full_name == github.repository", "startsWith(github.event.workflow_run.head_branch, 'vuln-bot/')", "github.event.workflow_run.event == 'pull_request'", "|| inputs.pr != ''"]) assert.ok(j.if!.includes(part), part);
  assert.doesNotMatch(stringify(j), /secrets\./);
  assert.equal(vulnBotStep("ci-plan").with?.pr, "${{ inputs.pr || github.event.workflow_run.head_branch }}");
  for (const s of stepUsing(j, "actions/checkout@")) assert.deepEqual(s.with, { "persist-credentials": false });
  // The PR's commits (at most 4) and the scanned one.
  assert.equal(stepUsing(job("fix"), "actions/checkout@")[0]?.with?.["fetch-depth"], 5);
  assert.equal(vulnBotStep("publish").with?.pr, "${{ needs.ci-plan.outputs.pr }}");
});

test("the plan step gets every input; outputs come from the plan step and the SHA step", () => {
  const plan = vulnBotStep("scan-plan");
  assert.equal(plan.id, "plan");
  assert.deepEqual(plan.with, {
    stage: "plan",
    token: "${{ github.token }}",
    mode: "${{ inputs.mode || vars.VULN_BOT_MODE || 'dry-run' }}",
    ids: "${{ inputs.ids }}",
    retry: "${{ inputs.retry }}",
    severity: "${{ vars.VULN_BOT_SEVERITY || 'high' }}",
    "agent-dir": "${{ vars.VULN_BOT_AGENT_DIR }}",
    report: "${{ runner.temp }}/vuln-bot/mend-results.json",
    images: "",
    plan: "${{ runner.temp }}/vuln-bot/plan/plan.json",
    sha: "${{ steps.sha.outputs.sha }}",
    "on-default-branch": "${{ github.event_name == 'schedule' || github.ref_name == github.event.repository.default_branch }}",
  });
  assert.deepEqual(job("scan-plan").outputs, {
    sha: "${{ steps.sha.outputs.sha }}",
    mode: "${{ steps.plan.outputs.mode }}",
    ids: "${{ steps.plan.outputs.ids }}",
    "has-fix-work": "${{ steps.plan.outputs.has-fix-work }}",
  });
  assert.doesNotMatch(stringify(job("scan-plan")), /--update/);
});

test("publish takes mode, ids and sha from the plan job's outputs, and the fix artifact may be missing", () => {
  const p = vulnBotStep("publish");
  assert.equal(p.with?.mode, "${{ needs.scan-plan.outputs.mode || needs.ci-plan.outputs.mode }}");
  assert.equal(p.with?.ids, "${{ needs.scan-plan.outputs.ids || needs.ci-plan.outputs.ids }}");
  assert.equal(p.with?.sha, "${{ needs.scan-plan.outputs.sha || needs.ci-plan.outputs.sha }}");
  assert.equal(p.with?.token, "${{ steps.app.outputs.token || github.token }}");
  assert.equal(p.with?.["app-slug"], "${{ steps.app.outputs.app-slug }}");
  const downloads = stepUsing(job("publish"), "actions/download-artifact@");
  assert.deepEqual(downloads.map((d) => [d.with?.name, d["continue-on-error"] ?? false]), [["vuln-bot-plan", false], ["vuln-bot-fix", true]]);
  const [checkout] = stepUsing(job("publish"), "actions/checkout@");
  assert.equal(checkout?.with?.["persist-credentials"], true);
  assert.equal(checkout?.with?.ref, "${{ needs.scan-plan.outputs.sha || needs.ci-plan.outputs.sha }}");
});

test("everything vuln-bot writes goes under runner.temp, never the checkout", () => {
  for (const j of Object.values(wf.jobs)) {
    for (const s of j.steps) {
      for (const [k, v] of Object.entries(s.with ?? {})) {
        if (["report", "plan", "fix-dir", "path"].includes(k)) assert.match(String(v), /^\$\{\{ runner\.temp \}\}\/vuln-bot\//, `${s.name}: ${k}`);
      }
    }
  }
});

test("the action: the token only as VULN_BOT_TOKEN, inputs never inside the script text", () => {
  assert.equal(action.runs.using, "composite");
  const run = action.runs.steps.find((s) => s.id === "run")!;
  assert.equal(run.env?.VULN_BOT_TOKEN, "${{ inputs.token }}");
  for (const s of action.runs.steps) assert.ok(!(s.run ?? "").includes("${{"), `${s.name}: no expression in a script`);
  assert.ok(!(run.run ?? "").includes("VULN_BOT_TOKEN"), "the token is not an argument");
  assert.match(action.runs.steps.find((s) => s.name === "Install vuln-bot")!.run ?? "", /^npm ci --ignore-scripts/);
  for (const input of ["stage", "token", "mode", "ids", "retry", "pr", "severity", "agent-dir", "report", "images", "plan", "fix-dir", "sha", "on-default-branch", "deadline", "app-slug"]) assert.ok(input in action.inputs, input);
  assert.deepEqual(Object.keys(action.outputs).sort(), ["has-fix-work", "ids", "mode", "pr", "sha"]);
  assert.equal(action.runs.steps[0]!.with?.["node-version"], 22);
});

test("the image tools: pinned, checked before use, and installed only for an image scan (I-13)", () => {
  const tools = action.runs.steps.find((s) => s.id === "tools")!;
  assert.equal(tools.if, "inputs.images != ''");
  const script = tools.run ?? "";
  assert.equal(script.match(/_sha=[0-9a-f]{64}\b/g)?.length, 4, "a sha256 per tool and architecture");
  assert.doesNotMatch(script, /releases\/latest/);
  assert.ok(script.indexOf("sha256sum --check --strict") < script.indexOf("tar -xzf") && script.indexOf("sha256sum") < script.indexOf("chmod +x"));
});

test("vuln-bot's own CI: read-only, pinned, typecheck and tests on pushes to master and on PRs", () => {
  const ci = parse(read(".github/workflows/ci.yml")) as { on: Record<string, unknown>; permissions: Record<string, string>; jobs: Record<string, Job> };
  assert.deepEqual(Object.keys(ci.on).sort(), ["pull_request", "push"]);
  assert.deepEqual(ci.on.push, { branches: ["master"] });
  assert.deepEqual(ci.permissions, {});
  const check = ci.jobs.check!;
  assert.deepEqual(check.permissions, { contents: "read" });
  for (const s of check.steps) if (s.uses) assert.match(s.uses, PINNED, s.uses);
  assert.equal(check.steps.find((s) => s.uses?.startsWith("actions/checkout@"))?.with?.["persist-credentials"], false);
  assert.deepEqual(check.steps.flatMap((s) => (s.run ? [s.run] : [])), ["npm ci --ignore-scripts --no-audit --no-fund", "npm run typecheck", "npm test"]);
});
