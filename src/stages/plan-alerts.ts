/**
 * The plan stage's tracker part for `vulnBot.tracker: "alerts"` (design:
 * "Code scanning alerts as the tracker").
 *
 * 1. Read the attempts, the bot PRs and the dismissed alerts.
 * 2. Plan, and write the SARIF file next to the run record in every mode.
 * 3. Unless the mode is `dry-run`, upload it for the default branch and wait
 *    for GitHub to process it. The upload is always the full list (T-2).
 * 4. Read the alert numbers, for the links in the PR body.
 *
 * A read that fails throws, so nothing was uploaded and the job fails. A
 * failed upload is returned as a failure: the record and the summary are
 * still written, and the stage exits 1 (R-3).
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type AlertPlan, planAlerts, type TrackedPr } from "../core/alert-planner.ts";
import { decodePrMarker } from "../core/markers.ts";
import type { SummaryRow } from "../core/render.ts";
import { type Sarif, SARIF_TOOL, toSarif } from "../core/sarif.ts";
import type { Mode, Severity, UsableScan } from "../core/schemas.ts";
import { GitHubApiError } from "../github/client.ts";
import type { LinkedPr, Repo } from "../github/repo.ts";
import { redact, runKey } from "../record.ts";
import { errorText, repoUrlOf, type StageContext } from "./context.ts";

export const SARIF_FILE = "vuln-bot.sarif";
/** How long to wait for GitHub to process an upload. */
const POLLS = 20;
const POLL_MS = 3_000;

export interface AlertsInput {
  scan: UsableScan;
  repo: Repo;
  repoName: string;
  mode: Mode;
  severity: Severity;
  imageSeverity: Severity;
  onlyIds?: readonly string[];
  retry: boolean;
  runsDir: string;
}

export interface AlertsOutcome {
  plan: AlertPlan;
  /** Alert number per tracked ID; empty in `dry-run`. */
  alertNumbers: Record<string, number>;
  rows: SummaryRow[];
  /** Why the upload did not go through. */
  failure?: string;
}

export function trackedPr(p: LinkedPr): TrackedPr {
  const marker = decodePrMarker(p.body);
  return { number: p.number, state: p.state, merged: p.merged, mergeable: p.mergeable, headRef: p.headRef, ids: marker?.ids ?? [], run: marker?.run ?? "" };
}

export async function trackWithAlerts(a: AlertsInput, ctx: StageContext, record: Record<string, unknown>): Promise<AlertsOutcome> {
  const { repo, scan } = a;
  const attempts = await repo.readAttempts();
  const reported = new Set(scan.findings.map((f) => f.id));
  const prs = (await repo.listBotPulls(Object.entries(attempts).flatMap(([id, x]) => (x.pr !== undefined && reported.has(id) ? [x.pr] : [])))).map(trackedPr);
  let dismissed: Set<string>;
  try {
    dismissed = new Set((await repo.listScanningAlerts(SARIF_TOOL, "dismissed")).map((x) => x.id));
  } catch (e) {
    if (e instanceof GitHubApiError && e.status === 403) throw new Error(`the code scanning alerts cannot be read: the repository needs Advanced Security, and the job "security-events: write" (${e.message})`);
    throw e;
  }

  const plan = planAlerts({
    scan,
    prs,
    attempts,
    dismissed,
    config: { severity: a.severity, imageSeverity: a.imageSeverity, mode: a.mode, retry: a.retry, ...(a.onlyIds !== undefined ? { onlyIds: a.onlyIds } : {}) },
  });
  record.attempts = attempts;
  record.prs = prs;
  record.dismissed = [...dismissed];
  record.leftToDependabot = plan.leftToDependabot.map((f) => f.id);
  record.fixReasons = plan.fixReasons;

  const sarif = toSarif(plan.tracked, { prBase: `${repoUrlOf(ctx.env, a.repoName)}/pull/` });
  const dir = join(a.runsDir, runKey(ctx.env));
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, SARIF_FILE), `${JSON.stringify(redact(sarif, ctx.env), null, 2)}\n`);

  let alertNumbers: Record<string, number> = {};
  let failure: string | undefined;
  let uploaded = "dry-run: not uploaded";
  if (a.mode !== "dry-run") {
    try {
      uploaded = await upload(repo, scan.sha, sarif, ctx);
      const tracked = new Set(plan.tracked.map((t) => t.finding.id));
      alertNumbers = Object.fromEntries((await repo.listScanningAlerts(SARIF_TOOL, "open")).filter((x) => tracked.has(x.id)).map((x) => [x.id, x.number]));
    } catch (e) {
      failure = errorText(e);
      uploaded = "failed";
    }
  }
  record.upload = failure ?? uploaded;

  const row = (id: string, severity: string, action: string, outcome: string, reason: string): SummaryRow => ({ id, severity, ...(alertNumbers[id] !== undefined ? { issue: alertNumbers[id] } : {}), action, outcome, reason });
  const rows = [
    ...plan.tracked.map(({ finding: f }) => row(f.id, f.severity, "alert", uploaded, plan.fixReasons[f.id] ?? "")),
    ...plan.leftToDependabot.map((f) => row(f.id, f.severity, "none", "left to Dependabot", f.fix.text === "" ? "it has a Dependabot alert, which names no patched version" : `it has a Dependabot alert; fix: ${f.fix.text}`)),
  ];
  return { plan, alertNumbers, rows, ...(failure !== undefined ? { failure } : {}) };
}

/** Throws when GitHub refuses the upload or rejects it while processing. */
async function upload(repo: Repo, sha: string, sarif: Sarif, ctx: StageContext): Promise<string> {
  const sleep = ctx.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const id = await repo.uploadSarif({ sha, ref: `refs/heads/${await repo.getDefaultBranch()}`, sarif });
  for (let i = 0; i < POLLS; i++) {
    const s = await repo.sarifStatus(id);
    if (s.status === "complete") return "uploaded";
    if (s.status === "failed") throw new Error(`GitHub rejected the SARIF upload: ${s.errors.join("; ") || "no reason given"}`);
    await sleep(POLL_MS);
  }
  ctx.io.stderr("vuln-bot: GitHub is still processing the SARIF upload; going on without its verdict\n");
  return "uploaded, still processing";
}
