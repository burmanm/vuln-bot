/**
 * The GitHub operations vuln-bot uses (item 16), over the copied client.
 *
 * Bot issues and their PRs are read with one paged GraphQL query (design:
 * "Reading issues and their PRs from GitHub"): issues by the `vuln-bot`
 * label, and for each issue the PRs that close it through `Fixes #N`
 * (`closedByPullRequestsReferences`, closed PRs included). Only PRs whose
 * head branch starts with `vuln-bot/` count; the issue's latest bot PR is
 * the highest-numbered one. GitHub search is never used: it lags behind
 * writes, which would let the bot open duplicate issues.
 *
 * With the `alerts` tracker (T-1) there are no issues to go through: bot PRs
 * are the open PRs from `vuln-bot/` branches and the ones named by number
 * (T-7), findings are uploaded as SARIF, and attempts are kept in
 * `attempts.json` on the branch `vuln-bot-state` (T-6).
 *
 * Writes that may take effect and still fail (POST) are retried only with a
 * probe that first looks for the effect.
 */
import { gzipSync } from "node:zlib";
import { Value } from "typebox/value";
import type { CiJob, CiRun } from "../core/ci.ts";
import { BRANCH_PREFIX, decodeIssueMarker } from "../core/markers.ts";
import type { BotIssue, BotPr } from "../core/planner.ts";
import { type Attempt, AttemptsFile, canonicalId, schemaErrors } from "../core/schemas.ts";
import { GitHubApiError, type GitHubClient } from "./client.ts";

export const LABEL_COLORS: Record<string, string> = {
  "vuln-bot": "d73a4a",
  "vuln-bot/retry-update": "fbca04",
  dependencies: "0366d6",
  security: "b60205",
};

/** A linked PR with its body, as GraphQL returns it. */
export interface LinkedPr extends BotPr {
  body: string;
}

export interface RepoIssue extends BotIssue {
  /** Every linked bot PR (head branch `vuln-bot/…`), highest number first. */
  botPrs: LinkedPr[];
}

const ISSUES_QUERY = `query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    issues(labels: ["vuln-bot"], states: [OPEN, CLOSED], first: 50, after: $after, orderBy: {field: CREATED_AT, direction: ASC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        state
        title
        body
        createdAt
        labels(first: 50) { nodes { name } }
        closedByPullRequestsReferences(first: 50, includeClosedPrs: true) {
          nodes { number state merged headRefName mergeable body }
        }
      }
    }
  }
}`;

/** The account behind Dependabot's PRs and commits. */
const DEPENDABOT = "dependabot[bot]";

const ERRORS_QUERY = `query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    vulnerabilityAlerts(states: [OPEN], first: 100, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes { number dependabotUpdate { error { title body } } }
    }
  }
}`;

interface GqlErrors {
  repository: {
    vulnerabilityAlerts: {
      pageInfo: { hasNextPage: boolean; endCursor: string | null };
      nodes: Array<{ number: number; dependabotUpdate: { error: { title: string; body: string } | null } | null } | null>;
    } | null;
  } | null;
}

interface GqlPr {
  number: number;
  state: "OPEN" | "CLOSED" | "MERGED";
  merged: boolean;
  headRefName: string;
  mergeable: "MERGEABLE" | "CONFLICTING" | "UNKNOWN";
  body: string | null;
}
interface GqlIssue {
  number: number;
  state: "OPEN" | "CLOSED";
  title: string;
  body: string | null;
  createdAt: string;
  labels: { nodes: Array<{ name: string }> };
  closedByPullRequestsReferences: { nodes: Array<GqlPr | null> };
}
interface GqlIssues {
  repository: { issues: { pageInfo: { hasNextPage: boolean; endCursor: string | null }; nodes: Array<GqlIssue | null> } } | null;
}

interface RestIssue {
  number: number;
  state: string;
  title: string;
  body: string | null;
  pull_request?: unknown;
}
interface RestPull {
  number: number;
  html_url: string;
  state: string;
  user?: { login: string } | null;
  head: { ref: string; sha: string; repo?: { full_name: string } | null };
  base?: { ref: string };
}
interface RestPullDetail extends RestPull {
  title: string;
  merged: boolean;
  /** null while GitHub computes it. */
  mergeable: boolean | null;
  body: string | null;
}

/** The branch and file that keep the attempts (T-6). Not under `vuln-bot/`, which is for fix branches. */
export const STATE_BRANCH = "vuln-bot-state";
export const ATTEMPTS_PATH = "attempts.json";
const STATE_MESSAGE = "vuln-bot: record attempts";

/** A code scanning alert, as far as vuln-bot reads it. */
export interface ScanningAlert {
  number: number;
  /** The rule ID, which is the finding's ID. */
  id: string;
}

/** A PR as the CI loop reads it. */
export interface PullInfo {
  number: number;
  state: string;
  title: string;
  body: string;
  author: string;
  headRef: string;
  headSha: string;
  /** False for a PR from a fork. */
  sameRepo: boolean;
}

interface RestRun {
  id: number;
  workflow_id: number;
  name: string;
  event: string;
  status: string;
  path: string;
  head_branch: string | null;
  head_repository: { full_name: string } | null;
}
interface RestJob {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  steps?: Array<{ name: string; conclusion: string | null; started_at: string | null }>;
}

const MAX_PAGES = 40;

export class Repo {
  readonly owner: string;
  readonly name: string;
  private readonly client: GitHubClient;

  constructor(client: GitHubClient, repo: string) {
    const m = /^([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+)$/.exec(repo);
    if (!m) throw new Error(`invalid repository: ${repo}`);
    this.client = client;
    this.owner = m[1]!;
    this.name = m[2]!;
  }

  private get base(): string {
    return `repos/${this.owner}/${this.name}`;
  }

  /** Every issue with the `vuln-bot` label, open and closed, with its linked bot PRs. */
  async listBotIssues(): Promise<RepoIssue[]> {
    const out: RepoIssue[] = [];
    let after: string | null = null;
    for (let page = 0; ; page++) {
      if (page >= MAX_PAGES) throw new Error(`more than ${MAX_PAGES} pages of vuln-bot issues`);
      const data: GqlIssues = await this.client.graphql<GqlIssues>(ISSUES_QUERY, { owner: this.owner, name: this.name, after });
      const issues = data.repository?.issues;
      if (issues === undefined) throw new Error(`repository ${this.owner}/${this.name} not found`);
      for (const node of issues.nodes) if (node !== null) out.push(toIssue(node));
      if (!issues.pageInfo.hasNextPage || issues.pageInfo.endCursor === null) return out;
      after = issues.pageInfo.endCursor;
    }
  }

  /** The open Dependabot alerts, as the API returns them. The token needs `vulnerability-alerts: read`. */
  async listDependabotAlerts(): Promise<unknown[]> {
    return this.client.paginate<unknown>(`${this.base}/dependabot/alerts?state=open`);
  }

  /**
   * Dependabot's open PRs against the default branch, with their commit
   * messages. One that someone else has pushed to is left out: its diff is
   * no longer what Dependabot made.
   */
  async listDependabotPulls(): Promise<Array<{ number: number; messages: string[] }>> {
    const full = `${this.owner}/${this.name}`.toLowerCase();
    const open = (await this.client.paginate<RestPull>(`${this.base}/pulls?state=open`)).filter((p) => p.user?.login === DEPENDABOT && p.head.repo?.full_name.toLowerCase() === full);
    if (open.length === 0) return [];
    const base = await this.getDefaultBranch();
    const out: Array<{ number: number; messages: string[] }> = [];
    for (const p of open.filter((x) => x.base?.ref === base)) {
      const commits = await this.client.paginate<{ author: { login?: string } | null; commit: { message: string; verification?: { verified: boolean } } }>(`${this.base}/pulls/${p.number}/commits`);
      if (commits.every((c) => c.author?.login === DEPENDABOT && c.commit.verification?.verified === true)) out.push({ number: p.number, messages: commits.map((c) => c.commit.message) });
    }
    return out;
  }

  /** A PR's change as a git diff. */
  async pullDiff(number: number): Promise<string> {
    return this.client.get<string>(`${this.base}/pulls/${number}`, { accept: "application/vnd.github.diff", text: true });
  }

  /** Why Dependabot could not update a package, by the number of the open alert. Only GraphQL has it. */
  async dependabotErrors(): Promise<Map<number, string>> {
    const out = new Map<number, string>();
    let after: string | null = null;
    for (let page = 0; page < MAX_PAGES; page++) {
      const data: GqlErrors = await this.client.graphql<GqlErrors>(ERRORS_QUERY, { owner: this.owner, name: this.name, after });
      const alerts = data.repository?.vulnerabilityAlerts;
      if (alerts === undefined || alerts === null) throw new Error(`the alerts of ${this.owner}/${this.name} are not readable`);
      for (const a of alerts.nodes) {
        const e = a?.dependabotUpdate?.error;
        if (a !== null && e !== undefined && e !== null) out.set(a.number, `${e.title}: ${e.body}`);
      }
      if (!alerts.pageInfo.hasNextPage || alerts.pageInfo.endCursor === null) break;
      after = alerts.pageInfo.endCursor;
    }
    return out;
  }

  async getIssue(number: number): Promise<{ number: number; state: string; title: string; body: string }> {
    const i = await this.client.get<RestIssue>(`${this.base}/issues/${number}`);
    return { number: i.number, state: i.state, title: i.title, body: i.body ?? "" };
  }

  /**
   * Open an issue. After an ambiguous failure the probe lists the labelled
   * issues and takes the one whose marker names the same ID.
   */
  async createIssue(o: { id: string; title: string; body: string; labels: string[] }): Promise<number> {
    const id = canonicalId(o.id);
    const probe = async (): Promise<{ number: number } | undefined> => {
      const issues = await this.client.paginate<RestIssue>(`${this.base}/issues?labels=vuln-bot&state=all&sort=created&direction=desc`, 5);
      const found = issues.find((i) => i.pull_request === undefined && decodeIssueMarker(i.body ?? "")?.id === id);
      return found === undefined ? undefined : { number: found.number };
    };
    const res = await this.client.request<{ number: number }>("POST", `${this.base}/issues`, { body: { title: o.title, body: o.body, labels: o.labels }, probe });
    return res.data.number;
  }

  /** Not retried after an ambiguous failure: the failure is recorded instead. */
  async comment(number: number, body: string): Promise<void> {
    await this.client.request("POST", `${this.base}/issues/${number}/comments`, { body: { body } });
  }

  /** Create each label; 422 means it exists, which counts as success. */
  async ensureLabels(names: readonly string[]): Promise<void> {
    for (const name of names) {
      try {
        await this.client.request("POST", `${this.base}/labels`, { body: { name, color: LABEL_COLORS[name] ?? "ededed" }, idempotent: true });
      } catch (e) {
        if (!(e instanceof GitHubApiError && e.status === 422)) throw e;
      }
    }
  }

  /** Title and body: an idempotent PATCH. */
  async updateIssue(number: number, o: { title?: string; body?: string }): Promise<void> {
    if (o.title === undefined && o.body === undefined) return;
    await this.client.request("PATCH", `${this.base}/issues/${number}`, { body: o });
  }

  async setIssueState(number: number, state: "open" | "closed", o: { title?: string; body?: string } = {}): Promise<void> {
    await this.client.request("PATCH", `${this.base}/issues/${number}`, {
      body: { ...o, state, ...(state === "closed" ? { state_reason: "completed" } : {}) },
    });
  }

  async addLabels(number: number, labels: readonly string[]): Promise<void> {
    await this.client.request("POST", `${this.base}/issues/${number}/labels`, { body: { labels }, idempotent: true });
  }

  /** 404 means the label is not on the issue, which counts as success. */
  async removeLabel(number: number, label: string): Promise<void> {
    try {
      await this.client.request("DELETE", `${this.base}/issues/${number}/labels/${encodeURIComponent(label)}`, { idempotent: true });
    } catch (e) {
      if (!(e instanceof GitHubApiError && e.status === 404)) throw e;
    }
  }

  async requestReviewers(pr: number, reviewers: readonly string[]): Promise<void> {
    if (reviewers.length === 0) return;
    await this.client.request("POST", `${this.base}/pulls/${pr}/requested_reviewers`, { body: { reviewers }, idempotent: true });
  }

  /** Open a PR. After an ambiguous failure the probe looks for an open PR from the same branch. */
  async createPr(o: { head: string; base: string; title: string; body: string }): Promise<{ number: number; url: string }> {
    const probe = async (): Promise<RestPull | undefined> => this.findOpenPr(o.head);
    const res = await this.client.request<RestPull>("POST", `${this.base}/pulls`, { body: { title: o.title, head: o.head, base: o.base, body: o.body }, probe });
    return { number: res.data.number, url: res.data.html_url };
  }

  async findOpenPr(branch: string): Promise<RestPull | undefined> {
    const pulls = await this.client.paginate<RestPull>(`${this.base}/pulls?head=${encodeURIComponent(`${this.owner}:${branch}`)}&state=open`, 2);
    return pulls.find((p) => p.head.ref === branch);
  }

  /** Whether the branch exists on GitHub. */
  async branchExists(branch: string): Promise<boolean> {
    try {
      await this.client.get(`${this.base}/git/ref/heads/${branch.split("/").map(encodeURIComponent).join("/")}`);
      return true;
    } catch (e) {
      if (e instanceof GitHubApiError && e.status === 404) return false;
      throw e;
    }
  }

  // ---- the CI of a bot PR (C-1 to C-6) ----------------------------------------------------------

  async getPull(number: number): Promise<PullInfo> {
    const p = await this.client.get<RestPullDetail>(`${this.base}/pulls/${number}`);
    return { number: p.number, state: p.state, title: p.title, body: p.body ?? "", author: p.user?.login ?? "", headRef: p.head.ref, headSha: p.head.sha, sameRepo: this.isThis(p.head.repo?.full_name) };
  }

  private isThis(fullName: string | undefined): boolean {
    return fullName?.toLowerCase() === `${this.owner}/${this.name}`.toLowerCase();
  }

  /** Oldest first. The author is empty when the commit belongs to no account. */
  async pullCommits(number: number): Promise<Array<{ sha: string; author: string; parents: string[] }>> {
    const commits = await this.client.paginate<{ sha: string; author: { login?: string } | null; parents: Array<{ sha: string }> }>(`${this.base}/pulls/${number}/commits`);
    return commits.map((c) => ({ sha: c.sha, author: c.author?.login ?? "", parents: c.parents.map((p) => p.sha) }));
  }

  async comments(number: number): Promise<Array<{ author: string; body: string }>> {
    const all = await this.client.paginate<{ user: { login: string } | null; body: string | null }>(`${this.base}/issues/${number}/comments`);
    return all.map((c) => ({ author: c.user?.login ?? "", body: c.body ?? "" }));
  }

  /** The workflow runs for a commit. */
  async runsFor(sha: string): Promise<CiRun[]> {
    return (await this.client.get<{ workflow_runs: RestRun[] }>(`${this.base}/actions/runs?head_sha=${sha}&per_page=100`)).workflow_runs.map(toRun);
  }

  /** The newest finished runs of a workflow on a branch. */
  async finishedRuns(workflowId: number, branch: string, count: number): Promise<CiRun[]> {
    return (await this.client.get<{ workflow_runs: RestRun[] }>(`${this.base}/actions/workflows/${workflowId}/runs?branch=${encodeURIComponent(branch)}&status=completed&per_page=${count}`)).workflow_runs.map(toRun);
  }

  async getRun(id: number): Promise<{ path: string; headBranch: string; sameRepo: boolean }> {
    const r = await this.client.get<RestRun>(`${this.base}/actions/runs/${id}`);
    return { path: r.path.split("@")[0]!, headBranch: r.head_branch ?? "", sameRepo: this.isThis(r.head_repository?.full_name) };
  }

  /** The jobs of a run's latest attempt. */
  async runJobs(id: number): Promise<CiJob[]> {
    const out: RestJob[] = [];
    for (let page = 1; page <= MAX_PAGES; page++) {
      const r = await this.client.get<{ total_count: number; jobs: RestJob[] }>(`${this.base}/actions/runs/${id}/jobs?per_page=100&page=${page}`);
      out.push(...r.jobs);
      if (r.jobs.length === 0 || out.length >= r.total_count) break;
    }
    return out.map((j) => ({ id: j.id, name: j.name, status: j.status, conclusion: j.conclusion, steps: (j.steps ?? []).map((s) => ({ name: s.name, conclusion: s.conclusion, ...(s.started_at !== null ? { startedAt: s.started_at } : {}) })) }));
  }

  async jobLog(id: number): Promise<string> {
    return this.client.get<string>(`${this.base}/actions/jobs/${id}/logs`, { text: true });
  }

  /** The newest artifact of a run with this name, as a zip file; undefined when there is none or it has expired. */
  async artifact(runId: number, name: string): Promise<Uint8Array | undefined> {
    const { artifacts } = await this.client.get<{ artifacts: Array<{ id: number; name: string; expired: boolean }> }>(`${this.base}/actions/runs/${runId}/artifacts?name=${encodeURIComponent(name)}&per_page=100`);
    const newest = artifacts.filter((a) => a.name === name && !a.expired).sort((a, b) => b.id - a.id)[0];
    return newest === undefined ? undefined : this.client.get<Uint8Array>(`${this.base}/actions/artifacts/${newest.id}/zip`, { bytes: true });
  }

  /** Title and body of a PR: an idempotent PATCH. */
  async updatePull(number: number, o: { title: string; body: string }): Promise<void> {
    await this.client.request("PATCH", `${this.base}/pulls/${number}`, { body: o });
  }

  // ---- the alerts tracker (T-1) ---------------------------------------------------------------

  /**
   * Every open PR from a `vuln-bot/` branch of this repository, and the bot
   * PRs in `numbers` whatever their state, highest number first.
   */
  async listBotPulls(numbers: Iterable<number> = []): Promise<LinkedPr[]> {
    const open = await this.client.paginate<RestPull>(`${this.base}/pulls?state=open`);
    const full = `${this.owner}/${this.name}`.toLowerCase();
    const ours = open.filter((p) => p.head.ref.startsWith(BRANCH_PREFIX) && p.head.repo?.full_name.toLowerCase() === full);
    const out: LinkedPr[] = [];
    for (const n of [...new Set([...ours.map((p) => p.number), ...numbers])].sort((a, b) => b - a)) {
      const p = await this.client.get<RestPullDetail>(`${this.base}/pulls/${n}`);
      if (!p.head.ref.startsWith(BRANCH_PREFIX)) continue;
      out.push({
        number: p.number,
        state: p.merged ? "MERGED" : p.state === "open" ? "OPEN" : "CLOSED",
        merged: p.merged,
        mergeable: p.mergeable === null ? "UNKNOWN" : p.mergeable ? "MERGEABLE" : "CONFLICTING",
        headRef: p.head.ref,
        body: p.body ?? "",
      });
    }
    return out;
  }

  /** The tool's code scanning alerts in one state. GitHub answers 404 while the repository has no analysis. */
  async listScanningAlerts(tool: string, state: "open" | "dismissed"): Promise<ScanningAlert[]> {
    try {
      const alerts = await this.client.paginate<{ number: number; rule: { id: string | null } }>(`${this.base}/code-scanning/alerts?tool_name=${encodeURIComponent(tool)}&state=${state}`);
      return alerts.flatMap((a) => (typeof a.rule.id === "string" ? [{ number: a.number, id: canonicalId(a.rule.id) }] : []));
    } catch (e) {
      if (e instanceof GitHubApiError && e.status === 404) return [];
      throw e;
    }
  }

  /** Upload an analysis; returns the upload's ID. The same file twice has the effect of one. */
  async uploadSarif(o: { sha: string; ref: string; sarif: unknown }): Promise<string> {
    const sarif = gzipSync(JSON.stringify(o.sarif)).toString("base64");
    const res = await this.client.request<{ id: string }>("POST", `${this.base}/code-scanning/sarifs`, { body: { commit_sha: o.sha, ref: o.ref, sarif }, idempotent: true });
    return res.data.id;
  }

  /** Where GitHub is with an upload; one it does not know yet is pending. */
  async sarifStatus(id: string): Promise<{ status: "pending" | "complete" | "failed"; errors: string[] }> {
    try {
      const s = await this.client.get<{ processing_status: "pending" | "complete" | "failed"; errors?: string[] | null }>(`${this.base}/code-scanning/sarifs/${encodeURIComponent(id)}`);
      return { status: s.processing_status, errors: s.errors ?? [] };
    } catch (e) {
      if (e instanceof GitHubApiError && e.status === 404) return { status: "pending", errors: [] };
      throw e;
    }
  }

  /**
   * The recorded attempts; none while the branch or the file does not exist.
   * A file that does not parse is an error: reading it as empty would start
   * the agent again for every blocked ID.
   */
  async readAttempts(): Promise<Record<string, Attempt>> {
    return (await this.attemptsFile()).attempts;
  }

  private async attemptsFile(): Promise<{ attempts: Record<string, Attempt>; blob?: string }> {
    let file: { content: string; sha: string };
    try {
      file = await this.client.get<{ content: string; sha: string }>(`${this.base}/contents/${ATTEMPTS_PATH}?ref=${STATE_BRANCH}`);
    } catch (e) {
      if (e instanceof GitHubApiError && e.status === 404) return { attempts: {} };
      throw e;
    }
    let data: unknown;
    try {
      data = JSON.parse(Buffer.from(file.content, "base64").toString("utf8"));
    } catch {
      throw new Error(`${ATTEMPTS_PATH} on ${STATE_BRANCH} is not JSON`);
    }
    if (!Value.Check(AttemptsFile, data)) throw new Error(`${ATTEMPTS_PATH} on ${STATE_BRANCH} does not match its schema: ${schemaErrors(AttemptsFile, data)}`);
    return { attempts: data.attempts, blob: file.sha };
  }

  /**
   * Set the attempts of these IDs and keep the others, in one commit. When
   * someone else wrote in between, GitHub refuses the write (409, or 422 for
   * a file or branch that now exists), and it is made again on the new state.
   */
  async recordAttempts(update: Readonly<Record<string, Attempt>>): Promise<void> {
    for (let tries = 1; ; tries++) {
      const { attempts, blob } = await this.attemptsFile();
      const merged = Object.fromEntries(Object.entries({ ...attempts, ...update }).sort(([a], [b]) => (a < b ? -1 : 1)));
      const text = `${JSON.stringify({ v: 1, attempts: merged } satisfies AttemptsFile, null, 2)}\n`;
      try {
        if (blob === undefined && !(await this.branchExists(STATE_BRANCH))) return await this.createStateBranch(text);
        await this.client.request("PUT", `${this.base}/contents/${ATTEMPTS_PATH}`, {
          body: { message: STATE_MESSAGE, content: Buffer.from(text).toString("base64"), branch: STATE_BRANCH, ...(blob !== undefined ? { sha: blob } : {}) },
          idempotent: true,
        });
        return;
      } catch (e) {
        if (tries >= 3 || !(e instanceof GitHubApiError && (e.status === 409 || e.status === 422))) throw e;
      }
    }
  }

  /** A branch with no history of its own and only the attempts file, so no workflow runs for it. */
  private async createStateBranch(text: string): Promise<void> {
    const post = async (path: string, body: unknown) => (await this.client.request<{ sha: string }>("POST", `${this.base}/git/${path}`, { body, idempotent: true })).data;
    const tree = await post("trees", { tree: [{ path: ATTEMPTS_PATH, mode: "100644", type: "blob", content: text }] });
    const commit = await post("commits", { message: STATE_MESSAGE, tree: tree.sha, parents: [] });
    await post("refs", { ref: `refs/heads/${STATE_BRANCH}`, sha: commit.sha });
  }

  async getDefaultBranch(): Promise<string> {
    return (await this.client.get<{ default_branch: string }>(this.base)).default_branch;
  }

  /** The user ID of `<slug>[bot]`, for the commit e-mail. */
  async getBotUserId(slug: string): Promise<number> {
    if (!/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(slug)) throw new Error(`invalid App slug: ${slug}`);
    return (await this.client.get<{ id: number }>(`users/${encodeURIComponent(`${slug}[bot]`)}`)).id;
  }
}

const toRun = (r: RestRun): CiRun => ({ id: r.id, workflowId: r.workflow_id, workflow: r.name, event: r.event, status: r.status });

function toIssue(n: GqlIssue): RepoIssue {
  const body = n.body ?? "";
  const botPrs: LinkedPr[] = n.closedByPullRequestsReferences.nodes
    .filter((p): p is GqlPr => p !== null && p.headRefName.startsWith("vuln-bot/"))
    .map((p) => ({ number: p.number, state: p.state, merged: p.merged || p.state === "MERGED", mergeable: p.mergeable, headRef: p.headRefName, body: p.body ?? "" }))
    .sort((a, b) => b.number - a.number);
  const marker = decodeIssueMarker(body);
  const latest = botPrs[0];
  return {
    number: n.number,
    state: n.state,
    title: n.title,
    body,
    labels: n.labels.nodes.map((l) => l.name),
    createdAt: n.createdAt,
    ...(marker !== undefined ? { marker } : {}),
    ...(latest !== undefined ? { latestPr: { number: latest.number, state: latest.state, merged: latest.merged, mergeable: latest.mergeable, headRef: latest.headRef } } : {}),
    botPrs,
  };
}
