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
 * Writes that may take effect and still fail (POST) are retried only with a
 * probe that first looks for the effect.
 */
import { decodeIssueMarker } from "../core/markers.ts";
import type { BotIssue, BotPr } from "../core/planner.ts";
import { canonicalId } from "../core/schemas.ts";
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
  head: { ref: string };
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

  async getDefaultBranch(): Promise<string> {
    return (await this.client.get<{ default_branch: string }>(this.base)).default_branch;
  }

  /** The user ID of `<slug>[bot]`, for the commit e-mail. */
  async getBotUserId(slug: string): Promise<number> {
    if (!/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(slug)) throw new Error(`invalid App slug: ${slug}`);
    return (await this.client.get<{ id: number }>(`users/${encodeURIComponent(`${slug}[bot]`)}`)).id;
  }
}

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
