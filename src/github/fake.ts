/**
 * An in-memory GitHub for tests, served through an injected `fetch` (no
 * network, no token). Adapted from review-bot src/platform/github-fake.ts at
 * commit 7fcb9d0 (item 17): kept are the `fetch` shape, paging through
 * `Link` headers, recording every request, and fault injection (`afterEffect`:
 * the write took effect, then the request failed; `network`: fetch throws).
 * The routes are vuln-bot's: the GraphQL issues query with linked PRs, and
 * REST issues, comments, labels, pulls, users and refs.
 *
 * Like GitHub, a PR whose body has `Fixes #N` is linked to issue N, and
 * `closedByPullRequestsReferences(includeClosedPrs: true)` returns it in any
 * state, merged included (whether GitHub does that for merged PRs is to be
 * verified on the first merged bot PR; see the design's Risks table).
 */
import type { FetchLike } from "./client.ts";

export interface FakeIssue {
  number: number;
  state: "open" | "closed";
  title: string;
  body: string;
  labels: string[];
  created_at: string;
  comments: string[];
}

export interface FakePull {
  number: number;
  state: "open" | "closed";
  merged: boolean;
  mergeable: "MERGEABLE" | "CONFLICTING" | "UNKNOWN";
  head: string;
  base: string;
  title: string;
  body: string;
  labels: string[];
  reviewers: string[];
}

export interface RecordedRequest {
  method: string;
  /** Path without origin and query. */
  path: string;
  query: string;
  body: unknown;
  authorization: string | null;
}

export interface Fault {
  method: string;
  path: RegExp;
  status: number;
  body?: unknown;
  /** Apply the request first, then answer with the fault (an ambiguous failure). */
  afterEffect?: boolean;
  /** Throw from fetch instead (a network error). */
  network?: boolean;
  /** How many matching requests fail (default 1). */
  times?: number;
}

export class FakeGitHub {
  readonly origin = "https://api.github.test";
  readonly repo: string;
  defaultBranch = "main";
  issues: FakeIssue[] = [];
  pulls: FakePull[] = [];
  labels = new Map<string, string>();
  /** Open Dependabot alerts, as the REST API returns them. */
  dependabotAlerts: unknown[] = [];
  branches = new Set<string>();
  users = new Map<string, number>([["vuln-bot-app[bot]", 4242]]);
  requests: RecordedRequest[] = [];
  faults: Fault[] = [];
  /** Page size for GraphQL issues and REST lists (default: as requested). */
  pageSize: number | undefined;
  /** Called before each request is handled (to change state between calls). */
  onRequest: ((r: RecordedRequest) => void) | undefined;

  private nextNumber = 1;
  private clock = 0;

  constructor(o: { repo?: string } = {}) {
    this.repo = o.repo ?? "o/r";
  }

  private time(): string {
    return new Date(Date.UTC(2026, 10, 1, 0, 0, this.clock++)).toISOString();
  }

  addIssue(o: Partial<FakeIssue> & { title: string; body: string }): FakeIssue {
    const issue: FakeIssue = { number: this.nextNumber++, state: "open", labels: ["vuln-bot"], created_at: this.time(), comments: [], ...o };
    this.issues.push(issue);
    return issue;
  }

  addPull(o: Partial<FakePull> & { head: string; body: string }): FakePull {
    const pull: FakePull = { number: this.nextNumber++, state: "open", merged: false, mergeable: "MERGEABLE", base: this.defaultBranch, title: "t", labels: [], reviewers: [], ...o };
    this.pulls.push(pull);
    this.branches.add(pull.head);
    return pull;
  }

  issue(number: number): FakeIssue {
    const i = this.issues.find((x) => x.number === number);
    if (!i) throw new Error(`no issue ${number}`);
    return i;
  }

  /** Issue numbers a PR body closes (`Fixes #N` and the other closing keywords). */
  static closes(body: string): number[] {
    return [...body.matchAll(/^(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?) #(\d+)\s*$/gim)].map((m) => Number(m[1]));
  }

  readonly fetch: FetchLike = async (url, init) => {
    const u = new URL(url);
    const headers = new Headers(init.headers);
    const rec: RecordedRequest = {
      method: init.method ?? "GET",
      path: u.pathname,
      query: u.search,
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
      authorization: headers.get("authorization"),
    };
    this.requests.push(rec);
    this.onRequest?.(rec);
    const fault = this.faults.find((f) => f.method === rec.method && f.path.test(rec.path) && (f.times ?? 1) > 0);
    if (fault !== undefined) {
      fault.times = (fault.times ?? 1) - 1;
      if (fault.afterEffect) this.handle(rec, u);
      if (fault.network) throw new TypeError("fetch failed");
      return json(fault.status, fault.body ?? { message: `injected ${fault.status}` });
    }
    return this.handle(rec, u);
  };

  /** Requests other than reads. */
  writes(): RecordedRequest[] {
    return this.requests.filter((r) => r.method !== "GET" && !(r.path === "/graphql" && !String((r.body as { query?: string }).query).trimStart().startsWith("mutation")));
  }

  private list<T>(items: T[], u: URL): Response {
    const per = this.pageSize ?? Number(u.searchParams.get("per_page") ?? 30);
    const page = Number(u.searchParams.get("page") ?? 1);
    const slice = items.slice((page - 1) * per, page * per);
    const headers: Record<string, string> = {};
    if (page * per < items.length) {
      const next = new URL(u);
      next.searchParams.set("page", String(page + 1));
      headers.link = `<${next.toString()}>; rel="next"`;
    }
    return json(200, slice, headers);
  }

  private restIssue(i: FakeIssue) {
    return { number: i.number, state: i.state, title: i.title, body: i.body, labels: i.labels.map((name) => ({ name })), created_at: i.created_at };
  }

  private restPull(p: FakePull) {
    return { number: p.number, state: p.state, merged: p.merged, title: p.title, body: p.body, html_url: `https://github.test/${this.repo}/pull/${p.number}`, head: { ref: p.head }, base: { ref: p.base } };
  }

  private handle(r: RecordedRequest, u: URL): Response {
    const base = `/repos/${this.repo}`;
    const p = r.path;
    const body = (r.body ?? {}) as Record<string, unknown>;
    let x: RegExpExecArray | null;

    if (r.method === "POST" && p === "/graphql") return this.graphql(body);
    if (r.method === "GET" && p === base) return json(200, { default_branch: this.defaultBranch });

    if (r.method === "GET" && p === `${base}/dependabot/alerts` && u.searchParams.get("state") === "open") return this.list(this.dependabotAlerts, u);

    if (r.method === "GET" && p === `${base}/issues`) {
      const label = u.searchParams.get("labels");
      const state = u.searchParams.get("state") ?? "open";
      const items = [...this.issues]
        .filter((i) => (label === null || i.labels.includes(label)) && (state === "all" || i.state === state))
        .sort((a, b) => b.number - a.number)
        .map((i) => this.restIssue(i));
      return this.list(items, u);
    }
    if (r.method === "POST" && p === `${base}/issues`) {
      const issue = this.addIssue({ title: String(body.title), body: String(body.body ?? ""), labels: (body.labels as string[] | undefined) ?? [] });
      for (const l of issue.labels) if (!this.labels.has(l)) this.labels.set(l, "ededed");
      return json(201, this.restIssue(issue));
    }
    if ((x = new RegExp(`^${base}/issues/(\\d+)$`).exec(p))) {
      const issue = this.issues.find((i) => i.number === Number(x![1]));
      if (!issue) return json(404, { message: "Not Found" });
      if (r.method === "GET") return json(200, this.restIssue(issue));
      if (r.method === "PATCH") {
        if (body.title !== undefined) issue.title = String(body.title);
        if (body.body !== undefined) issue.body = String(body.body);
        if (body.state === "open" || body.state === "closed") issue.state = body.state;
        return json(200, this.restIssue(issue));
      }
    }
    if (r.method === "POST" && (x = new RegExp(`^${base}/issues/(\\d+)/comments$`).exec(p))) {
      const issue = this.issues.find((i) => i.number === Number(x![1]));
      const pull = this.pulls.find((i) => i.number === Number(x![1]));
      if (!issue && !pull) return json(404, { message: "Not Found" });
      issue?.comments.push(String(body.body));
      return json(201, { id: this.nextNumber++, body: body.body });
    }
    if (r.method === "POST" && p === `${base}/labels`) {
      const name = String(body.name);
      if (this.labels.has(name)) return json(422, { message: "Validation Failed", errors: [{ code: "already_exists" }] });
      this.labels.set(name, String(body.color));
      return json(201, { name, color: body.color });
    }
    if ((x = new RegExp(`^${base}/issues/(\\d+)/labels$`).exec(p)) && r.method === "POST") {
      const n = Number(x[1]);
      const target = this.issues.find((i) => i.number === n) ?? this.pulls.find((i) => i.number === n);
      if (!target) return json(404, { message: "Not Found" });
      for (const l of body.labels as string[]) {
        if (!target.labels.includes(l)) target.labels.push(l);
        if (!this.labels.has(l)) this.labels.set(l, "ededed");
      }
      return json(200, target.labels.map((name) => ({ name })));
    }
    if ((x = new RegExp(`^${base}/issues/(\\d+)/labels/(.+)$`).exec(p)) && r.method === "DELETE") {
      const issue = this.issues.find((i) => i.number === Number(x![1]));
      const name = decodeURIComponent(x[2]!);
      if (!issue || !issue.labels.includes(name)) return json(404, { message: "Label does not exist" });
      issue.labels = issue.labels.filter((l) => l !== name);
      return json(200, issue.labels.map((n) => ({ name: n })));
    }
    if (r.method === "GET" && p === `${base}/pulls`) {
      const head = u.searchParams.get("head");
      const state = u.searchParams.get("state") ?? "open";
      const items = this.pulls
        .filter((pl) => (head === null || `${this.repo.split("/")[0]}:${pl.head}` === head) && (state === "all" || pl.state === state))
        .map((pl) => this.restPull(pl));
      return this.list(items, u);
    }
    if (r.method === "POST" && p === `${base}/pulls`) {
      const head = String(body.head);
      if (!this.branches.has(head)) return json(422, { message: "Validation Failed", errors: [{ message: `No commits between ${String(body.base)} and ${head}` }] });
      if (this.pulls.some((pl) => pl.head === head && pl.state === "open")) return json(422, { message: "Validation Failed", errors: [{ message: `A pull request already exists for ${head}.` }] });
      const pull = this.addPull({ head, base: String(body.base), title: String(body.title), body: String(body.body ?? "") });
      return json(201, this.restPull(pull));
    }
    if (r.method === "POST" && (x = new RegExp(`^${base}/pulls/(\\d+)/requested_reviewers$`).exec(p))) {
      const pull = this.pulls.find((pl) => pl.number === Number(x![1]));
      if (!pull) return json(404, { message: "Not Found" });
      for (const name of body.reviewers as string[]) if (!pull.reviewers.includes(name)) pull.reviewers.push(name);
      return json(201, this.restPull(pull));
    }
    if (r.method === "GET" && (x = new RegExp(`^${base}/git/ref/heads/(.+)$`).exec(p))) {
      const branch = x[1]!.split("/").map(decodeURIComponent).join("/");
      return this.branches.has(branch) ? json(200, { ref: `refs/heads/${branch}` }) : json(404, { message: "Not Found" });
    }
    if (r.method === "GET" && (x = /^\/users\/(.+)$/.exec(p))) {
      const login = decodeURIComponent(x[1]!);
      const id = this.users.get(login);
      return id === undefined ? json(404, { message: "Not Found" }) : json(200, { login, id, type: "Bot" });
    }
    return json(404, { message: `fake GitHub: no route for ${r.method} ${p}` });
  }

  private graphql(body: Record<string, unknown>): Response {
    const query = String(body.query);
    const vars = (body.variables ?? {}) as Record<string, unknown>;
    if (!/issues\(labels: \["vuln-bot"\]/.test(query) || !/includeClosedPrs: true/.test(query)) {
      return json(200, { errors: [{ type: "INTERNAL", message: "fake GitHub: unknown query" }] });
    }
    const all = this.issues.filter((i) => i.labels.includes("vuln-bot")).sort((a, b) => a.number - b.number);
    const per = this.pageSize ?? 50;
    const start = vars.after === null || vars.after === undefined ? 0 : Number(String(vars.after).slice(1));
    const slice = all.slice(start, start + per);
    const end = start + slice.length;
    return json(200, {
      data: {
        repository: {
          issues: {
            pageInfo: { hasNextPage: end < all.length, endCursor: `c${end}` },
            nodes: slice.map((i) => ({
              number: i.number,
              state: i.state.toUpperCase(),
              title: i.title,
              body: i.body,
              createdAt: i.created_at,
              labels: { nodes: i.labels.map((name) => ({ name })) },
              closedByPullRequestsReferences: {
                nodes: this.pulls
                  .filter((pl) => pl.base === this.defaultBranch && FakeGitHub.closes(pl.body).includes(i.number))
                  .map((pl) => ({ number: pl.number, state: pl.merged ? "MERGED" : pl.state.toUpperCase(), merged: pl.merged, headRefName: pl.head, mergeable: pl.mergeable, body: pl.body })),
              },
            })),
          },
        },
      },
    });
  }
}

function json(status: number, data: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", ...headers } });
}
