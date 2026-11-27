# vuln-bot: brainstorm context (Goldfish input)

Date: 2026-11-27. This file is the only context the reviewers get. It states the
feature concept, the decisions the user has already made, and facts read from
the two related repositories. The `vuln-bot` repository is empty today.

## Feature concept (anchored hypothesis)

vuln-bot is a GitHub Actions workflow that runs on a repository's default
branch (`analytics_fork` in the first target, cassandra-sidecar). A nightly
Mend scan produces `mend-results.json`, and plain code turns it into one GitHub
issue per High or Critical CVE: the issue stays open while Mend reports the CVE
and closes when a successful scan no longer does; a failed or empty scan closes
nothing.

For CVEs that have a fix, no open bot PR and no recorded failed attempt, the
bot starts IBM's `bob` agent over the Agent Client Protocol (ACP). bob gets full
access to a fresh checkout (edit files, run Gradle or Go builds and tests,
network access) but no GitHub token. It picks target versions from Mend's
recommended fix and the project policy "smallest change that fixes the CVE:
newest patch release first, then minor, then major", and writes a result file
saying which CVEs it fixed and how.

Plain code then commits, pushes a `vuln-bot/...` branch, and opens one new PR
with one `Fixes #N` line per fixed CVE, using a GitHub App token so the PR's
own Mend scan and CI run. Failed attempts are recorded on the issue and retried
only when a newer fixed version appears or someone adds a retry label.

Goal: a Dependabot-like process driven by the company's compliance scanner
(Mend) instead of GitHub's advisory database, for Gradle (Java) and Go
projects. Other Dependabot features are welcome if they fit.

## Decisions already made by the user

1. Runs in GitHub Actions, against the repository's default branch only.
2. Mend is required (compliance). No other scanner replaces it as the source
   of truth. Mend credentials exist only as GitHub secrets.
3. bob may do anything inside the checkout to produce the change, with network
   access. bob never merges and never holds a GitHub token. Plain code pushes
   and opens the PR. Diffs that touch `.github/` are refused (proposed).
4. Issue lifecycle: open while the latest successful scan reports the CVE;
   closed when it does not (manual fix, bot PR merge via `Fixes #`, or a false
   positive that disappears). There is no "won't fix" state: suppression is
   done in Mend's own bypass list, outside the bot.
5. bob chooses the versions, guided by the prompt (Mend's recommendation plus
   the patch -> minor -> major policy). Plain code does not compute versions.
6. Severity: High and Critical first; configurable later.
7. Build-only dependencies (Gradle plugins, spotbugs, jacoco, shadow) count.
8. Dependabot will be turned off in repositories that use this bot (admin's
   choice); the two are not expected to work together.
9. PR shape: one new PR per run for CVEs not already covered by an open bot
   PR. Never append new CVEs to an existing PR. A single PR may fix several
   CVEs; each CVE still has its own issue.
10. bob does not re-run Mend on its branch. Verification is the Mend workflow
    and CI that run on the PR itself, triggered because the PR is opened with
    a GitHub App token (a PR opened with the job's `GITHUB_TOKEN` would not
    trigger `pull_request` workflows).
11. Failed fixes are recorded on the issue; retry only on a newer fixed
    version or a retry label.

## Facts from the related repositories

### review-bot (`/Users/michael.burman/projects/git/review-bot`)

An automated PR reviewer built on the pi agent harness
(`@earendil-works/pi-coding-agent` 1.5.2), TypeScript run directly by Node 22
with no build step. Design docs: `docs/plan/README.md` (principles P-1 to P-10,
decisions D-1 to D-19). Relevant principles: P-1 "code for what is certain,
model for judgment"; P-3 "code controls flow"; P-5 "every run leaves a
replayable record"; D-5 "state lives in GitHub (hidden markers in the bot's own
comments), no database".

ACP code to borrow:
- `src/agent/acp/connection.ts` (169 lines): minimal JSON-RPC 2.0 client over
  an agent subprocess's stdio. Generic.
- `src/agent/acp/acp-step.ts` (491 lines): one ACP session per step. Built for
  a read-only reviewer: grants only `read`, `search`, `think` permission
  requests, offers no terminal and no file writes, removes GitHub tokens from
  the agent's environment, parses a JSON output block from the last message.
  vuln-bot needs the opposite permission policy (writes, terminal, network).
- `src/agent/acp/outputs.ts`: output "tools" described in the prompt, returned
  as a JSON block and schema-checked.
- `local/bob-pilot/agent-dir/acp.json`: bob is started as
  `node .../@ibm/bob/dist/bob.js acp --accept-license --disable-mcp --log-level warn`,
  installed from npm (`@ibm/bob`) pinned in a lockfile, API key in secret
  `BOB_API_KEY`. bob reports no cost over ACP.
- `workflows/review-bot.yml`: multi-job workflow with least-privilege jobs,
  optional GitHub App token via `actions/create-github-app-token`, a Docker
  action image pinned by digest.

### cassandra-sidecar (`/Users/michael.burman/projects/git/cassandra-sidecar`)

Gradle multi-project Java build. Default branch for the bot: `analytics_fork`
on the `riptano/cassandra-sidecar` fork.

- `.github/workflows/mend-vuln-scan.yaml`: runs the Mend CLI
  (`./mend dep --dir . --export-results mend-results.json --non-interactive`)
  on push and pull_request to `analytics_fork` and on tags. Not scheduled
  today. `continue-on-error: true`. The Mend CLI exits 0 even with findings;
  the workflow greps stdout for "Detected ... vulnerabilities (N Critical, N High"
  to fail the job. Uploads `mend-results.json` as artifact `mend-scan-report`.
  Secrets: `MEND_USER_KEY`, `MEND_EMAIL`, `MEND_PRODUCTNAME`.
  The JSON schema of `mend-results.json` has not been inspected yet (no sample
  available locally).
- `.github/dependabot.yml`: weekly Gradle and GitHub Actions version updates.
- `scanner.sh` + `scripts/osv-scanner.init.gradle`: osv-scanner over the
  resolved Gradle dependency graph (a second, non-compliance scanner).
- Commit `88e88afa` "Fix Mend reported CVEs in dependencies" is a manual
  example of the work the bot must do:
  - jackson 2.22.3 -> 2.22.4, guava 33.4.8-jre -> 33.7.2-jre,
    snappy-java patch bump, java-jwt 4.4.0 -> 4.6.2 (simple version edits in
    `gradle.properties` / `build.gradle`)
  - "Align all transitive org.ow2.asm modules (jnr-ffi, spotbugs, jacoco,
    shadow and smallrye-config buildscripts) to 9.11.1" (hard case:
    transitive and build-script classpaths)
  - bcel bump for spotbugs (build-only dependency)
  - "bcprov-jdk18on 1.86 (CVE-...) has no fixed release yet" (no-fix case)

### Go projects (future targets)

Not yet chosen. Go fixes are `go.mod`/`go.sum` edits (`go get mod@ver`,
`go mod tidy`); a major version in Go changes the import path (`/v2`), which
means code edits.
