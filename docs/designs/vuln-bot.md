# vuln-bot

*   **Author:** Michael Burman
*   **Status:** Proposed
*   **Date:** 2026-11-27

--------------------------------------------------------------------------------

## Overview

vuln-bot is a GitHub Actions bot that keeps a repository's dependencies free of
known vulnerabilities, in the way Dependabot security updates do. The difference
is where the vulnerability list comes from: vuln-bot reads Mend, the scanner the
company uses for compliance, instead of GitHub's advisory database.

Every night, vuln-bot's workflow in the target repository:

1.  scans the default branch with the Mend CLI;
2.  keeps one GitHub issue per High or Critical vulnerability ID in step with
    the scan: it opens, reopens and closes issues;
3.  for vulnerabilities that Mend says have a fix and that no open bot PR
    already covers, has IBM's `bob` agent make the dependency change in a job
    that holds no GitHub token;
4.  opens one PR with a `Fixes #N` line for each issue the change fixes.

A person reviews and merges the PR. If the next scan still reports a
vulnerability, vuln-bot reopens its issue.

vuln-bot is built on the pi agent harness, as review-bot is. It is the first
part of a larger security bot: PSIRT case handling and security advisories will
later feed the same issue and PR machinery. The first target is
`riptano/cassandra-sidecar` (Gradle, default branch `analytics_fork`). Go
repositories follow.

## The Problem

**Mend findings are fixed by hand, late, and without a record.**
Mend runs on cassandra-sidecar's pushes and PRs today. Its workflow is marked
`continue-on-error`, so a red result blocks nothing. Fixes happen in batches
when someone looks: commit `88e88afa` fixed six vulnerabilities by hand at
once. There is no standing list of what is open, what has a fix, and what is
waiting for an upstream release. That commit's message is the only record that
bcprov had no fix yet.

**Dependabot does not cover this.** Dependabot security updates read GitHub's
advisory database, not Mend. The two lists differ, and compliance is measured
against Mend. Dependabot's version updates do run weekly in cassandra-sidecar,
but they bump versions whether or not a vulnerability is involved, and they
cannot do the harder fixes. In `88e88afa`, `org.ow2.asm` had to be lined up to
one version across the build-script classpaths of spotbugs, jacoco, shadow and
smallrye-config. That takes reading the build, not changing one version
string.

**Most fixes are mechanical, but finding the right version takes judgment.**
In the sample Mend report, Mend's suggested fix for jackson-databind lists
2.18.12, 2.21.8, 2.22.4, 3.1.8 and 3.2.4, some of them under a different Maven
group. The project is on 2.22.3, so the right answer is 2.22.4. A person picks
that out in seconds. A rule-based tool needs version parsing and rules for each
ecosystem. An agent told to choose "the smallest change that removes the
vulnerability" can read it the way a person does.

**The proposal.** A nightly workflow, owned by the target repository, that
turns Mend's report into one tracked issue per vulnerability and a reviewed PR
for each fix. Plain code does the bookkeeping: reading the report, keeping
issues in step, pushing branches, opening PRs. An agent does only the work that
needs judgment: choosing the version and changing the build.

## Goals

*   **G-1. Every open High or Critical finding has exactly one issue.** After
    each nightly run that has a usable scan, the open bot issues match the
    distinct vulnerability IDs at High or Critical severity in that scan, one
    issue per ID and no duplicates. A scan is usable when `mend-results.json`
    exists, parses, and is a non-empty list of project trees.
*   **G-2. Issues follow the scan.** An issue closes when a usable scan no
    longer reports its ID, whatever removed it. A closed bot issue whose ID is
    reported again is reopened, not duplicated.
*   **G-3. Fixable findings get a PR without human work.** For every ID that
    Mend lists with an `UPGRADE_VERSION` fix, and that no open bot PR and no
    recorded failed or declined attempt covers, the same nightly run either
    opens a PR or records on the issue why it did not.
*   **G-4. Merged bot PRs remove what they claim to fix.** The share of IDs
    named in `Fixes #N` lines of merged bot PRs that are gone at the next usable
    scan is tracked from the run records. The first target is that at least
    nine in ten are gone.
*   **G-5. bob never holds a GitHub token.** bob runs in a job that has no
    GitHub token permissions and no persisted checkout credentials. Every write
    to GitHub is made by plain code in another job.
*   **G-6. Every run can be explained afterwards.** Each run uploads a record:
    the scanned commit, the report digest, the IDs found, the actions planned
    and taken with reasons, bob's prompt and full ACP transcript, the patch,
    and how each bob session ended. Each run also writes a job summary table.
    The bot's own errors turn the run red; findings alone do not.
*   **G-7. Safe to test in the real repository.** A manual run
    (`workflow_dispatch`) accepts a mode: `dry-run` changes nothing on GitHub,
    `issues` changes issues only, and `full` also opens PRs. It can also be
    limited to given IDs.
*   **G-8. One core for more inputs and more ecosystems.** Mend is one finding
    source and Gradle is one ecosystem. Neither name appears in the issue
    planner or the PR publisher, so Go repositories, and later PSIRT cases and
    advisories, plug in without changing them.

## Non-Goals

*   **Merging or approving PRs.** A person reviews and merges every bot PR.
*   **Resolving conflicts in bot PRs.** When an open bot PR conflicts with the
    default branch, a person merges the default branch into it, by hand or with
    Bob desktop. vuln-bot only lists conflicting bot PRs in its job summary.
*   **Adding new IDs to an open PR.** New IDs always go to a new PR.
*   **Version updates that fix no vulnerability.** Dependabot is turned off for
    Gradle in repositories that use vuln-bot and kept for GitHub Actions.
*   **Changing `.github/`.** The GitHub App has no `workflows` permission, so
    GitHub refuses such pushes.
*   **Limiting which files bob may change.** Humans review every PR. The
    remaining risk is written down under Non-Functional Requirements.
*   **Branches other than the default branch.** Release and maintenance
    branches are not scanned.
*   **Medium and Low severity at launch.** The threshold becomes configurable
    later.
*   **Fixing vulnerabilities with no released fix.** These are tracked as
    issues only.
*   **A "won't fix" or ignore state.** Suppression is done in Mend's bypass
    list, outside vuln-bot. As long as Mend reports an ID, its issue stays
    open.
*   **Rules in plain code for choosing versions.** bob chooses from Mend's
    suggestion and the smallest-change policy.
*   **Running Mend inside bob's job.** The PR's own Mend run and CI check the
    change.
*   **Counting bob's cost.** bob reports none over ACP. Time limits bound it
    instead.
*   **A database.** State lives in GitHub: issues, PRs, labels and hidden
    markers.
*   **Reusing a repository's existing Mend workflow.** vuln-bot brings its own.

## Open Questions

*   **bob and `session/cancel`**: It is unknown whether bob stops on
    `session/cancel` while a command is running. The design does not depend on
    it. A stop sends cancel, waits a short grace period, then kills bob's whole
    process group, and the job timeout is the last stop. Real runs will show
    which of these ends each session.
*   **Pinning the Mend CLI**: The current workflow downloads the latest Mend
    CLI from an unversioned URL, with no checksum. vuln-bot's scan steps do the
    same for now. If Mend publishes versioned download URLs, the scan should
    pin a version and check its sha256, so a CLI update cannot change the
    report format unnoticed.

## Critical User Journeys (CUJs)

### CUJ 1: A new vulnerability with a fix

*   **Given**: The nightly schedule is on, in `full` mode. `analytics_fork`
    depends on guava 33.4.8-jre. Mend now reports CVE-2026-102554 (high) on it,
    with suggested fix `com.google.guava:guava:33.7.2`. There is no bot issue
    or PR for it.
*   **When**: The nightly run starts.
*   **Then**: The run opens the issue
    `[vuln-bot] CVE-2026-102554 (high) in guava-33.4.8-jre.jar`, listing the
    affected files and the `build.gradle` files that bring them in. bob changes
    the guava version and checks that the build still works. Plain code pushes a
    `vuln-bot/…` branch and opens one PR whose body has a table (ID, severity,
    library, from, to) and the line `Fixes #<issue>`. The PR's own Mend run and
    CI start. The job summary shows: CVE-2026-102554, issue opened, PR opened.

### CUJ 2: A vulnerability with no fix yet

*   **Given**: Mend reports CVE-2026-97873 (raised to high for this example) on
    `bcprov-jdk18on-1.86.jar` with an empty suggested fix.
*   **When**: The nightly run starts, on this night and on following nights.
*   **Then**: The first run opens the issue and marks it as having no fix
    available. bob is not started. Each later run leaves the issue open and
    starts no bob session. On the first night Mend's suggestion is non-empty,
    the run treats the ID as fixable and goes on as in CUJ 1.

### CUJ 3: A merged PR that did not remove the vulnerability

*   **Given**: A bot PR with `Fixes #12` was merged, and GitHub closed issue
    #12. The change missed a second place where the library version is set, so
    the vulnerable version still resolves.
*   **When**: The next nightly run scans `analytics_fork`.
*   **Then**: The run reopens #12 with a comment linking the merged PR and
    saying the ID is still reported. It records the attempt as not fixed after
    merge. bob tries again only when Mend's suggested fix text changes or
    someone adds the `vuln-bot/retry-update` label.

### CUJ 4: A bot PR closed without merging

*   **Given**: A reviewer closes a bot PR without merging it. Its issues stay
    open because Mend still reports them.
*   **When**: The following nightly runs.
*   **Then**: Each run records the closed PR as a declined attempt on its
    issues and does not open the same PR again. A new attempt happens when
    Mend's suggested fix text for an ID changes, or when someone adds
    `vuln-bot/retry-update` to an issue. The bot removes the label when it
    starts that attempt.

### CUJ 5: The vulnerability goes away by other means

*   **Given**: Issue #15 is open for an ID. A developer upgrades the library in
    an unrelated PR, or Mend stops reporting the ID (a false positive removed,
    or an entry added to Mend's bypass list).
*   **When**: The next nightly run has a usable scan without that ID.
*   **Then**: The run closes #15 with a comment saying the ID is no longer
    reported at that commit. If a bot PR for that ID is still open, the job
    summary lists it so a person can close it.

### CUJ 6: The scan fails

*   **Given**: The Mend CLI fails to authenticate, or Gradle resolution fails,
    and `mend-results.json` is missing, does not parse, or is an empty list.
*   **When**: The nightly run reaches the issue step.
*   **Then**: The run changes no issue and opens no PR. It fails red with the
    reason in the job summary. The issues keep their state from the last usable
    scan.

### CUJ 7: Trying it out on the real repository

*   **Given**: vuln-bot's workflow has just been added to cassandra-sidecar, and
    the nightly schedule is not yet on.
*   **When**: The maintainer runs the workflow by hand in `dry-run` mode, then
    in `issues` mode, then in `full` mode limited to one ID.
*   **Then**: `dry-run` writes the plan to the job summary and run record and
    changes nothing on GitHub. `issues` opens and closes issues but starts no
    bob session. `full` with one ID runs bob for that ID only and opens at most
    one PR. The run record shows how bob's session ended: finished, cancelled,
    or killed.

## Technical Plan (Architecture)

### Shape of a run

vuln-bot is a workflow file copied into the target repository. It has three
jobs. The Mend scan is ordinary workflow steps that run the Mend CLI, as
cassandra-sidecar's current Mend workflow does, and does not use pi. Every
other stage is a pi command, `/vuln-bot <stage>`, from vuln-bot's pi package.
Each pi step goes through a composite action in the vuln-bot repository,
pinned by commit SHA.

```text
                       target repository: .github/workflows/vuln-bot.yml
 schedule (nightly) ─┐
 workflow_dispatch ──┴─► concurrency group "vuln-bot" (one run at a time, never cancelled)

 ┌──────────────── Job 1: scan-plan ─────────────────────────────────────────┐
 │ secrets: MEND_*         token: App token, created after the scan          │
 │ 1. checkout default branch, record SHA                                    │
 │ 2. Mend CLI: mend dep --export-results mend-results.json (no --update)    │
 │ 3. create App token (issues: write, pull-requests: read)                  │
 │ 4. pi /vuln-bot plan                                                      │
 │      read report ─► findings ─► read bot issues, bot PRs ─► planner       │
 │      ─► write issues (unless dry-run) ─► plan.json                        │
 │ outputs: plan.json, run record, has-fix-work                              │
 └───────────────────────────────┬───────────────────────────────────────────┘
                                 │ artifact: plan.json
 ┌──────────────── Job 2: fix (only when has-fix-work) ──────────────────────┐
 │ secrets: BOB_API_KEY only   permissions: {}   persist-credentials: false  │
 │ 1. checkout the scanned SHA; toolchain set-up (setup-java / setup-go)     │
 │ 2. pi /vuln-bot fix                                                       │
 │      plan.json ─► prompt ─► ACP session with bob (role "fixer")          │
 │      bob edits files, runs builds and tests, network allowed              │
 │      ─► bob's JSON result ─► plain code: git diff ─► patch               │
 │ outputs: patch, result.json, ACP transcript, run record                   │
 └───────────────────────────────┬───────────────────────────────────────────┘
                                 │ artifact: patch + result.json (untrusted)
 ┌──────────────── Job 3: publish (only when the fix job produced output) ──┐
 │ token: App token (contents: write, pull-requests: write, issues: write)  │
 │ 1. checkout the scanned SHA (no build, no repository code runs)          │
 │ 2. pi /vuln-bot publish                                                  │
 │      check result and patch ─► git apply ─► commit ─► push branch        │
 │      ─► open PR with "Fixes #N" ─► record attempts on issues             │
 │ outputs: run record, job summary                                         │
 └───────────────────────────────────────────────────────────────────────────┘
```

Each job writes its part of the run record and of the job summary.

### Why each job holds what it holds

*   **scan-plan** holds the Mend secrets because the scan needs them. It
    creates the App token only after the scan steps finish. The Gradle build
    that Mend runs is default-branch code, which is trusted because it was
    merged. The scan steps set `GRADLE_OPTS=-Dorg.gradle.daemon=false`, so no
    Gradle daemon is still running when the token is created. The token's
    permissions are limited to issues write and PR read, which is what the plan
    step needs.
*   **fix** holds only `BOB_API_KEY`. The job has `permissions: {}`, so its
    `GITHUB_TOKEN` can do nothing, and `persist-credentials: false`, so no
    token is written to `.git/config`. It saves no cache. bob controls this VM,
    so everything the job uploads is treated as untrusted by the next job.
*   **publish** holds the App token with write access. It never builds or runs
    repository code. It only applies a text patch, commits and calls the
    GitHub API.

The GitHub App never gets the `workflows` permission, so GitHub refuses any
push that changes `.github/workflows/`. As a second check, the publish step
refuses a patch that touches any path under `.github/`.

### Where pi sits

vuln-bot follows review-bot's launcher pattern (review-bot `src/cli/launch.ts`).
`vuln-bot launch <stage>` starts pi from vuln-bot's own install:

*   loaded by path (`-ne -e <pi-vuln>`), so nothing else can shadow the
    command;
*   `--no-approve`, stdin closed, an empty working directory, and an empty
    private agent directory for the parent pi;
*   the result is written to `--out`, and the exit code is set by the command.

The command reads the operator's agent directory with `--agent-dir`.
vuln-bot's action ships a default one:

*   `settings.json`: vuln-bot's own settings and the role mapping
    `fixer → acp/bob`;
*   `acp.json`: how to start bob, as in review-bot's bob pilot:
    `bob acp --accept-license --disable-mcp`.

A repository can pass its own agent directory to change either.

The fix stage asks for the role `fixer`, and the model `acp/bob` routes it to
the ACP runner. This is review-bot's `createRoutedAgentStep` pattern. Replacing
bob with another ACP agent, or with a model pi talks to directly, is a
settings change, not a code change.

pi's `--offline` is used in `plan` and `publish`. In `fix`, pi itself stays
offline, but bob, as a separate process, has network access.

### Data contracts

All of these are typebox schemas in `src/core/schemas.ts`. Each one carries a
version field `v`, so a later change can be detected.

**Finding.** This is the internal form every finding source produces, Mend
being the first.

| Field | Meaning | From Mend |
| --- | --- | --- |
| `id` | vulnerability ID | `vulnerabilities[].name` |
| `source` | `"mend"` | constant |
| `severity` | `critical`, `high`, `medium`, `low` | `severity` |
| `score` | number | `score` |
| `url`, `description`, `published` | for the issue body | `url`, `description`, `publishDate` |
| `libraries[]` | `{ file, sha1, dependencyFiles[] }`, deduplicated | node `name`, `sha1`, `dependencyFile` (made relative to the repository root) |
| `fix` | `{ available, text, url }` | `available` is true when `topFix.type` is `UPGRADE_VERSION` and `topFix.fixResolution` is non-empty; `text` is `fixResolution`; `url` is `topFix.url` |

The Mend reader walks every tree and merges all entries with the same `id`
into one Finding. The sample report has 1,177 entries and 16 distinct IDs.

**Scan result.** This is either `{ usable: true, sha, reportDigest, findings }`
or `{ usable: false, reason }`. A scan is usable when the file exists, parses,
and its top level is a non-empty list.

**Issue marker.** This is a hidden comment in the issue body:

```text
<!-- vuln-bot:issue {"v":1,"id":"CVE-2026-102554","source":"mend",
     "lastAttempt":{"outcome":"declined","fixText":"…","pr":41,"run":"…"}} -->
```

The body has a bot-owned block between `<!-- vuln-bot:status -->` and
`<!-- /vuln-bot:status -->`, rewritten on every run. It holds:

*   severity and score;
*   the affected libraries and the `build.gradle` (or `go.mod`) files that
    bring them in;
*   Mend's fix text and link;
*   when the ID was first and last seen;
*   the bot status: no fix yet, PR #N open, last attempt failed and why, or
    waiting for a retry.

Text outside the block is left alone, so people can write in the issue.
Comments are written only when the state changes: opened, reopened, closed,
PR opened, attempt failed. Each comment links the run.

**PR marker.** This is a hidden comment in the PR body:

```text
<!-- vuln-bot:pr {"v":1,"ids":["CVE-…","CVE-…"],"scanSha":"…","run":"…"} -->
```

The branch is `vuln-bot/<first 12 hex characters of sha256 of the sorted IDs>`.

**plan.json.** This is what scan-plan hands to fix and publish:
`{ v, run, mode, scanSha, reportDigest, ecosystem, fix: { ids[], findings[] } }`.

**result.json.** This is what bob returns as the JSON block in its last
message, parsed by plain code in the fix job:
`{ v, results: [{ id, status: "fixed" | "not-fixed", from, to, files[], note }] }`.
`note` is bob's reason in one or two sentences.

### Finding issues and PRs on GitHub

The bot finds its issues by the `vuln-bot` label, using the REST list endpoint
with state `all`, and reads the marker in each body. It does not use GitHub
search, which lags and would create duplicates.

If someone deleted the marker from an issue that still has the `vuln-bot`
label, the bot matches the issue by its title prefix `[vuln-bot] <ID> ` and
writes the marker back. An issue without the label is never touched. Bot PRs are
found the same way: label `vuln-bot`, the branch prefix `vuln-bot/`, and the
PR marker. Both open and closed PRs are read.

### The planner

`plan(scan, issues, prs, config) → actions[]` is a pure function in
`src/core/planner.ts`. Every action carries a reason that goes into the run
record and the job summary. `config` holds the severity threshold, the mode,
and an optional list of IDs to limit the run to.

Only findings at or above the threshold count. Rules for each ID, in order:

| State | Action |
| --- | --- |
| Scan not usable | No actions at all; the run fails. |
| ID in scan, no bot issue | Open the issue. |
| ID in scan, bot issue closed | Reopen it. If the closing came from a merged bot PR that named this ID, record attempt `not-fixed-after-merge` with that PR. |
| ID in scan, bot issue open | Rewrite the status block. |
| ID not in scan, bot issue open | Close it with "no longer reported at `<sha>`". If an open bot PR still names the ID, list that PR in the summary. |
| Bot PR closed without merge, attempt not yet recorded | Record attempt `declined` on each of its IDs. |
| Open bot PR conflicts with the default branch | List it in the summary. No action. |

An ID becomes **fix work** when all of these hold:

1.  it is in the scan and `fix.available` is true;
2.  no open bot PR names it;
3.  one of these is true:
    *   it has no recorded attempt;
    *   the recorded attempt's `fixText` differs from the current fix text;
    *   the issue has the label `vuln-bot/retry-update`.

The retry label is removed by the publish job, after the attempt is recorded.
An earlier job cannot do it: the fix job has no token.

**Attempt outcomes:**

| Outcome | Meaning |
| --- | --- |
| `pr-opened` | A PR names the ID. |
| `not-fixed` | bob reported it could not fix it. |
| `timed-out` | The session hit its time limit. |
| `refused` | The publish checks refused the patch. |
| `declined` | The bot PR was closed without merging. |
| `not-fixed-after-merge` | The PR merged, but the ID is still reported. |

A failure before bob changed anything (bob did not start, or the API failed at
the start) is not recorded as an attempt, so the ID is tried again the next
night.

**Modes:**

| Mode | What happens |
| --- | --- |
| `dry-run` | Computes and prints the plan and writes nothing to GitHub. The fix job still runs bob, so the patch can be inspected. Publish validates the patch but does not push. |
| `issues` | Writes issues and starts no fix job. |
| `full` | Does everything. The nightly schedule uses `full` once it is turned on. |

### The fix stage

**One bob session per run** covers every fix-work ID. The prompt has these
parts, in order:

1.  **The task.** For each ID: ID, severity, affected libraries with versions,
    the `build.gradle` or `go.mod` files that bring them in, Mend's fix text,
    and Mend's link.
2.  **The policy.** Choose the smallest change that removes the vulnerability:
    the newest patch release on the current line that contains the fix, else
    the newest minor, else a major. Mend's fix text lists the fixed versions;
    it may mix release lines and package groups, so pick from the line the
    project already uses.
3.  **How to work.**
    *   Find and update every place the library's version is set, including
        constraints, `resolutionStrategy` blocks, build-script classpaths and
        properties.
    *   Keep the repository's existing comment style for CVE pins.
    *   Follow the repository's `AGENTS.md` for building and testing.
    *   Do not edit tests to make them pass.
    *   Do not change anything under `.github/`.
    *   Do not commit.
4.  **The ecosystem paragraph.** This comes from `src/ecosystems/<name>.ts`.
    *   **Gradle:** versions may live in `gradle.properties`, `build.gradle`
        constraints, `buildscript` blocks and version catalogs.
    *   **Go:** use `go get <module>@<version>`, then `go mod tidy`; a major
        version changes the import path.
5.  **The output format.** One JSON block matching `result.json`, with one
    entry per requested ID.

The ecosystem is detected from the repository root: `settings.gradle` or
`build.gradle` means Gradle, and `go.mod` means Go. A repository with both runs
both paragraphs.

**The ACP runner** (`src/agent/acp/fix-step.ts`) is new code. It reuses
review-bot's `connection.ts`, copied with a provenance note. It works like
this:

*   It starts bob with `detached: true`, so bob leads its own process group.
*   bob's environment is built from an allowlist: `PATH`, `HOME`, `LANG`,
    `JAVA_HOME`, `GOPATH`, `GOROOT`, `GRADLE_OPTS`, `BOB_API_KEY`. It also
    sets `GRADLE_OPTS=-Dorg.gradle.daemon=false`.
*   `clientCapabilities` offers no `fs` and no `terminal`. bob uses its own
    tools.
*   Every `session/request_permission` is answered with the allow option. Each
    request is logged with its tool kind and title.
*   **Limits:**
    *   session wall clock: default 45 minutes;
    *   idle: default 20 minutes without any ACP message, which is longer than
        a full Gradle build;
    *   correction rounds when the JSON block is missing or invalid: one.
*   **Stopping**, in this order:
    1.  send `session/cancel`;
    2.  wait 30 seconds;
    3.  send SIGTERM to the process group;
    4.  wait 10 seconds;
    5.  send SIGKILL to the process group.

    The record says which step ended the session. The fix job's
    `timeout-minutes` (default 60) is the last stop.

**After the session,** plain code in the fix job produces the patch:

1.  stage everything, so new files are included (`git add -A`);
2.  write `git diff --cached --binary <scanSha>`.

Files that `.gitignore` covers, such as build output, are not included.
`result.json`, the patch and the full ACP transcript are uploaded.

### The publish stage

The publish job treats the patch and `result.json` as untrusted input. It
checks, in this order:

1.  `result.json` matches its schema.
2.  The IDs reported `fixed` are a subset of the requested IDs.
3.  If any ID is `fixed`, the patch is not empty.
4.  The patch is under 1 MB and touches nothing under `.github/`.
5.  `git apply --check` succeeds on a fresh checkout of `scanSha`.

If a check fails, every requested ID gets attempt `refused` with the reason.
Otherwise the job:

1.  Commits with the subject `<commit prefix> Fix <ID>, <ID>`, with the App
    as the author. The prefix comes from `vulnBot.commitPrefix` in the agent
    directory's `settings.json` (default `chore(deps):`). A repository whose
    convention starts subjects with a ticket key sets its own prefix.
2.  Pushes `vuln-bot/<hash>`. If that branch already exists with an open PR
    for the same IDs, it adopts the PR and pushes nothing. If the branch exists
    without a PR, for example after a crash, it replaces the branch.
3.  Opens the PR against the default branch, with:
    *   a table: ID, severity, library, from, to, issue;
    *   bob's note for each ID;
    *   one `Fixes #N` line per `fixed` ID;
    *   the PR marker;
    *   labels `vuln-bot`, `dependencies`, `security`;
    *   no reviewer set, so CODEOWNERS applies.
4.  Records the attempt on every requested ID's issue: `pr-opened` with the PR
    number, or `not-fixed` / `timed-out` with bob's note. It then removes the
    retry label where present.

### Run record and summary

Each job writes `runs/<run-id>/<job>.json` and uploads it, together with the
transcript and patch. The record holds:

*   the vuln-bot, pi and bob versions;
*   the scanned SHA and the report's sha256;
*   the findings, the plan and its reasons, and the actions taken with their
    results;
*   the permission log;
*   how the session ended;
*   wall time.

The job summary is a table: ID, severity, issue, action, outcome, reason. The
bot's own errors fail the job; findings do not.

### Ecosystems and finding sources

The planner, the publisher and the issue and PR formats know neither Mend nor
Gradle:

*   A finding source is a module in `src/sources/` that turns an input file
    into a Scan result. `mend.ts` is the first.
*   An ecosystem is a module in `src/ecosystems/` that gives:
    *   a detection rule;
    *   a prompt paragraph;
    *   the file names shown in the issue (`build.gradle`, `go.mod`).

The toolchain set-up for the fix job is in the target repository's copy of the
workflow, so each repository sets up what its build needs.

## Alternatives Considered

### Alternative A: Mend's own remediation products, or Renovate hosted by Mend

*   **Pros**: Could open issues and PRs for simple version changes with no code
    of our own.
*   **Cons**: No known licence. Unknown whether they can do transitive or
    build-script alignment like the asm case in `88e88afa`. No path to the
    planned PSIRT and advisory work.
*   **Reason for Rejection**: vuln-bot is the base of a larger security bot.
    PSIRT cases and advisories will feed the same issue and PR machinery, and
    no Mend product covers that.

### Alternative B: Dependabot or Renovate security updates

*   **Pros**: Mature, no code to maintain. Dependabot is already configured in
    cassandra-sidecar.
*   **Cons**: Both read GitHub's advisory database or OSV, not Mend, so their
    list of vulnerabilities differs from the compliance list. Neither can do
    the forced transitive or build-script alignments.
*   **Reason for Rejection**: Compliance is measured against Mend. Dependabot
    stays for GitHub Actions updates only.

### Alternative C: Plain code chooses the versions, and the agent is used only for hard cases

*   **Pros**: Predictable, cheaper. Four of the six changes in `88e88afa` were
    one-property edits.
*   **Cons**: Mend's fix text mixes release lines and Maven groups (jackson
    2.18.12 through 3.2.4 in one string). Turning it into the right version
    needs version parsing, registry lookups and build-file editing for every
    ecosystem.
*   **Reason for Rejection**: Picking the version from that text is judgment
    the agent does well, and the user prefers no version rules in plain code.

### Alternative D: A list of file paths bob is allowed to change

*   **Pros**: Limits what build code a bot PR can introduce before a person
    reviews it.
*   **Cons**: The list has to name nearly the whole build of every repository
    and is wrong for any repository with an unusual layout. Every PR is
    reviewed by a person anyway.
*   **Reason for Rejection**: Too much configuration for the risk it removes.
    The remaining risk is written down under Non-Functional Requirements.
    Only `.github/` is refused.

### Alternative E: `Refs #N` instead of `Fixes #N`, so only the scan closes issues

*   **Pros**: One closer, the scan, so an issue never closes while Mend still
    reports its ID.
*   **Cons**: Reviewers no longer see which issues a PR is meant to close, and
    issues stay open until the next nightly scan after a merge.
*   **Reason for Rejection**: `Fixes #N` is clearer. A wrong close costs one
    reopen the next night, with a comment linking the PR.

### Alternative F: Close and regenerate a bot PR that conflicts, or merge the default branch into it automatically

*   **Pros**: Bot PRs never sit in a conflicted state.
*   **Cons**: Closing loses review history. Merging automatically needs bob to
    resolve conflicts and push again, adding a second fix path.
*   **Reason for Rejection**: Conflicts are rare at this volume. A person
    merges the default branch in, by hand or with Bob desktop. The job summary
    lists conflicting bot PRs so they are seen.

### Alternative G: Read the artifact of the repository's existing Mend workflow

*   **Pros**: No second scan, and the Mend set-up stays in one workflow.
*   **Cons**: The existing workflow has no schedule. Its steps only run on push
    and PR. Reading another workflow's artifact needs `workflow_run` plumbing.
*   **Reason for Rejection**: vuln-bot's own workflow runs Mend in the same
    repository with the same secrets, so it controls when the scan runs and
    what the report contains.

### Alternative H: Four jobs (scan → plan → fix → publish)

*   **Pros**: The Mend scan, which runs Gradle, would never share a VM with the
    App token.
*   **Cons**: One more artifact hand-off, about a minute more start-up, one
    more place a run can fail.
*   **Reason for Rejection**: The Gradle build that Mend runs is merged
    default-branch code. The App token is created only after the scan, with
    Gradle daemons off. The user chose three jobs.

### Alternative I: Two jobs, with bob in a Docker container instead of a job of its own

*   **Pros**: Fewer jobs. The image can carry the JDK, Gradle and Go.
*   **Cons**: The boundary is a container, not a VM. Needs an image per
    ecosystem. Fails if the container is privileged or gets the Docker socket.
*   **Reason for Rejection**: A separate job is a stronger boundary and uses
    the runner's own toolchain set-up.

### Alternative J: pi in every job, including the Mend scan, or pi only in the fix job

*   **Pros (pi everywhere)**: One entry point for everything.
*   **Pros (pi only in fix)**: Jobs holding the App token load no pi packages.
    This matches review-bot's rule that jobs without a model stay plain
    command-line programs.
*   **Cons**: Putting the scan in pi would wrap the Mend CLI for no gain. Plain
    command-line programs for plan and publish would split the entry points.
*   **Reason for Rejection**: The user chose a middle path. The scan is plain
    workflow steps, as now. `plan`, `fix` and `publish` are pi commands, so
    later model steps in planning (PSIRT triage) already have a home.

### Alternative K: A plain Node program with no pi at all

*   **Pros**: Less to install. One ACP session does not need a harness.
*   **Cons**: The later PSIRT and advisory work will need pi's model
    configuration and packages, as review-bot does.
*   **Reason for Rejection**: pi is the controller from the first version, for
    consistency with review-bot and the later work.

### Alternative L: Reuse review-bot's `acp-step.ts` unchanged

*   **Pros**: Less new code.
*   **Cons**: It is built for a read-only reviewer. It refuses writes and
    commands, links a read-only workspace, and its prompt text forbids
    writing. It also imports review-bot's pi extension internals.
*   **Reason for Rejection**: vuln-bot copies `connection.ts` and
    `github-client.ts` with a provenance note, and writes a small runner that
    grants every permission request and logs it.

### Alternative M: A reusable workflow called from a short caller in each repository

*   **Pros**: Updates are made in one place.
*   **Cons**: Per-repository build set-up must fit workflow inputs. A private
    vuln-bot repository needs the organization's workflow-sharing setting. The
    caller caps permissions.
*   **Reason for Rejection**: The user chose a full workflow copied into each
    repository, as review-bot does. Each repository sees its jobs and
    permissions, and sets up its own toolchain for bob.

### Alternative N: One bob session per library group instead of one per run

*   **Pros**: A bad bump fails only its own group. Each session has a smaller
    context.
*   **Cons**: More wall time and more code: a commit or revert after each
    group.
*   **Reason for Rejection**: At the High threshold the sample report has two
    IDs. Revisit when the threshold is lowered and runs carry many IDs.

### Alternative O: GitHub search to find bot issues, or a database for state

*   **Pros**: Search is one call. A database gives queries and history.
*   **Cons**: Search results lag behind writes, so the bot would create
    duplicate issues. A database is one more thing to run and secure.
*   **Reason for Rejection**: The REST list endpoint with a label and hidden
    markers is current and needs nothing else.

--------------------------------------------------------------------------------

## Non-Functional Requirements

### Security

*   **Credentials by job.**

    | Job | Holds |
    | --- | --- |
    | scan-plan | Mend secrets, and an App token limited to issues write and PR read, created after the scan |
    | fix | `BOB_API_KEY` only, with `permissions: {}` and `persist-credentials: false` |
    | publish | The App token with contents, pull-requests and issues write |

    The App never gets `workflows`. A test of the reference workflow file
    checks all of this (see the implementation plan).
*   **bob's output is untrusted.** The publish job checks `result.json` and the
    patch before using them. Everything bob wrote that is shown on GitHub (its
    notes in the PR body and in issue comments) is rendered as inert Markdown
    with review-bot's `markdown.ts` helpers. That stops mentions, HTML and
    links from becoming live, as in review-bot's H-51 fix.
*   **Accepted risk: bot PRs run bob-written build code with secrets before
    review.** A bot PR is a same-repository branch, so every `pull_request`
    workflow on it gets the repository's secrets. That includes the Mend
    workflow, which runs Gradle with `MEND_USER_KEY`. bob reads text from the
    network (release notes, advisories), so a prompt injection could produce a
    build-file change that reads those secrets in CI before any person looks
    at the PR. The user accepted this instead of a path allowlist.

    Ways to reduce it later, if wanted:
    *   a GitHub environment with required reviewers on secret-using
        workflows for `vuln-bot/**` branches;
    *   a ruleset that limits the App to pushing `vuln-bot/**` branches.
*   **bob can leak its own key.** Use a `BOB_API_KEY` dedicated to vuln-bot,
    with a spending limit at the provider if one is offered.
*   **The Mend CLI is unpinned.** See Open Questions.

### Run time and cost

*   bob reports no cost, so cost is bounded by time:
    *   45 minutes per session;
    *   60 minutes for the fix job;
    *   one session per night in `full` mode.
*   The run record logs wall time and the number of tool calls as stand-ins
    for cost.
*   The scan-plan and publish jobs make a few dozen GitHub API calls per run.
    That is far below any rate limit at the current scale (2 IDs at High in
    the sample).

### Rollout and rollback

*   **Rollout:**
    1.  Add the workflow with the repository variable `VULN_BOT_MODE` unset,
        so the default is `dry-run`.
    2.  Dispatch it by hand in `dry-run`, then `issues`, then `full` limited
        to one ID.
    3.  Set `VULN_BOT_MODE=full` for the schedule.
    4.  Remove the Gradle entry from `dependabot.yml`.
*   **Rollback:**
    *   Set `VULN_BOT_MODE=dry-run`, or disable the workflow.
    *   Open issues and PRs stay as they are.
    *   Removing the bot means deleting the workflow file and the `vuln-bot`
        labels. Nothing else is stored.

--------------------------------------------------------------------------------

### Additional Resources

*   `concepts_brief.md`: the brainstorm brief with decisions U-1 to U-21.
*   review-bot design: `../../git/review-bot/docs/plan/README.md`, principles
    P-1, P-3, P-5 and decisions D-2, D-5, D-19.
*   review-bot code reused: `src/agent/acp/connection.ts`,
    `src/platform/github-client.ts`, `src/core/markdown.ts`,
    `src/core/git-env.ts`, `src/cli/launch.ts`, `src/cli/command-args.ts`,
    `src/agent/acp/fake-agent.ts`.
*   review-bot's bob pilot: `local/bob-pilot/` (bob 2.1.0, `acp.json`).
*   cassandra-sidecar: `.github/workflows/mend-vuln-scan.yaml`,
    `.github/dependabot.yml`, commit `88e88afa`.
*   Sample Mend report: `~/Downloads/mend-results.json` (2026-10-23).

### Future Improvements

*   **Lower the severity threshold to Medium.** This brings in the asm
    alignment case and makes one bob session per library group worth
    revisiting.
*   **More inputs.** PSIRT cases and security advisories as new finding
    sources.
*   **Go repositories,** then more Gradle repositories.
*   **A PR comment from a plain-code `workflow_run` consumer of the PR's own
    Mend run,** saying which IDs the PR removed and which remain.
*   **Release branches.**
*   **Closing bot PRs whose IDs all went away by other means.**

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Conventions are copied from review-bot's `AGENTS.md`:

*   TypeScript run directly by Node 22.19 or later, with type stripping and
    no build step;
*   only erasable syntax, and `.ts` in relative imports;
*   dependencies pinned exactly and installed with `npm ci --ignore-scripts`;
*   typebox schemas;
*   `node:test`, and no network or real model in tests.

`src/core` imports nothing from pi, GitHub or Node's process APIs. Files copied
from review-bot start with a comment naming the source file and commit
(`7fcb9d0`).

### Target Files to Create/Modify

#### Repository `vuln-bot` (this repository)

##### 1. `package.json` (Create)

*   **Type / Scope**: Package manifest.
*   **Proposed Changes**:
    *   `"type": "module"`, `engines.node >=22.19.0`, `bin.vuln-bot = src/cli/main.ts`.
    *   Scripts: `typecheck` (`tsc -p tsconfig.json`) and `test`
        (`node --test "src/**/*.test.ts" "pi-vuln/**/*.test.ts"`).
    *   Dependencies, pinned exactly:
        *   `@earendil-works/pi-coding-agent` 1.5.2 and `@earendil-works/pi-ai`
            1.5.2, the same as review-bot;
        *   `typebox` 1.3.27;
        *   `@ibm/bob` 2.1.0, the same as review-bot's pilot.
    *   Dev dependencies: `typescript` 7.0.2 and `@types/node` 22.20.5.
    *   bob is a dependency of vuln-bot itself, so the action installs it from
        this lockfile and repositories pin nothing.

##### 2. `package-lock.json` (Create)

*   **Type / Scope**: Lockfile, generated by `npm install`.
*   **Proposed Changes**: Pins every transitive version, including bob's
    ripgrep binary package. It is installed only with `--ignore-scripts`.

##### 3. `tsconfig.json` (Create)

*   **Type / Scope**: Type-check configuration.
*   **Proposed Changes**: Copy of review-bot's, with `include` set to `src`
    and `pi-vuln`.

##### 4. `.gitignore` (Create)

*   **Type / Scope**: Repository hygiene.
*   **Proposed Changes**: Ignores `node_modules/`, `runs/`, and `*.local.*`.

##### 5. `AGENTS.md` (Create)

*   **Type / Scope**: Contributor and agent conventions.
*   **Proposed Changes**:
    *   The conventions above.
    *   A pointer to `docs/designs/vuln-bot.md`.
    *   The rule that bob never gets a GitHub token and that the fix job's
        output is untrusted.
    *   "Never write an API key to a file, log or fixture."

##### 6. `README.md` (Create)

*   **Type / Scope**: Overview.
*   **Proposed Changes**: What vuln-bot does, in a few lines, with links to
    the design and to `docs/installing.md`.

##### 7. `docs/installing.md` (Create)

*   **Type / Scope**: Operator guide.
*   **Proposed Changes**:
    *   **GitHub App:** permissions `contents`, `pull-requests` and `issues`
        write, and never `workflows`; installed on the target repository.
    *   **Secrets:** `VULN_BOT_APP_PRIVATE_KEY`, `BOB_API_KEY`, and the
        existing `MEND_USER_KEY`, `MEND_EMAIL`, `MEND_PRODUCTNAME`.
    *   **Variables:**

        | Variable | Purpose | Default |
        | --- | --- | --- |
        | `VULN_BOT_APP_ID` | The App's ID | required |
        | `VULN_BOT_MODE` | Mode for scheduled runs | `dry-run` |
        | `VULN_BOT_SEVERITY` | Lowest severity that gets an issue | `high` |
        | `VULN_BOT_MEND_PROJECT` | Mend project name | the repository name |
        | `VULN_BOT_AGENT_DIR` | The repository's own agent directory | the action's default |

    *   Copying `workflows/vuln-bot.yml` and setting the action SHA.
    *   Choosing the toolchain set-up steps in the fix job.
    *   The rollout order from Non-Functional Requirements.
    *   Removing the Gradle entry from `dependabot.yml`.
    *   Keeping the repository's own Mend workflow, which checks bot PRs
        (U-10).

##### 8. `src/core/schemas.ts` (Create)

*   **Type / Scope**: Data contracts (typebox).
*   **Proposed Changes**: One schema for each of these:
    *   `Finding`, `Library`, `Fix`;
    *   `ScanResult` (usable or not usable);
    *   `IssueMarker`, with `lastAttempt: { outcome, fixText, pr?, run, at }`;
    *   `PrMarker`;
    *   `Plan` (the `plan.json` content);
    *   `FixResult` (the `result.json` content);
    *   `AttemptOutcome`, the union of `pr-opened`, `not-fixed`, `timed-out`,
        `refused`, `declined` and `not-fixed-after-merge`;
    *   `Mode`, the union of `dry-run`, `issues` and `full`;
    *   `Severity`, with an ordering helper `atLeast(a, threshold)`.

    Every persisted schema has `v: 1`.

##### 9. `src/core/markers.ts` (Create)

*   **Type / Scope**: Pure helpers.
*   **Proposed Changes**:
    *   `encodeIssueMarker`, `decodeIssueMarker`, `encodePrMarker` and
        `decodePrMarker`. These read and write
        `<!-- vuln-bot:issue {json} -->`. Decoding returns `undefined` on any
        parse or schema error.
    *   `replaceStatusBlock(body, block)`, which rewrites the text between
        `<!-- vuln-bot:status -->` and `<!-- /vuln-bot:status -->`, or appends
        the block if it is missing.
    *   `branchName(ids)`, which returns `vuln-bot/` plus the first 12 hex
        characters of sha256 over the IDs sorted and joined with `\n`.
    *   `issueTitle(finding)`, which returns
        `[vuln-bot] <id> (<severity>) in <first library file>`.
    *   `titleId(title)`, which reads the ID back from a title. This is the
        fallback lookup for a labelled issue whose marker was deleted; the plan
        stage then writes the marker back with the next `update-issue`.

##### 10. `src/core/planner.ts` (Create)

*   **Type / Scope**: Pure planner.
*   **Proposed Changes**:
    `plan(input: { scan, issues: BotIssue[], prs: BotPr[], config: { severity, mode, onlyIds? } }) → { actions: Action[], fix: { ids, findings } }`.
    *   `BotIssue` is `{ number, state, labels, body, marker }`.
    *   `BotPr` is `{ number, state, merged, mergeable, marker, branch }`.
    *   `Action` is a tagged union, and every variant has a `reason`:
        *   `open-issue`, `reopen-issue`, `update-issue`, `close-issue`;
        *   `record-attempt` (`id`, `outcome`, `pr?`);
        *   `note-pr` (conflicting, or obsolete because its IDs are gone);
        *   `ensure-labels`.
    *   It applies the transition table and the fix-work rules from the
        Technical Plan.
    *   `onlyIds` limits both the issue actions and the fix work.
    *   Mode `issues` empties `fix`. Mode `dry-run` keeps `fix`; the executor
        skips the writes.

##### 11. `src/core/render.ts` (Create)

*   **Type / Scope**: Pure Markdown rendering.
*   **Proposed Changes**:
    *   `issueBody(finding, marker, status)`.
    *   `stateComment(kind, details, runUrl)` for the opened, reopened,
        closed, `pr-opened`, `not-fixed`, `timed-out`, `refused`, `declined`
        and `not-fixed-after-merge` comments.
    *   `prBody(results, findings, issueNumbers, marker)`: the table (ID,
        severity, library, from, to, issue), bob's notes, the `Fixes #N`
        lines, and the marker.
    *   `jobSummary(rows)`.

    All text from Mend or bob goes through `safeText` / `safeLine` from
    `markdown.ts`.

##### 12. `src/core/markdown.ts` (Create, copied)

*   **Type / Scope**: Inert-Markdown helpers.
*   **Proposed Changes**: Copied from review-bot `src/core/markdown.ts`, with
    the functions `render.ts` uses (`safeText`, `safeLine`, `codeSpan`) and
    their dependencies. Unused review-specific helpers are dropped.

##### 13. `src/core/git-env.ts` (Create, copied)

*   **Type / Scope**: Process environment helper.
*   **Proposed Changes**: Copied from review-bot. It sets
    `safe.bareRepository=explicit` in `GIT_CONFIG_*` for the publish job's git
    calls.

##### 14. `src/sources/types.ts` (Create)

*   **Type / Scope**: Finding-source interface.
*   **Proposed Changes**:
    `interface FindingSource { name: string; read(path: string, repoRoot: string): Promise<ScanResult> }`.

##### 15. `src/sources/mend.ts` (Create)

*   **Type / Scope**: Mend report reader.
*   **Proposed Changes**:
    *   **Not usable** when the file is missing, does not parse, or its top
        level is not a non-empty array.
    *   It walks `children` recursively and, for every `vulnerabilities[]`
        entry, merges by `name` into one `Finding`. Libraries are
        deduplicated by `name` plus `sha1`. `dependencyFile` is made relative
        to `repoRoot` by cutting everything up to and including the
        checkout's path. The ID is lower-case-normalised for comparison and
        kept as written for display.
    *   **The fix:** `available` is true when `topFix.type === "UPGRADE_VERSION"`
        and `topFix.fixResolution` is non-empty.
    *   It returns `{ usable: true, sha, reportDigest: sha256(file), findings }`,
        with `sha` passed in by the caller.

##### 16. `src/ecosystems/types.ts`, `src/ecosystems/gradle.ts`, `src/ecosystems/go.ts` (Create)

*   **Type / Scope**: Ecosystem modules.
*   **Proposed Changes**:
    *   **`types.ts`:**
        *   `interface Ecosystem { name; detect(repoRoot): boolean; promptParagraph: string }`;
        *   `detectEcosystems(repoRoot)`.
    *   **`gradle.ts`:**
        *   detected by `settings.gradle(.kts)` or `build.gradle(.kts)` at the
            root;
        *   its paragraph names `gradle.properties`, `build.gradle`
            constraints and `resolutionStrategy`, `buildscript` classpaths,
            version catalogs, and the `because('CVE-…')` comment style.
    *   **`go.ts`:**
        *   detected by `go.mod` at the root;
        *   its paragraph covers `go get <module>@<version>`, `go mod tidy`,
            `replace` directives, and the import-path change on a major
            version.

##### 17. `src/github/client.ts` (Create, copied)

*   **Type / Scope**: GitHub REST client.
*   **Proposed Changes**: Copied from review-bot
    `src/platform/github-client.ts` with GraphQL removed. It keeps:
    *   the injectable `fetch`;
    *   retries on rate limits and 5xx;
    *   the probe-before-retry rule for POSTs, so a retry never creates an
        issue or PR twice;
    *   the token only in the Authorization header.

##### 18. `src/github/repo.ts` (Create)

*   **Type / Scope**: The GitHub operations vuln-bot uses.
*   **Proposed Changes**:
    *   `listBotIssues()`: label `vuln-bot`, state `all`, paged.
    *   `listBotPrs()`: open PRs with label `vuln-bot`, and the 100 most
        recently updated closed ones. For each open PR it fetches `mergeable`.
    *   `createIssue`, `updateIssueBody`, `setIssueState(open|closed)`,
        `comment`, `removeLabel`, `ensureLabels(names)`.
    *   `createPr({ head, base, title, body, labels })`.
    *   `getBranch(name)`.

##### 19. `src/github/fake.ts` (Create)

*   **Type / Scope**: Test fake.
*   **Proposed Changes**: An in-memory implementation of `repo.ts`'s
    interface, recording every call. Used by the stage tests.

##### 20. `src/agent/acp/connection.ts` (Create, copied)

*   **Type / Scope**: ACP JSON-RPC over stdio.
*   **Proposed Changes**: Copied from review-bot, with one change: the
    constructor accepts `detached: true` and exposes the child PID, so the fix
    step can signal the process group.

##### 21. `src/agent/acp/fix-step.ts` (Create)

*   **Type / Scope**: Writer-mode ACP runner.
*   **Proposed Changes**:
    `runFixSession({ agent: AcpAgentConfig, cwd, prompt, limits: { sessionMs, idleMs, cancelGraceMs, termGraceMs, maxCorrections }, signal }) → { endedBy: "finished" | "cancelled" | "terminated" | "killed", finalText, transcript[], permissions[], toolCalls, wallMs }`.
    1.  `initialize` with protocol version 1 and capabilities
        `{ fs: { readTextFile: false, writeTextFile: false }, terminal: false }`.
    2.  `session/new` with `cwd` = the checkout, then `set_model` if
        configured.
    3.  `session/prompt` with the prompt.
    4.  Every `session/request_permission` is answered with the first option
        whose kind is `allow_always` or `allow_once`, and logged.
    5.  The final message text is collected.
    6.  If the result block is missing or invalid, it sends one correction
        prompt.

    Limits and the stop order are as in the Technical Plan. The environment
    comes from the allowlist, and `GRADLE_OPTS` gets
    `-Dorg.gradle.daemon=false` added.

##### 22. `src/agent/acp/fake-agent.ts` (Create, adapted)

*   **Type / Scope**: Test fake agent.
*   **Proposed Changes**: Adapted from review-bot's scripted agent. A script
    can:
    *   write files in `cwd`;
    *   ask for permission;
    *   stay silent for a set time;
    *   ignore `session/cancel`;
    *   start a child process (to test the process-group kill);
    *   end with a given text.

##### 23. `src/agent/prompt.ts` (Create)

*   **Type / Scope**: Prompt builder.
*   **Proposed Changes**:
    `buildFixPrompt(findings, ecosystems, repoName) → string`. It writes the
    five parts from the Technical Plan, in order. Mend's fix text and
    description are quoted inside fenced blocks marked as data.

##### 24. `src/agent/result.ts` (Create)

*   **Type / Scope**: Result parsing.
*   **Proposed Changes**:
    *   `extractResult(finalText) → FixResult | { error }` finds the last
        fenced `json` block and checks it against `FixResult`. The approach is
        adapted from review-bot `outputs.ts` `extractCalls`.
    *   `checkClaims(result, requestedIds) → { ok, errors }` checks that every
        reported ID was requested and that every requested ID has a status.

##### 25. `src/agent/routing.ts` (Create)

*   **Type / Scope**: Role to agent.
*   **Proposed Changes**: `resolveFixer(settings, acpConfig)` reads
    `vulnBot.roles.fixer` from `settings.json`. A model `acp/<name>` returns
    that agent's start configuration from `acp.json`. Any other provider is a
    configuration error in v1, with the message "only ACP fixers are
    supported".

##### 26. `src/config.ts` (Create)

*   **Type / Scope**: Configuration.
*   **Proposed Changes**: It reads the agent directory (`settings.json` key
    `vulnBot`: `roles`, `commitPrefix`, `limits`; and `acp.json`), then
    command-line options, which win:
    *   `--mode`;
    *   `--severity`;
    *   `--ids` (comma-separated);
    *   `--repo`;
    *   `--default-branch`;
    *   `--ref`;
    *   `--sha`;
    *   `--report`;
    *   `--plan`;
    *   `--fix-dir`;
    *   `--runs-dir`;
    *   `--run-url`.

    Invalid values are a usage error, exit code 2.

##### 27. `src/stages/plan.ts` (Create)

*   **Type / Scope**: The plan stage.
*   **Proposed Changes**:
    1.  If `--ref` is not the default branch, force the mode to `dry-run`.
        A scan of another branch must never open, reopen or close issues,
        because issues track the default branch only.
    2.  Read the report through `mend.ts`.
    3.  If the scan is not usable, write the record and summary and exit 1.
    4.  Read issues and PRs, then call `plan()`.
    5.  Unless the mode is `dry-run`, carry out the actions in this order:
        1.  `ensure-labels`;
        2.  opens, reopens and updates;
        3.  closes;
        4.  `record-attempt`.
    6.  Write `plan.json`.
    7.  Set the action output `has-fix-work` (true when `fix.ids` is not empty
        and the mode is not `issues`).
    8.  Write the record and summary rows.

    A failed GitHub call is recorded, and the stage continues with the other
    actions. It exits 1 at the end if anything failed.

##### 28. `src/stages/fix.ts` (Create)

*   **Type / Scope**: The fix stage.
*   **Proposed Changes**:
    1.  Read `plan.json` and check that the checkout's HEAD equals `scanSha`.
    2.  Detect the ecosystems and build the prompt.
    3.  Resolve the fixer and run `runFixSession`.
    4.  Extract the result.
    5.  Produce the patch through `patch.ts`.
    6.  Write `result.json` (or a `{ error }` result), `patch.diff`,
        `transcript.jsonl` and the record into `--fix-dir`.

    It exits 0 whenever it wrote these files, so publish can record the
    outcome, and exits 1 only on a configuration error.

##### 29. `src/stages/patch.ts` (Create)

*   **Type / Scope**: Patch helpers.
*   **Proposed Changes**:
    *   `makePatch(repoRoot, baseSha)`: `git add -A`, then
        `git diff --cached --binary <baseSha>`.
    *   `checkPatch(patch, repoRoot)`: no path under `.github/`, size under
        1 MB, and `git apply --check` succeeds.
    *   `applyPatch(patch, repoRoot)`.

    git runs with `git-env.ts`'s environment.

##### 30. `src/stages/publish.ts` (Create)

*   **Type / Scope**: The publish stage.
*   **Proposed Changes**:
    1.  Read `plan.json` and the fix directory.
    2.  Check, in this order: the result schema, `checkClaims`, a non-empty
        patch when anything is `fixed`, then `checkPatch`.
    3.  If a check fails, record `refused` on all requested IDs.
    4.  Otherwise, unless the mode is `dry-run`:
        1.  apply the patch;
        2.  commit as the App, with subject `<commitPrefix> Fix <ids>`;
        3.  push `branchName(fixedIds)` with `--force` only when the branch
            exists without an open PR;
        4.  open the PR, or adopt an existing open PR with the same marker
            IDs;
        5.  record `pr-opened` on fixed IDs, and `not-fixed` or `timed-out`
            (from `endedBy`) on the rest;
        6.  remove `vuln-bot/retry-update` from every attempted issue.
    5.  Write the record and summary rows.

    If bob fixed nothing, no PR is opened and only attempts are recorded.

##### 31. `src/record.ts` (Create)

*   **Type / Scope**: Run record and job summary.
*   **Proposed Changes**:
    *   `writeRecord(runsDir, job, data)` writes `runs/<run-id>/<job>.json`
        with the versions, inputs, actions and results.
    *   `appendSummary(rows)` appends a Markdown table to
        `$GITHUB_STEP_SUMMARY` when it is set.

    No secret value is written. Records hold names of environment variables,
    never values.

##### 32. `src/cli/command-args.ts` (Create, copied)

*   **Type / Scope**: Argument splitting for pi command text.
*   **Proposed Changes**: Copied from review-bot unchanged.

##### 33. `src/cli/launch.ts` (Create, adapted)

*   **Type / Scope**: pi launcher.
*   **Proposed Changes**: Adapted from review-bot `src/cli/launch.ts`.
    `vuln-bot launch <plan|fix|publish> [options]` starts pi from this
    install's `node_modules` with:
    *   `-ne -e <pi-vuln>`, `--no-approve` and `--offline`;
    *   stdin closed, an empty temporary working directory, and an empty
        private agent directory for the parent pi;
    *   signals forwarded.

    The stage name and the options are passed as
    `/vuln-bot <stage> <options>`. The exit code is the command's.

##### 34. `src/cli/main.ts` (Create)

*   **Type / Scope**: CLI entry.
*   **Proposed Changes**:
    *   `vuln-bot launch …`, as above.
    *   `vuln-bot plan|fix|publish …` runs a stage directly without pi, for
        tests and local debugging.
    *   `vuln-bot --help`.

##### 35. `pi-vuln/package.json` (Create)

*   **Type / Scope**: pi package manifest.
*   **Proposed Changes**:
    `"pi": { "extensions": ["./command/index.ts"] }`, with peer dependencies
    on pi and typebox, as in review-bot's `pi-review/package.json`.

##### 36. `pi-vuln/command/index.ts` (Create)

*   **Type / Scope**: The `/vuln-bot` pi command.
*   **Proposed Changes**:
    *   It registers `vuln-bot`, splits the arguments with `command-args.ts`,
        and dispatches to `stages/<stage>.ts`.
    *   It catches every error and sets the exit code itself.
    *   It writes results only to files.
    *   It uses an unref'd exit timer after the run, as review-bot does
        (`PRINT_EXIT_GRACE_MS`).

##### 37. `agent/settings.json` and `agent/acp.json` (Create)

*   **Type / Scope**: Default agent directory shipped with the action.
*   **Proposed Changes**:
    *   **`settings.json`:**
        ```json
        { "vulnBot": { "roles": { "fixer": "acp/bob" },
          "commitPrefix": "chore(deps):",
          "limits": { "sessionMinutes": 45, "idleMinutes": 20 } } }
        ```
    *   **`acp.json`:**
        ```json
        { "agents": { "bob": { "command": "node",
          "args": ["<action>/node_modules/@ibm/bob/dist/bob.js", "acp",
                   "--accept-license", "--disable-mcp", "--log-level", "warn"] } } }
        ```
        `<action>` is resolved at run time.

##### 38. `action/action.yml` (Create)

*   **Type / Scope**: Composite GitHub Action, run on the runner (not a
    container).
*   **Proposed Changes**:
    *   **Inputs:**
        *   `stage` (`plan`, `fix` or `publish`), required;
        *   `token`, for plan and publish;
        *   `mode`, `severity`, `ids`;
        *   `agent-dir`;
        *   `report`, `plan`, `fix-dir`.
    *   **Steps:**
        1.  `actions/setup-node` pinned by SHA, Node 22.
        2.  `npm ci --ignore-scripts` in `${{ github.action_path }}/..`.
        3.  Run `node src/cli/main.ts launch <stage>` with:
            *   `--repo ${{ github.repository }}`;
            *   `--default-branch ${{ github.event.repository.default_branch }}`;
            *   `--runs-dir ${{ runner.temp }}/vuln-bot/runs`;
            *   the run URL;
            *   the inputs.

            The token goes in through the environment variable
            `VULN_BOT_TOKEN`, never as an argument.
    *   **Outputs:** `has-fix-work`.

##### 39. `workflows/vuln-bot.yml` (Create)

*   **Type / Scope**: Reference workflow, copied into target repositories.
*   **Proposed Changes**:
    *   **Triggers:**
        *   `schedule: cron "23 2 * * *"`;
        *   `workflow_dispatch`, with inputs `mode` (`dry-run`, `issues` or
            `full`; default `dry-run`) and `ids` (string, optional).
    *   **Defaults:** `permissions: {}` at the top, and
        `concurrency: { group: vuln-bot, cancel-in-progress: false }`.
    *   **Job `scan-plan`** (`timeout-minutes: 30`):
        *   **Permissions:** `contents: read`.
        *   **Steps, in order:**
            1.  Checkout of the ref the run was started on. That is the
                default branch for `schedule`, and the chosen branch for
                `workflow_dispatch`.
            2.  Record `git rev-parse HEAD` as the job output `sha`.
            3.  `setup-java` (repository-specific; 17 for cassandra-sidecar).
            4.  Download the Mend CLI, as in the current workflow.
            5.  Run `./mend dep --dir . --scope … --export-results mend-results.json --non-interactive`
                with `GRADLE_OPTS=-Dorg.gradle.daemon=false` and the Mend
                secrets, and `continue-on-error: true`. A missing or bad
                report is caught by the plan stage, not by the exit code.
            6.  Create the App token with `issues: write` and
                `pull-requests: read`.
            7.  Run the action with stage `plan`, mode
                `inputs.mode || vars.VULN_BOT_MODE || 'dry-run'`, and
                `--ref ${{ github.ref_name }}`.
            8.  Upload `plan.json`.
            9.  Upload the record with `if: always()`.
    *   **Job `fix`**:
        *   **Runs when:** `needs.scan-plan.outputs.has-fix-work == 'true'`.
        *   **Settings:** `permissions: {}`, `timeout-minutes: 60`.
        *   **Steps, in order:**
            1.  Checkout of `needs.scan-plan.outputs.sha` with
                `persist-credentials: false`.
            2.  Repository-specific set-up for building and testing.
                Caches may be restored (`actions/cache/restore`) but never
                saved: `setup-java` runs without `cache:`, because its
                post-step would save a cache bob could have changed.
            3.  Download `plan.json`.
            4.  Run the action with stage `fix`, `BOB_API_KEY` in its
                environment, and no token.
            5.  Upload the fix directory (patch, `result.json`, transcript)
                and the record with `if: always()`.
    *   **Job `publish`**:
        *   **Runs when:** the fix job ran, with `if: always()`, and the fix
            artifact exists.
        *   **Settings:** `timeout-minutes: 15`.
        *   **Steps, in order:**
            1.  Create the App token with `contents: write`,
                `pull-requests: write` and `issues: write`.
            2.  Checkout of `sha` with the App token and
                `persist-credentials: true`. The push needs it, and no
                repository code runs in this job.
            3.  Download `plan.json` and the fix artifact.
            4.  Run the action with stage `publish`.
            5.  Upload the record.
    *   Every `uses:` is pinned by commit SHA.

##### 40. `src/sources/fixtures/mend-small.json`, `mend-empty.json`, `mend-not-json.txt` (Create)

*   **Type / Scope**: Test fixtures.
*   **Proposed Changes**:
    *   **`mend-small.json`** is cut from the sample report: three project
        trees containing:
        *   guava 33.4.8-jre (CVE-2026-102554, high);
        *   jackson-databind 2.22.3 (CVE-2026-110879, critical, mixed fix
            text);
        *   asm 5.0.3, 9.1 and 9.6 (CVE-2026-110257, medium);
        *   bcprov 1.86 (CVE-2026-97873, medium, empty fix).

        Descriptions are shortened and runner paths kept. The full 9 MB
        report is not committed.
    *   **`mend-empty.json`** is `[]`.
    *   **`mend-not-json.txt`** is a truncated file.

##### 41. Tests (Create)

*   **Type / Scope**: Unit and stage tests (`node:test`).
*   **Proposed Changes**:

    | Test file | What it covers |
    | --- | --- |
    | `src/sources/mend.test.ts` | Merging by ID across trees; library dedupe; relative dependency files; fix available and not; not usable for missing, empty and non-JSON. |
    | `src/core/markers.test.ts` | Round trips; damaged markers decode as `undefined`; status-block replace keeps human text; `branchName` is stable under ID order. |
    | `src/core/planner.test.ts` | Table-driven, one case per row of the transition table and per fix-work rule. Includes threshold filtering, `onlyIds`, every mode, declined PRs, `not-fixed-after-merge`, a changed fix text, the retry label, a closed-by-human reopen, and an obsolete open PR noted. |
    | `src/core/render.test.ts` | `Fixes` lines only for fixed IDs; bob's text made inert (mentions, HTML, links); title format. |
    | `src/agent/result.test.ts` | Last JSON block wins; schema errors; claims outside the request; missing statuses. |
    | `src/agent/acp/fix-step.test.ts` | With the fake agent: permission requests granted and logged; idle and session limits; cancel honoured; cancel ignored then group killed (the fake's child process is gone afterwards); the allowlisted environment (no `GITHUB_TOKEN` even if set in the parent); the correction round. |
    | `src/stages/patch.test.ts` | New files included; ignored build output excluded; `.github/` refused; size limit; apply check. |
    | `src/stages/plan.test.ts`, `src/stages/publish.test.ts` | With the GitHub fake and fixtures: `dry-run` writes nothing; a non-default `--ref` is forced to `dry-run`; an unusable scan writes nothing and exits 1; publish refuses bad results and records `refused`; adopts an existing PR; force-pushes only an orphan branch; removes the retry label. |
    | `src/cli/launch.test.ts` | pi argument list; stdin closed; exit code passed through. |
    | `src/workflow.test.ts` | Parses `workflows/vuln-bot.yml` and checks: top-level `permissions: {}`; the fix job has `permissions: {}`, `persist-credentials: false`, no secret except `BOB_API_KEY`, no `setup-java` `cache:` and no cache-saving step; no job requests `workflows`; every `uses:` is pinned by a 40-hex SHA; the App token in scan-plan is created after the Mend step. |

#### Repository `riptano/cassandra-sidecar`

##### 42. `.github/workflows/vuln-bot.yml` (Create)

*   **Type / Scope**: The installed workflow.
*   **Proposed Changes**:
    *   A copy of `workflows/vuln-bot.yml`, with the action SHA set.
    *   `setup-java` set to Temurin 17 in scan-plan and fix, matching
        `ci.yml`.
    *   The fix job's set-up also provides the Cassandra dtest jar that unit
        tests need. Per cassandra-sidecar's `AGENTS.md`, `./gradlew test`
        needs one jar in `dtest-jars/`, named by `DTEST_JAR`. The fix job:
        *   sets `CASSANDRA_REVISION`, `CASSANDRA_DEP_DIR` and `DTEST_JAR` to
            the values in `ci.yml`;
        *   restores `ci.yml`'s `dtest-jars/` cache with
            `actions/cache/restore`, under the same key;
        *   on a miss, builds the jar with `ci.yml`'s steps (checkout of
            Cassandra at `CASSANDRA_REVISION`, `ant`, and
            `scripts/build-shaded-dtest-jar-local.sh`).

        Without this, bob spends its session time building the jar.
    *   The agent directory sets `commitPrefix` to match the repository's
        commit convention, if the maintainers want one other than
        `chore(deps):`.
    *   The Mend scope built the same way as `mend-vuln-scan.yaml`, but with
        `VULN_BOT_MEND_PROJECT`.

##### 43. `.github/dependabot.yml` (Modify)

*   **Type / Scope**: Dependabot configuration.
*   **Proposed Changes**: Remove the `gradle` entry and keep
    `github-actions`. Done only at the last rollout step, after `full` mode
    works.

`.github/workflows/mend-vuln-scan.yaml` stays as it is. It runs on bot PRs
and is the check that a fix worked (U-10).

### Verification Plan

*   **Compilation/Build**: No build step. `npm run typecheck` must pass.
*   **Unit Tests**: `npm test` must pass with no network access. Every row of
    the planner's transition table has a test.
*   **Static Analysis & Linting**: `tsc` in strict mode, as configured.
    `src/workflow.test.ts` is the workflow's static check.
*   **Test Coverage Requirement**: Every planner rule, every attempt outcome,
    every mode, and every publish check has at least one test. Line coverage
    is not measured.
*   **E2E/Integration**: On cassandra-sidecar, by `workflow_dispatch`:
    1.  `dry-run`: the summary lists the current High and Critical IDs, and
        no issue changes.
    2.  `issues`: one issue per ID, labels created. A second run changes
        nothing.
    3.  `full` with `ids` set to one fixable ID: one PR with one `Fixes #N`.
        The PR's Mend and CI runs start. The record shows how bob's session
        ended.
    4.  Close that PR without merging, then dispatch again: the issue shows
        `declined`, and no new PR.
    5.  Add `vuln-bot/retry-update` and dispatch: a new attempt, and the label
        is removed.
    6.  For a known case: dispatch on a branch at the parent of `88e88afa`,
        which the plan stage forces to `dry-run`, limited to the jackson and
        guava IDs. The patch artifact moves jackson-databind to 2.22.4 and
        guava to 33.7.2-jre or later, and nothing changes on GitHub.

    The scheduled runs then track G-4: the share of IDs from merged bot PRs
    that are gone at the next usable scan.
