# vuln-bot

* **Author:** Michael Burman
* **Date:** 2026-11-27
* **Status:** Brainstorm, second round. The user's answers to the first Goldfish review are folded in. Not yet a design document.

## Overview

vuln-bot is a GitHub Actions bot that works like Dependabot security updates, but it reads Mend, the scanner the company uses for compliance, instead of GitHub's advisory database. It is the first piece of a larger security bot: PSIRT handling and advisories come later. That is why it is built in-house, even where a Mend product might cover part of it.

Each night:

1. vuln-bot's own workflow in the target repository runs a Mend scan of the default branch (`analytics_fork` in cassandra-sidecar, the first target) with the Mend secrets that repository already has. The scan produces `mend-results.json`. Existing Mend workflows in the repository are not reused.
2. Plain code reads it and keeps one GitHub issue per vulnerability ID at High or Critical severity:
   - it opens an issue for a new ID;
   - it reopens a closed issue when its ID comes back;
   - it closes an issue when a usable scan no longer reports its ID.
3. For IDs that Mend says have a fix, and that no open bot PR already covers, the bot starts IBM's `bob` agent over the Agent Client Protocol (ACP).
   - bob has full access to a fresh checkout and the network, but no GitHub token.
   - It reads Mend's fix suggestion, chooses the smallest version change that removes the vulnerability (patch first, then minor, then major), changes the build files, and checks that the build still works.
4. Plain code then pushes a branch and opens one PR with one `Fixes #N` line per fixed issue. It uses a GitHub App token, so the PR's own Mend scan and CI run on it.
5. Humans review and merge. If the next scan still reports the ID, the bot reopens the issue.

The bot uses Mend's own JSON report as the only signal of what is open. It works for Gradle (Java) first and Go next.

## Analysis

### What the sample Mend report shows

The user supplied an old report from cassandra-sidecar (`~/Downloads/mend-results.json`, 9 MB, dated 2026-10-23, before commit `88e88afa` fixed most of it). It answers the first review's top blocker: the bot does not need the Mend exit code or the log line.

**Shape.**
- The top level is a JSON list of 240 trees, one per Gradle project root. They hold 4,258 dependency nodes in total.
- Every node has:
  - `name`: the file name, for example `guava-33.4.8-jre.jar`. It has no Maven group;
  - `dependencyFile`: the `build.gradle` that brings the dependency in, as an absolute path on the runner;
  - `sha1` and `licenses`;
  - `children`;
  - optionally `vulnerabilities`.

**Each vulnerability** has these fields:
- `name`: the ID, for example `CVE-2026-102554`;
- `type`: `CVE` in this sample;
- `severity`: `low`, `medium`, `high` or `critical`;
- `score`, plus CVSS 3 and CVSS 4 fields;
- `publishDate`, `lastUpdated`, `url` and `description`;
- `topFix`, an object with `type` (for example `UPGRADE_VERSION`), `origin`, `url`, `fixResolution` and `date`;
- `allFixes`, a list of the same objects;
- `fixResolutionText`, `references` and `reachability`.

**Duplication.**
- The sample has 1,177 vulnerability entries but only 16 distinct IDs. Each ID repeats in every project tree that pulls in the library.
- One ID can also sit on several versions of a library. For example, one asm CVE is reported on `asm-5.0.3.jar`, `asm-9.1.jar` and `asm-9.6.jar`.
- So the issue key is the ID alone. The issue body lists the affected files and the `build.gradle` files that bring them in.

**No fix.** `bcprov-jdk18on-1.86.jar` (CVE-2026-97873) has an empty `topFix.fixResolution`. "Has a fix" means a non-empty `fixResolution` with `type` `UPGRADE_VERSION`. Other types, such as `REPLACE_PACKAGE` from a third-party origin in `allFixes`, are ignored.

**The fix text needs judgment, which supports decision U-5.**
- For jackson-databind, `topFix.fixResolution` is a comma-separated mix:
  - `com.fasterxml.jackson.core:jackson-databind:2.18.12`, `2.21.8` and `2.22.4`;
  - `tools.jackson.core:jackson-databind:3.1.8` and `3.2.4`, which have a different Maven group;
  - git tag URLs.
- The right answer for a project on 2.22.3 is 2.22.4. Plain code would need version parsing and per-ecosystem rules to get there.
- bob, told to choose the smallest change, can read it directly.

**Size at the launch threshold.**
- At High or Critical, the sample has two IDs:
  - CVE-2026-110879 (critical, jackson-databind);
  - CVE-2026-102554 (high, guava).
- Both are one-line version changes.
- The hard case in `88e88afa`, lining up asm across build-script classpaths, was Medium, so it falls outside v1's threshold. So was bcel.
- v1's agent work will be mostly simple. The hard cases arrive when the threshold is lowered.

**When a scan is usable.** The bot changes issues only when `mend-results.json` exists, parses, and is a non-empty list of project trees.
- If any of these fails, the bot changes nothing and the run fails visibly.
- A usable report with zero High or Critical findings closes every open bot issue. That is correct, and it replaces the earlier rule "an empty scan closes nothing", which the first review showed would never close the last issues.

### Findings that still stand

Severity: 🔴 must be settled before building, 🟡 must be settled during the build, 🟢 small.

**🔴 R1. bob runs in its own job.** *(design, codebase, zoom-out, readiness, structural)*
"bob has no GitHub token" (U-3) is true only if bob is not in a job that holds one. A shell on a hosted runner can read:
- the token `actions/checkout` saves in `.git/config`;
- the memory of the runner process, through passwordless sudo;
- any secret of the same job.

It can also leave `.git/hooks` that run when plain code commits later.

The smallest arrangement that keeps U-3 true has two parts:
- **The fix job** has `permissions: {}`, `persist-credentials: false`, only `BOB_API_KEY`, and no cache save. Its output is a patch and bob's result, uploaded as an artifact.
- **The publish job** holds the App token. It applies the patch to a fresh checkout of the same commit, commits and pushes. It never runs repository code.

The scan and issue steps can share one job.

**🟡 R2. Issue identity and lookup.** *(all lenses)*
- Each bot issue carries a hidden marker in its body, for example `<!-- vuln-bot {"v":1,"id":"CVE-2026-102554"} -->`, and a `vuln-bot` label.
- The bot finds its issues through the label and the REST list endpoint, open and closed. It does not use GitHub search, which can lag and create duplicates.
- A closed issue whose ID returns is reopened, not duplicated.
- Issues without the marker are ignored.

**🟡 R3. A bot PR closed without merging.** *(all lenses)*
Without a rule, the next night sees "has a fix, no open PR" and opens the same PR again. The rule: a closed, unmerged bot PR counts as a declined attempt for each of its IDs. The bot tries again only when Mend's fix text for that ID changes or someone adds the retry label (U-11).

**🟡 R4. A light check of bob's claims before `Fixes #N` is written.** *(design, codebase, zoom-out, readiness, structural, comprehension)*
bob's result is a model's claim. Plain code checks three things:
- the result matches its schema;
- the IDs bob says it fixed are a subset of the IDs it was asked to fix;
- the patch is not empty.

Only those IDs get `Fixes #N`. A wrong claim costs one reopen the next night (U-4), which the user accepts.

**🟡 R5. Limits for a bob that builds.** *(codebase, design, zoom-out, readiness, structural)*
- bob reports no cost over ACP, so spend can only be bounded by time. Set a wall-clock limit per session and a job `timeout-minutes`.
- review-bot's idle timer resets only on ACP messages, so a quiet 15-minute Gradle build would be killed as idle. Set the idle limit above the longest expected build.
- review-bot's ACP client kills only bob's process, so Gradle daemons outlive it. Start bob in its own process group, kill the whole group, and set `org.gradle.daemon=false`.

**🟡 R6. The verification command for cassandra-sidecar.** *(codebase, design, zoom-out, readiness)*
The full build needs things a clean runner does not have:
- Cassandra dtest jars (`CASSANDRA_DEP_DIR`);
- a `mavenLocal()` repository;
- `analyticsVersion=0.5-SNAPSHOT` from the Apache snapshot repository.

Settled (U-17): vuln-bot's prompt names no build command. bob follows the repository's `AGENTS.md` and its own knowledge. The full suite runs on the PR (U-10).

The gap: cassandra-sidecar's `AGENTS.md` is 16 lines about the security model and says nothing about building or testing. Without guidance, bob has to discover on its own that integration tests need dtest jars, and may spend its time limit on that. The fix belongs in the repository, not in vuln-bot. The user will update `AGENTS.md` if test runs show bob needs it. It is not part of vuln-bot's work.

**🟡 R7. Versions sit in several places in cassandra-sidecar.** *(codebase, readiness, design)*
- `gradle.properties` holds about 35 version properties.
- `build.gradle` has its own constraints, and some disagree with the properties: `avroVersion=1.11.4` against a constraint on `avro:1.12.2`.
- `commons-lang3` is pinned in three places.

The prompt tells bob to find and update every place a library's version is set. It also tells bob to keep the existing `because('CVE-…')` comment style.

**🟡 R8. Overlapping runs.** *(readiness, structural, codebase)*
- The workflow has one concurrency group per repository that does not cancel the run in progress. This covers the nightly run, a manual run and a re-run.
- The branch name comes from the sorted IDs, for example `vuln-bot/<hash>`.
- If a branch or PR for the same IDs already exists, the bot adopts it instead of creating a second one.

**🟡 R9. Where the nightly scan runs (settled, U-14).** *(readiness, design, zoom-out, codebase, structural)*
- vuln-bot's own workflow, installed in the target repository, runs the Mend CLI in a scan job of its own. It uses the Mend secrets that repository already has, so there is no second copy.
- It does not reuse `mend-vuln-scan.yaml`, which has no `schedule` and whose scan steps run only on `push` and `pull_request`.
- Two things remain to implement:
  - the nightly scan is report-only (no `--update`);
  - the Mend CLI download is pinned by version and checksum, since the existing workflow fetches it with an unpinned `curl`.
- The scan job holds the Mend secrets and runs Gradle through Mend. It stays separate from bob's fix job (R1).

**🟢 R10. The default branch and repository visibility (settled, U-15).** *(readiness, comprehension)*
- `analytics_fork` is the default branch of `riptano/cassandra-sidecar`, so `schedule` and the automatic close from `Fixes #N` work there.
- The repository is private, so the issues are not public.
- If the repository is made public later, its open vuln-bot issues become public with it. That is a check for whoever changes the visibility.

**🟡 R11. Every run leaves a record.** *(all lenses)*
- Each run uploads an artifact with:
  - the Mend report digest and the scanned commit;
  - the IDs found;
  - the actions planned and taken, with reasons;
  - bob's prompt and full ACP transcript;
  - the patch and the publish outcome.
- Each run also writes a job summary table: ID, issue, action, outcome.
- The bot's own errors turn the run red; findings do not.
- This is review-bot's principle P-5, and it is also the base for the later PSIRT work.

**🟢 R12. What transfers from review-bot.** *(codebase, zoom-out, design, structural, readiness)*
- `connection.ts` (169 lines, JSON-RPC over stdio) transfers as it is.
- `outputs.ts` needs new prompt text, because its current text forbids writes.
- From `acp-step.ts`, only the session lifecycle carries over:
  - start, `session/new` and `set_model`;
  - prompt and correction rounds;
  - timeouts and cancel.
- Its read-only policy (path checks, read handler, allowed tool kinds) does not apply. In vuln-bot the permission handler grants everything and logs it.
- pi is the controller (U-20), as in review-bot. One ACP step alone would not need it. The later PSIRT and advisory work is the reason.
- If bob's own hooks or permission prompts get in the way in write mode, vuln-bot overrides them in bob's configuration (U-16).

**🟢 R13. Smaller items.**
- The App gets `contents`, `pull-requests` and `issues` write, and never `workflows`. GitHub then refuses any push that changes `.github/workflows/` with no code on our side. That covers the `.github/` refusal from U-3.
- Keep Dependabot for the `github-actions` ecosystem only (U-8). vuln-bot never touches `.github/`, so the two do not overlap.
- Dependabot habits to copy:
  - labels: `vuln-bot`, `dependencies`, `security`;
  - a `chore(deps)` commit prefix;
  - reviewers from CODEOWNERS;
  - a PR body table: ID, severity, library, from, to, issue.
- Go:
  - a major version changes the import path (`/v2`), so it needs code edits;
  - `go mod tidy` can move unrelated modules;
  - CVEs in the Go standard library need a toolchain change.

  Do Gradle first.
- Node names are file names, so issue titles use them: `[vuln-bot] CVE-2026-102554 (high) in guava-33.4.8-jre.jar`.

### Findings dropped on the user's decision

| First-round finding | User's answer | What remains |
| --- | --- | --- |
| A list of allowed paths for bob's patch (B4) | Rejected: it means listing the rest of the project, and humans review every PR before merge | Accepted risk, written down: a bot PR's CI runs build files that bob wrote, with repository secrets, before a human reviews it. The App's missing `workflows` permission still blocks workflow edits. |
| `Refs #N` instead of `Fixes #N` (M1) | Rejected: `Fixes #N` is clear, and a wrong close is cheap | The next usable scan reopens the issue with a comment linking the merged PR. |
| Plain-code rules for version choice, retry on "newer version" (M5) | Rejected: picking a version is easy for the model | bob picks. Retry when Mend's `fixResolution` text for the ID changes (a string compare, not version logic), or on the retry label. |
| Detecting scan success from the exit code and log line (B2) | Not needed: the JSON is enough | Rule in "When a scan is usable" above. |
| Checking Mend's own remediation products (M18) | Rejected: no known licence, and the bot is the base for PSIRT and advisory work | Recorded under Alternatives. |
| Close and regenerate a conflicting bot PR (M7) | Merge the base branch into the existing PR, by hand or with Bob desktop | The bot does not resolve conflicts. A conflicting bot PR stays open and keeps covering its IDs, so the bot opens no duplicate. Each run's job summary lists bot PRs that conflict, so a stalled one is visible. New IDs still go to a new PR. |
| Running vuln-bot's scan from the existing `mend-vuln-scan.yaml` (M3) | No: vuln-bot brings its own workflow, which runs Mend in the target repository | No cross-workflow plumbing and no second copy of the Mend secrets. |
| Issue caps, a mass-close brake, two clean scans before closing, a dashboard issue (M16, N5, M15) | Not raised by the user; the sample shows 2 IDs at the threshold | Dropped for v1. Revisit if the threshold is lowered and numbers grow. |

## Goals vs. Non-Goals

### In-Scope Goals

- One GitHub issue per High or Critical vulnerability ID that Mend reports on the default branch. It is open while a usable scan reports the ID, closed when one does not, and reopened when the ID returns.
- For IDs with an `UPGRADE_VERSION` fix and no open bot PR, a PR made by bob and opened by plain code, with `Fixes #N` for each ID bob fixed.
- The version choice is bob's: the smallest change that removes the vulnerability, starting with patch.
- bob runs without a GitHub token, in a job of its own.
- The job summary lists open bot PRs that conflict with the base branch.
- Failed and declined attempts are recorded on the issue. The bot tries again when Mend's fix text changes or on a retry label.
- Every run leaves a record artifact and a job summary.
- Gradle on cassandra-sidecar first, then Go.
- A core that later inputs can reuse: PSIRT cases and advisories become new finding sources feeding the same issue and PR machinery.

### Out-of-Scope Non-Goals

- Merging, approving, or auto-merge.
- Resolving conflicts in bot PRs. A person does it, by hand or with Bob desktop.
- Reusing a repository's existing Mend workflow.
- Ordinary version updates that fix no vulnerability. Dependabot is turned off for Gradle and kept for GitHub Actions.
- Changes under `.github/` (GitHub refuses them through the App's permissions).
- Release and maintenance branches.
- Medium and Low severity at launch.
- Fixing vulnerabilities with no released fix. These are tracked only.
- A "won't fix" state in the bot. Mend's bypass list is the mechanism.
- Re-running Mend inside the fix job. The PR's own Mend run and CI do that.
- Cost accounting for bob (it reports none). Time limits stand in for it.
- An external database. State lives in GitHub issues, PRs and markers.

## Alternatives Weighed

| Alternative | Decision | Reason |
| --- | --- | --- |
| Mend's own remediation products or Mend-hosted Renovate | Rejected | No known licence, and vuln-bot is the base for later PSIRT and advisory handling, which no Mend product covers. |
| Dependabot or Renovate security updates | Rejected | They read GitHub advisories or OSV, not Mend, so their list differs from the compliance list. |
| A list of allowed paths for bob's patch | Rejected | It means listing the rest of the project. Humans review every PR. The residual risk is written down in the table of dropped findings. |
| `Refs #N` with the scan as the only closer | Rejected | `Fixes #N` is clearer to reviewers. A wrong close costs one reopen. |
| Plain-code version selection | Rejected | Mend's fix text mixes release lines and even Maven groups. Reading it takes judgment, which is the model's job. |
| Close and regenerate a conflicting bot PR | Rejected | Merging the base branch into the existing PR keeps the review history. |
| The bot merges the base branch into conflicting PRs itself | Rejected for now | A person does it, by hand or with Bob desktop. It is rare enough not to automate. |
| Reading the artifact of the repository's existing Mend workflow | Rejected | vuln-bot's own workflow runs Mend in the same repository with the same secrets, so it controls the schedule and the report. |
| A single job holding every credential | Rejected | bob can read anything in its own job, so U-3 would be false. |
| Reusing review-bot's `acp-step.ts` as it is | Rejected | Its permission model is read-only, the opposite of what vuln-bot needs. Copy `connection.ts`, adapt `outputs.ts`, write a small runner. |
| A separate local pilot of bob in write mode | Rejected | The user tests in the target repository through `workflow_dispatch` (U-21), with dry-run mode as the safety net. |
| Plain Node script with no pi | Rejected | Less to install and enough for one ACP step. But pi is the controller in review-bot and will be needed for the later PSIRT and advisory work (U-20). |
| A build command in vuln-bot's prompt or configuration | Rejected | How to build belongs to the repository. bob reads `AGENTS.md` (U-17). |
| Using GitHub search to find bot issues | Rejected | Search lags. The REST list plus a marker does not. |
| Issue caps, two-clean-scans rule, dashboard issue | Deferred | The sample has 2 IDs at the threshold. |

## Key Decisions & Staging for Next Steps

### Decisions settled by the user

| ID | Decision |
| --- | --- |
| U-1 | Runs in GitHub Actions against the default branch only. |
| U-2 | Mend is the source of truth (compliance). Its credentials live only in GitHub secrets. |
| U-3 | bob may do anything in the checkout, with network access. It never holds a GitHub token and never merges. Plain code pushes and opens the PR. No path allowlist; humans review every PR. |
| U-4 | Issues follow the latest usable scan. `Fixes #N` closes on merge; the next scan reopens the issue if the ID is still reported. No "won't fix" state; suppression goes through Mend's bypass list. |
| U-5 | bob picks the version from Mend's suggestion and the smallest-change policy. No version rules in plain code. |
| U-6 | High and Critical at launch; configurable later. |
| U-7 | Build-only dependencies count. |
| U-8 | Dependabot is off for Gradle and kept for GitHub Actions. |
| U-9 | New IDs go to a new PR, never into an open one. When an open bot PR conflicts, a person merges the base branch into it, by hand or with Bob desktop. The bot does not. |
| U-10 | bob does not run Mend. The PR's own Mend run and CI verify the change, triggered by the App token. |
| U-11 | Failed and declined attempts are recorded on the issue. The bot tries again when Mend's fix text changes or on a retry label. |
| U-12 | A scan is usable when `mend-results.json` exists, parses, and is a non-empty list of project trees. Exit codes and log lines are not used. |
| U-13 | vuln-bot is the first part of a larger security bot (PSIRT, advisories). It is built in-house for that reason. |
| U-14 | vuln-bot brings its own workflow, installed in the target repository. Its scan job runs Mend there with that repository's existing Mend secrets. Existing Mend workflows are not reused. |

| U-15 | `analytics_fork` is the default branch of `riptano/cassandra-sidecar`. The repository is private. |
| U-16 | If bob's hooks or permission prompts get in the way in ACP write mode, vuln-bot overrides them in bob's configuration. |
| U-17 | bob decides how to build and test from the repository's `AGENTS.md` and its own knowledge. vuln-bot names no build command. |
| U-18 | The user registers and installs the GitHub App and handles commit signing. |
| U-19 | The retry label is `vuln-bot/retry-update`. The bot removes it when it starts the attempt. |
| U-20 | pi is the controller from the first version. |

| U-21 | No separate pilot. The bot is deployed to the target repository and tested there through `workflow_dispatch`. |

### Open questions

None of the design questions are open.

It is unknown whether bob stops on `session/cancel` while a command runs. The design must not rely on it:
- every stop sends `session/cancel` first;
- after a short grace period, it kills bob's whole process group (R5);
- the job's `timeout-minutes` is the last stop.

The run record logs which of these ended each session, so real runs show whether cancel works.

### Suggested stages (first target: cassandra-sidecar)

Testing happens in the target repository through `workflow_dispatch` (U-21). Each stage adds a dispatch input, so a new piece runs by hand before the nightly schedule turns it on:
- `mode`: `dry-run` prints the plan and changes nothing; `issues` changes issues only; `full` also opens PRs;
- optionally, the IDs to limit a run to.

Dry-run is what makes testing in the real repository safe.

**Stage 0: Set-up, no bot code.**
- Register the GitHub App (U-18).
- Cut a small fixture from the sample report (a few trees, including the jackson, guava, asm and bcprov cases) and commit it to the vuln-bot tests. Do not commit the full report.

**Stage 1: Issues.**
- vuln-bot's workflow with its scan job (pinned Mend CLI, report-only, nightly and manual triggers) and a concurrency group.
- Mend reader, issue marker, a pure planner (scan plus existing issues produces a list of actions with reasons), and the GitHub executor.
- A dry-run mode that prints the plan. Run records and job summary.
- Dispatch it on cassandra-sidecar in `dry-run`, then in `issues` mode, then turn on the nightly schedule.
- Exit: issues match Mend's High and Critical list, with no duplicates and no wrong closes.

**Stage 2: The fixer, without pushing.**
- The fix job with bob, the time limits and process-group cleanup from R5, and the result schema.
- The patch is uploaded as an artifact only.
- Dispatch it on cassandra-sidecar in `dry-run` against whatever High or Critical IDs are open. For a known case, a branch at the parent of `88e88afa` gives the jackson and guava bumps and the bcprov no-fix case.
- Exit: the patch artifact has the right versions, and the record shows how each bob session ended (finished, cancelled, or killed).

**Stage 3: PRs.**
- The publish job with the App token, the claim check (R4), `Fixes #N` lines, branch names and adoption (R8), and declined-PR handling (R3).
- Exit: a merged bot PR's IDs are gone at the next scan.

**Stage 4: PR upkeep.**
- Listing conflicting bot PRs in the job summary (U-9).
- The `vuln-bot/retry-update` label and retry on changed fix text (U-11, U-19).
- Lowering the threshold to Medium, which brings in the asm alignment case.

**Stage 5: Go, then more repositories.**

**Later: PSIRT and advisory inputs** feeding the same issue and PR machinery.
