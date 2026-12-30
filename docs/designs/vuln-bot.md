# vuln-bot

*   **Author:** Michael Burman
*   **Status:** Proposed (revised after Goldfish review). Amended 2026-12-17
    with image findings (I-1 to I-14), and on 2026-12-29 with Dependabot
    alerts and two settings (S-1 to S-4), and on 2026-12-30 with code scanning
    alerts as a tracker (T-1 to T-8) and Dependabot's PRs as the first pass
    (V-1 to V-5), checks of the agent's work (W-1 to W-5), and
    failed CI that goes back to the agent (C-1 to C-6).
*   **Date:** 2026-11-27

--------------------------------------------------------------------------------

## Overview

vuln-bot is a GitHub Actions bot that works like Dependabot security updates,
but reads Mend instead of GitHub's advisory database. Mend is the scanner the
company uses for compliance. vuln-bot tracks the known vulnerabilities in a
repository's dependencies as GitHub issues, and opens PRs that fix them.

Every night, vuln-bot's workflow in the target repository does four things:

1.  It scans the default branch with the Mend CLI.
2.  It keeps one GitHub issue per vulnerability ID at High or Critical
    severity, matched to the scan: it opens, reopens and closes these issues.
3.  It has IBM's `bob` agent make the dependency change for each vulnerability
    that meets both conditions:
    *   Mend says it has a fix;
    *   no open bot PR covers it yet.

    bob works in a job whose GitHub token can only read the repository.
4.  It opens one PR, with a `Fixes #N` line for each issue the change fixes.

A person reviews and merges the PR. If the next scan still reports a
vulnerability, vuln-bot reopens its issue.

vuln-bot runs on the pi agent harness, as review-bot does. It is the first part
of a larger security bot: later, PSIRT case handling and security advisories
will feed the same issue and PR code. The first target is
`riptano/cassandra-sidecar` (Gradle, default branch `analytics_fork`). Go
repositories follow.

The image amendment (I-1 to I-14, "Image findings" in the Technical Plan) adds
a second finding source: the container images a repository ships, scanned
with osv-scanner. For those, plain code chooses the new image tag or chart
version by scanning candidates, and changes a pinned tag itself. The first
target is `riptano/mission-control`.

The tracker amendment (T-1 to T-8, "Code scanning alerts as the tracker" in
the Technical Plan) lets a repository track its findings as code scanning
alerts in GitHub's Security tab instead of issues. Issues stay the default.

### Terms

*   **pi**: the agent harness `@earendil-works/pi-coding-agent`. It runs
    commands from installable packages (pi packages) in a headless mode.
    vuln-bot is a pi package with one command, `/vuln-bot`.
*   **review-bot**: an existing automated PR reviewer built on pi by the same
    author. vuln-bot copies several of its modules, and copies its launcher
    and workflow patterns.
*   **ACP (Agent Client Protocol)**: a JSON-RPC protocol, carried over an
    agent process's stdin and stdout. A client uses it to start an agent
    session, send prompts and answer the agent's permission requests.
*   **bob**: IBM's coding agent (npm package `@ibm/bob`). vuln-bot starts it as
    a subprocess and talks to it over ACP. **Bob desktop** is the same agent
    used interactively by a person.
*   **Plain code**: vuln-bot's own deterministic TypeScript, with no model
    involved. Plain code does all bookkeeping and every GitHub write.
*   **PSIRT**: Product Security Incident Response Team cases, a planned
    future input.
*   **Decision IDs**:
    *   **U-n** are decisions made while brainstorming;
    *   **D-n** are decisions made while drafting;
    *   **R-n** are decisions made while resolving the Goldfish review.

    All are listed in the Decision Log.

## The Problem

**Mend findings are fixed by hand, in batches, and without a record.**
- Mend runs on cassandra-sidecar's pushes and PRs today. Its workflow is
  `continue-on-error`, so a red result blocks nothing.
- Fixes happen in batches when someone reviews the Mend results. Commit
  `88e88afa` fixed six vulnerabilities by hand at once.
- There is no standing list of what is open, what has a fix, and what is waiting
  for an upstream release. That commit's message is the only record that bcprov
  had no fix yet.

**Dependabot does not cover this.**
- Dependabot security updates read GitHub's advisory database, not Mend. The two
  lists differ, and compliance is measured against Mend.
- Dependabot's version updates do run weekly in cassandra-sidecar. But they bump
  versions whether or not a vulnerability is involved, and they cannot make
  changes that need reading the build.
- An example of such a change, from `88e88afa`: `org.ow2.asm` had to be lined up
  to one version across the build-script classpaths of spotbugs, jacoco, shadow
  and smallrye-config. Those asm vulnerabilities were Medium severity, so this
  kind of change is in scope only once the threshold is lowered after launch.
- At launch, the reasons are the first two above: Mend is the compliance list,
  and the PSIRT work needs the same code.

**Most fixes are one-line version changes, but picking the version takes
judgment.**
- Four of the six changes in `88e88afa` were edits to one version property.
- Finding the right version is harder. In the sample Mend report, Mend's
  suggested fix for jackson-databind lists 2.18.12, 2.21.8, 2.22.4, 3.1.8 and
  3.2.4, some of them under a different Maven group.
- The project is on 2.22.3, so the right answer is 2.22.4: the fixed version on
  the release line the project already uses.
- A rule-based tool needs version parsing and rules for each ecosystem. An agent
  told to choose "the smallest change that removes the vulnerability" is
  expected to read the list the way a person does. G-4 measures whether it does.

**The proposal.** A nightly workflow, kept in the target repository, does two
things:
- it turns Mend's report into one tracked issue per vulnerability;
- it opens a reviewed PR for each fix.

The work is split:
- **Plain code:** reads the report, matches issues to the scan, pushes branches,
  opens PRs.
- **The agent:** only the work that needs judgment: choosing the version and
  changing the build.

## Goals

*   **G-1. Every open High or Critical finding has exactly one issue.**
    *   After each nightly run in `issues` or `full` mode with a usable scan,
        the open bot issues match the distinct vulnerability IDs at or above the
        severity threshold in that scan.
    *   There is one issue per ID and no duplicates.
    *   A scan is usable when `mend-results.json` exists, parses, and is a
        non-empty list of project trees. With images, the image scan must also
        be usable (I-1).
*   **G-2. Issues follow the scan.**
    *   In `issues` or `full` mode, an issue closes when a usable scan no
        longer reports its ID at or above the threshold, whatever removed it.
    *   A closed bot issue whose ID is reported again is reopened, not
        duplicated.
*   **G-3. Every fixable finding gets a PR or a recorded outcome, with no human
    work.**
    *   This applies in `full` mode, to every ID that meets all of these:
        *   Mend lists an `UPGRADE_VERSION` fix for it, and every image that
            carries it has a target (I-10);
        *   no open bot PR covers it;
        *   no earlier attempt blocks it.
    *   For each such ID, the run either opens a PR or records the outcome on
        the issue, as the outcome table defines.
    *   The exception: failures that happen before bob changed anything record
        nothing, so the ID is tried again the next night.
*   **G-4. Merged bot PRs remove what they claim to fix.**
    *   G-4 = 1 − (IDs recorded `not-fixed-after-merge`) ÷ (IDs named in
        `Fixes #N` lines of merged bot PRs).
    *   Both counts come from the issue and PR markers. A maintainer reads them
        by hand, or with a small script; vuln-bot does not compute G-4.
    *   The first target is 0.9.
*   **G-5. bob never holds a token that can write to GitHub.**
    *   bob's job has only `contents: read` (R-1).
    *   Every write to GitHub is made by plain code: issue writes in the plan
        stage, pushes and PRs in the publish stage.
*   **G-6. Every run can be explained afterwards.**
    *   Each run uploads a record:
        *   the scanned commit and the report digest;
        *   the IDs found;
        *   the actions planned and taken, with reasons;
        *   bob's prompt and its ACP transcript, with secrets redacted;
        *   the patch;
        *   how the bob session ended.
    *   Each run also writes a job summary table.
    *   vuln-bot's own errors fail the run; findings alone do not.
*   **G-7. It can be tested in stages in the target repository.**
    *   A manual run (`workflow_dispatch`) accepts a mode:
        *   `dry-run` changes nothing on GitHub;
        *   `issues` changes issues only;
        *   `full` also opens PRs.
    *   A manual run can also be limited to given IDs.
    *   Scheduled runs do nothing until the repository variable `VULN_BOT_MODE`
        is set.
*   **G-8. One core for more inputs and more ecosystems.**
    *   The planner and the publisher never refer to Mend or Gradle; a test on
        their imports enforces this.
    *   Adding Go repositories, and later PSIRT cases and advisories, changes the
        reader and the prompt, not the planner or the publisher.

## Non-Goals

*   **Merging or approving PRs.** A person reviews and merges every bot PR.
*   **Resolving conflicts in bot PRs.**
    *   When an open bot PR conflicts with the default branch, a person merges
        the default branch into it, by hand or with Bob desktop (U-9).
    *   vuln-bot only lists conflicting bot PRs in its job summary.
*   **Adding new IDs to an open PR.** New IDs always go to a new PR (U-9).
*   **Version updates that fix no vulnerability.** Dependabot is turned off for
    Gradle in repositories that use vuln-bot, and kept for GitHub Actions (U-8).
*   **Changing `.github/`.**
    *   The GitHub App has no `workflows` permission, so GitHub refuses pushes
        that change workflows.
    *   The publish stage refuses any patch under `.github/`.
*   **Limiting which other files bob may change.** Humans review every PR
    (U-3). The remaining risk is listed under Risks & Mitigations.
*   **Branches other than the default branch.** Release and maintenance
    branches are not scanned (U-1).
*   **Medium and Low severity at launch.**
    *   The threshold is configurable now, through `VULN_BOT_SEVERITY`.
    *   The launch default is `high`, which means High and Critical (U-6).
*   **Fixing vulnerabilities with no released fix.** These are tracked as
    issues only.
*   **A "won't fix" or ignore state.**
    *   Suppression is done in Mend's bypass list, outside vuln-bot (U-4).
    *   As long as Mend reports an ID, its issue stays open.
*   **Rules in plain code for choosing library versions.** For Mend findings,
    bob chooses, from Mend's suggestion and the smallest-change policy (U-5).
    Image versions are the exception: plain code chooses them by scanning
    candidates (I-4).
*   **Major image or chart upgrades.** They are named in the issue, never
    chosen (I-6).
*   **Running Mend inside bob's job.** The PR's own Mend run and CI check the
    change (U-10).
*   **Counting bob's cost.** bob reports none over ACP. Time limits bound it
    instead.
*   **A database.** State lives in GitHub: issues, PRs, labels and hidden
    markers.
*   **Configuring the Mend scan.**
    *   The scan steps are copied from the repository's existing Mend
        workflow: the same CLI, environment, scope and secrets.
    *   Mend's project settings are the repository's concern, not vuln-bot's
        (R-5).

## Open Questions

For the base design, none. The unknowns that remain are listed under Risks &
Mitigations. Each one has a fallback that does not depend on how it resolves.

For the image amendment:

1.  **CHANGELOG lines.** Mission Control adds a `CHANGELOG/CHANGELOG-<release>.md`
    line with every bump. Should a plain-code tag edit add one too, through a
    per-repository template, or is that left to the reviewer?
2.  **Vector pins.** The example components assume that tag pins for the
    `aggregator` and `agent` aliases are added once, by hand. Is that the
    intended way to follow upstream Vector releases while the chart stays on
    the fork, or should Vector be `none` and fixed through a fork release?
3.  **Images Mission Control builds itself.** They are skipped (I-12). Their
    base images (for example UBI) could have their own component later. Is
    that wanted, and where is the base image set?
4.  **osv-scanner's report.** Answered with osv-scanner 2.8.1 (see "What the
    prototype changed"). The question was: the field names used by the reader (group IDs
    and aliases, the highest severity, image layer details) and the exit code
    for an image with no packages are confirmed against captured Mission
    Control reports in item 46, before the reader is written.

## Decision Log

| ID | Decision | Source |
| --- | --- | --- |
| U-1 | Runs in GitHub Actions against the default branch only. | brief |
| U-3 | bob may change anything in the checkout, with network access, and never merges. Plain code pushes and opens the PR. There is no path allowlist; humans review every PR. Amended by R-1. | brief |
| U-4 | Issues follow the latest usable scan. `Fixes #N` closes on merge; the next scan reopens if the ID is still reported. No "won't fix" state. | brief |
| U-5 | bob picks versions from Mend's suggestion and the smallest-change policy. | brief |
| U-6 | Launch threshold: High and Critical. | brief |
| U-8 | Dependabot is off for Gradle and kept for GitHub Actions. | brief |
| U-9 | New IDs go to a new PR. A person resolves conflicts in bot PRs. | brief |
| U-10 | The PR's own Mend run and CI check the change. | brief |
| U-11 | Failed and declined attempts are retried only when Mend's fix text changes or on the retry label. | brief |
| U-12 | A scan is usable when the report exists, parses and is a non-empty list. | brief |
| U-14 | vuln-bot brings its own workflow, which runs the Mend scan in the target repository. | brief |
| U-17 | bob follows the repository's `AGENTS.md` for building and testing. | brief |
| U-19 | The retry label is `vuln-bot/retry-update`. Amended by R-2. | brief |
| U-20 | pi is the controller from the first version. | brief |
| U-21 | Testing happens in the target repository through `workflow_dispatch`. | brief |
| D-1 | Three jobs: scan-plan, fix, publish. For a bot PR whose CI failed, ci-plan takes the place of scan-plan (C-3). | drafting |
| D-2 | The Mend scan is plain workflow steps. The plan, fix and publish stages are pi commands. | drafting |
| D-3 | The workflow file is copied into each repository and calls a vuln-bot action pinned by SHA. | drafting |
| D-4 | One bob session per run. | drafting |
| R-1 | bob's job may hold the job's `GITHUB_TOKEN` with `contents: read`, so `actions/checkout` works in a private repository. Only the publish job holds the App's write token. | review |
| R-2 | The publish stage removes the retry label after recording an attempt, and only if the plan stage saw it. The label stays until an attempt is recorded. | review |
| R-3 | If the plan stage fails (for example, a GitHub call fails), the run fails. The fix and publish jobs do not run, and the next night tries again. | review |
| R-4 | Gradle-cache poisoning by bob is not treated as a risk. People with write access already hold the repository's secrets. | review |
| R-5 | The Mend scan's configuration (URL, scope, bypass list) is the repository's concern. vuln-bot only reads the exported report. | review |
| R-6 | Timing races between a merge and the nightly scan are accepted. A wrong `not-fixed-after-merge` costs one reopen and one label to retry. | review |
| I-1 | Shipped images are a second finding source next to Mend. Their findings are added to Mend's in one scan result before the planner. If either is unusable, the scan is unusable. | image amendment, revised by the prototype |
| I-2 | The repository writes the list of images it ships. vuln-bot does not derive it from `Chart.yaml`, because values override tags. | image amendment |
| I-3 | One issue per shipped image version, with the ID `IMAGE:<NAME>:<TAG>`, listing its vulnerabilities. Mend findings keep one issue per vulnerability ID. | image amendment, revised by the prototype |
| I-4 | Plain code chooses image versions, by scanning candidate tags. OSV's fixed package versions are shown, but never decide fix work. Amends U-5 for images. | image amendment |
| I-5 | Candidates are on the current release line: same prefix and variant, ordered by version number, never by date. Prereleases and floating tags never count. | image amendment |
| I-6 | Patch first, then minor if the component allows it, never major. Chart versions never cross a chart major. | image amendment |
| I-7 | A candidate is taken when its own scan clears at least one of the image's IDs at or above the threshold and adds none. It need not clear all of them. Patch is tried first; minor is scanned only when patch is not taken. | image amendment, revised by the prototype |
| I-8 | Each component declares, per level, whether a release is made through a tag pin, a subchart version, or not at all, in `vulnBot.images` in the repository's agent directory. | image amendment |
| I-9 | Plain code applies tag targets at declared locations. Chart targets, and components marked `agent`, go to bob with the version fixed. bob is not started when nothing is left for it. | image amendment |
| I-10 | An image is fix work when it has a target. It does not depend on other images or on Mend's findings. | image amendment, revised by the prototype |
| I-11 | The fix text includes the image targets, so a new release retries a blocked ID without a label. U-11 is unchanged. | image amendment |
| I-12 | Images the repository builds itself are not scanned. Mend covers their code dependencies. | image amendment |
| I-13 | osv-scanner and crane are installed by the action, pinned by version and sha256. Images are pulled with crane and scanned as archives, with no Docker daemon. | image amendment |
| I-14 | Plain code's image updates count even when bob's session failed on other IDs, or when none ran. Publish refuses the change when an image's reported `to` differs from its target. | image amendment, revised by the prototype |
| S-1 | Images can have their own severity threshold, `vulnBot.images.severity`; without it, the run's applies to both. A lower threshold for libraries must not make I-7 reject image updates over Medium IDs. | user, 2026-12-29 |
| S-2 | `vulnBot.issueLabels` go on the issues vuln-bot opens, not on existing issues or on PRs. | user, 2026-12-29 |
| S-3 | The open Dependabot alerts are an optional third finding source, `vulnBot.dependabot`. They are merged with Mend's findings by ID. If they cannot be read, the scan is unusable (as I-1). | user, 2026-12-29 |
| S-4 | An ID with an alert under `.github/` gets an issue that names the fixed version, but is never fix work, because no patch may touch that directory. | source amendment |
| T-1 | `vulnBot.tracker` is `issues` (default) or `alerts`. With `alerts`, findings are code scanning alerts and vuln-bot opens no issues. It needs GitHub Code Security (Advanced Security) in a private repository. | user, 2026-12-30 |
| T-2 | Every run that is not a dry run uploads the full list of findings at or above the threshold, as one SARIF analysis of the default branch. GitHub opens and closes the alerts from it. `--ids` limits fix work only, because a partial list would close every other alert. | tracker amendment |
| T-3 | An alert's identity is its ID alone: the rule ID, a fixed path and the fingerprint are made from it. Mend's build files are never the path, because they differ between scans of one commit. | tracker amendment |
| T-4 | With `alerts` and `vulnBot.dependabot`, an ID that has an open Dependabot alert is left to Dependabot: no code scanning alert and no fix work. Dependabot security updates open its PR. Amends S-3 and S-4 for this tracker. **Replaced the same day by V-1 to V-5.** | user, 2026-12-30 |
| T-5 | A dismissed alert is a "won't fix": it stays in the upload, but is not fix work until someone reopens it. Amends U-4 for this tracker. | tracker amendment |
| T-6 | Attempts are kept in `attempts.json` on the branch `vuln-bot-state`, which only the publish job writes. `declined` and `not-fixed-after-merge` are not stored: the plan stage reads them from the state of the PR. | tracker amendment |
| T-7 | Bot PRs are the open PRs from `vuln-bot/` branches of the repository itself, and the PRs that `attempts.json` names. Their PR marker says which IDs they cover. | tracker amendment |
| T-8 | The retry label becomes a manual run with `ids` and `retry`. Amends U-19 and R-2 for this tracker. | tracker amendment |
| V-1 | When Dependabot has an open PR that fixes an ID, plain code applies that PR's change and vuln-bot's PR contains it. No agent is involved. The agent gets only the IDs that Dependabot did not fix. | user, 2026-12-30 |
| V-2 | A Dependabot PR is used only when Dependabot opened it from the repository itself, made and signed every commit in it, and does not touch `.github/`. The change must also leave no version in the ID's vulnerable ranges, checked in the manifest on the scanned commit. The PR's title and metadata are not trusted for this. | Dependabot amendment |
| V-3 | With `alerts`, an ID that a Dependabot PR fixes is fix work at any severity, because it costs no agent run. The threshold still decides what the agent gets. | Dependabot amendment |
| V-4 | When Dependabot could not make the update, its error goes into the agent's prompt, as data. If it cannot be read, the agent works without it. | Dependabot amendment |
| V-5 | With `alerts`, the Dependabot alert keeps tracking its ID: there is no code scanning alert for it, but it is fix work like any other ID. Replaces T-4. | user, 2026-12-30 |
| W-1 | `vulnBot.checks` lists commands of the repository that must pass on a change, such as a production build. Plain code runs them in the fix job, on every part of the change. It does not rely on the agent's word. | user, 2026-12-30 |
| W-2 | When a check fails on the agent's change, the agent gets the output and one more round in the same session. When a check fails again, all of the agent's changes are dropped, and its IDs are `not-fixed` with the check as the reason. What plain code changed is kept. | user, 2026-12-30 |
| W-3 | Plain code runs `go mod tidy` in each Go module the agent changed. Where a Dependabot alert gives the vulnerable versions, it also checks that none is left. | user, 2026-12-30 |
| W-4 | A check that also fails on the scanned commit is not used in that run, because the change is not to blame. The record says so. | check amendment |
| W-5 | When a check fails on Dependabot's changes, they are undone, and the agent gets their IDs with the output. When one fails on the image tags that plain code set, those are dropped and `not-fixed`. | check amendment |
| C-1 | When CI fails on a bot PR, the failed jobs' logs go back to the agent. `vulnBot.ci` lists the jobs that count, by workflow. All others are left out, above all the Mend jobs (an ID without a fix would send the agent to work for nothing) and flaky end-to-end tests. | user, 2026-12-30 |
| C-2 | A failure is not the change's when the same job fails in the last finished run on the default branch, or when it failed in a set-up or login step. | CI amendment |
| C-3 | The run uses the same fix and publish jobs, on the PR's head. The agent corrects an update or undoes it. The checks (W-1) then cover the whole PR. The correction is a second commit, never forced. | CI amendment |
| C-4 | One round per PR. A person's commit on the branch stops it, before the run and just before the push. A comment on the PR says what happened, also when nothing was pushed. A manual run with `retry` allows another round. | CI amendment |
| C-5 | An ID whose update was undone leaves the PR's title, body and marker, and is recorded as `not-fixed`. | CI amendment |
| C-6 | The findings come from the plan of the run that opened the PR, not from a new scan. That run must be one of this workflow on the default branch, because people can edit the PR's marker. | CI amendment |

## Risks & Mitigations

| Risk | Impact | Mitigation | Status |
| --- | --- | --- | --- |
| A bot PR's CI runs build files that bob wrote, with repository secrets, before anyone reviews them. bob reads text from the network (release notes, advisories), so a prompt injection could produce such a change. | Secrets used by `pull_request` workflows could be read. | A person reviews every PR before merge (U-3). Binary changes are refused, so every change can be read. People with write access already hold these secrets (R-4). | Accepted. Revisit if bot PRs are ever auto-merged, or if repositories with narrower secret access adopt vuln-bot. |
| bob holds the fix job's `GITHUB_TOKEN` (`contents: read`) and `BOB_API_KEY`. | bob could read the repository, which it already has checked out, or misuse its API key. | `BOB_API_KEY` is dedicated to vuln-bot, with a provider spending limit where offered. Known secret values are redacted from uploaded transcripts and records. | Accepted (R-1). |
| It is unknown whether bob stops on `session/cancel` while a command runs. | A stopped session could keep running. | The design does not depend on it. A stop sends cancel, waits 30 s, sends SIGTERM to bob's process group, waits 10 s, then sends SIGKILL. `session.json` records which step ended the session. | Mitigated. |
| The Mend CLI is downloaded unpinned, with no checksum, as the repository's existing workflow does. This departs from the brief's R9. | A CLI update could change the report format. | The reader fails closed: a report that does not parse is unusable and changes nothing. | Accepted (R-5). Pin when Mend offers versioned URLs. |
| The plan stage's token (`issues: write`) is in the same job as the Mend scan, which runs Gradle and the Mend CLI. | Code run by the scan could write issues in this one repository. | The token can write only issues, only in this repository, and only while the job runs. The App's key is not in this job. | Accepted. |
| vuln-bot relies on GitHub's issue-to-PR link (`closedByPullRequestsReferences` with closed PRs included) to find an issue's latest bot PR, including merged ones. | If GitHub omitted merged PRs, CUJ 3 would become a plain reopen with no `not-fixed-after-merge` record. | E2E step 4 checks the closed case. Check the merged case on the first merged bot PR. | To verify on the first merged PR. |
| One bob session per run covers all fixable IDs. | Once the threshold is lowered, one bad change fails CI for the whole PR. | At the launch threshold, the sample report has 2 IDs. | Revisit when the threshold is lowered (Future Improvements). |
| osv-scanner's JSON differs from what the image reader expects, or changes between versions. | Wrong or missing image findings. | osv-scanner is pinned (I-13). Fixtures come from real Mission Control reports (item 46). A report that does not parse makes the scan unusable, so nothing closes. | Mitigated. |
| A vulnerability with no CVSS score is `low`. | At the `high` threshold it gets no issue. | The run record counts unscored groups. | Accepted. Revisit if the count is large. |
| Third-party images are often released after the fix in the package. | Many image IDs stay issue-only for a while. | This is CUJ 2 for images. The status block says why, and a new release changes the fix text (I-11). | Accepted. |
| A tag can be moved after the scan-plan job scanned it. | The merged tag could differ from the scanned digest. | The PR body records the scanned digest. The next night's scan reopens the issue if the ID is still there (CUJ 3). | Accepted. |
| A chart bump changes images other than the scanned one (for example a gateway's nginx). | It could bring new IDs. | The next night's scan reports them as new issues. | Accepted. |
| One failed pull (registry outage, Docker Hub rate limit) makes the whole scan unusable. | A night with no issue changes and no fixes. | Registry logins in the `REPOSITORY` step. The run fails visibly, and the next night tries again (R-3). | Accepted. A partial scan would close issues wrongly (G-2). |
| The scan-plan job pulls images with the repository's registry credentials, and runs `helm template` on the checkout. | Code in the default branch could read those credentials. | It already runs Gradle and the Mend CLI with the Mend secrets. The default branch is reviewed code. | Accepted. |
| GitHub's processing of vuln-bot's SARIF is tested only against a fake. | Alerts could look wrong, or be matched differently between uploads. | The plan stage waits for GitHub's verdict on the upload and fails when it is rejected. The first `issues` run in a repository is checked by hand, twice (docs/installing.md). | To verify on the first upload. |
| Dependabot's PR pulls in a new release that is itself malicious. | Bot PRs run CI with repository secrets before a person reviews them. | The same holds for a version bob picks, and for any PR by a person. vuln-bot runs nothing from the change itself. | Accepted, as the first risk in this table. |
| The scan-plan job's token may not be allowed to read Dependabot's errors, which only GraphQL has. | The agent does not learn why Dependabot failed. | The run goes on without them, and the record says so (V-4). | Verified on a dry run, 2026-12-30. |
| One update in the agent's change breaks a check and the agent cannot find which. | All of its updates are dropped, also the good ones. | The second round tells it to undo the update that breaks the check and to report that ID. | Accepted. One session per library group (Alternative O) would remove it. |
| A watched CI job fails now and then without a cause in the change. | The PR's one round is used for nothing, or a good update is undone. | Only steady jobs are watched (C-1). Failures that the default branch has too, and those in set-up steps, are left out (C-2). The agent may answer that no update is to blame. | Accepted. |
| `workflow_run` runs with the repository's secrets, and its fix job checks out a PR's branch. | Code from a fork would run next to `BOB_API_KEY`. | Only PRs from this repository's `vuln-bot/` branches, opened by a bot, with commits by bots alone, are used. The job condition and the stage both check it. | Accepted. |
| A check fails now and then without a cause in the change. | The agent works on a failure that is not its own, or good updates are dropped. | Checks are builds, not test suites (docs/installing.md). A retry run tries the IDs again. | Accepted. |
| The branch `vuln-bot-state` is deleted, or an attempt could not be written to it. | Blocked IDs are tried again once. | A failed write fails the publish job. Open PRs are found without the branch (T-7). | Accepted. |

## Critical User Journeys (CUJs)

### CUJ 1: A new vulnerability with a fix

*   **Given**:
    *   The nightly schedule is on, with `VULN_BOT_MODE=full`.
    *   `analytics_fork` depends on guava 33.4.8-jre.
    *   Mend now reports CVE-2026-102554 (high) on it, with the suggested fix
        `com.google.guava:guava:33.7.2`.
    *   There is no bot issue or PR for it.
*   **When**: The nightly run starts.
*   **Then**:
    *   The run opens the issue
        `[vuln-bot] CVE-2026-102554 (high) in guava-33.4.8-jre.jar`. The issue
        lists the affected files and the `build.gradle` files that bring them in.
    *   bob changes the guava version, runs the build and tests that the
        repository's `AGENTS.md` names, and reports the result.
    *   Plain code pushes a `vuln-bot/…` branch and opens one PR. The PR body
        has a table (ID, severity, library, from, to, issue) and the line
        `Fixes #<issue>`.
    *   The PR's own Mend run and CI start.
    *   The job summary shows: CVE-2026-102554, issue opened, PR opened.

### CUJ 2: A vulnerability with no fix yet

*   **Given**: Mend reports CVE-2026-97873 on `bcprov-jdk18on-1.86.jar`, with an
    empty suggested fix. For this example, assume it is reported as high.
*   **When**: The nightly run starts, on this night and on the nights after.
*   **Then**:
    *   The first run opens the issue, and its status block says that no fix is
        available. bob is not started.
    *   Each later run leaves the issue open and starts no bob session.
    *   On the first night that Mend's suggestion is not empty, the run treats
        the ID as fixable and goes on as in CUJ 1.

### CUJ 3: A merged PR that did not remove the vulnerability

*   **Given**:
    *   Bot PR #41, with `Fixes #12`, was merged, and GitHub closed issue #12.
    *   The change missed a second place where the library version is set, so
        the vulnerable version still resolves.
*   **When**: The next nightly run scans `analytics_fork`.
*   **Then**:
    *   The run sees that #12 is closed, that its latest linked bot PR #41 is
        merged, and that the ID is still reported.
    *   It reopens #12 with a comment that links #41, and records the attempt
        as `not-fixed-after-merge`.
    *   bob tries again only when Mend's fix text changes, or when someone adds
        `vuln-bot/retry-update`.

### CUJ 4: A bot PR closed without merging

*   **Given**:
    *   A reviewer closes bot PR #41 without merging it.
    *   Its issues stay open, because Mend still reports them.
*   **When**: The next nightly run starts.
*   **Then**:
    *   The run sees that #41, the latest linked bot PR, is closed and not
        merged.
    *   It records `declined` on each of #41's issues once, and does not open
        the same PR again.
    *   A new attempt happens when Mend's fix text for an ID changes, or when
        someone adds `vuln-bot/retry-update` to the issue.
    *   The label stays on the issue until an attempt is recorded. Then the
        publish stage removes it (R-2).

### CUJ 5: The vulnerability goes away by other means

*   **Given**:
    *   Issue #15 is open for an ID.
    *   Then one of these happens:
        *   a developer upgrades the library in an unrelated PR;
        *   Mend stops reporting the ID, because a false positive was removed
            or the ID was added to Mend's bypass list.
*   **When**: The next nightly run has a usable scan without that ID.
*   **Then**:
    *   The run closes #15 with a comment saying the ID is no longer reported
        at that commit.
    *   If a bot PR for that ID is still open, the job summary lists it, so a
        person can close it.

### CUJ 6: The scan fails

*   **Given**: The Mend CLI fails to authenticate, or Gradle resolution fails.
    As a result, `mend-results.json` is missing, does not parse, or is an empty
    list.
*   **When**: The nightly run reaches the plan stage.
*   **Then**:
    *   The run changes no issue and opens no PR.
    *   It fails, with the reason in the job summary.
    *   The issues keep the state they had after the last usable scan.

### CUJ 7: Trying it out on the real repository

*   **Given**:
    *   vuln-bot's workflow has just been added to cassandra-sidecar.
    *   `VULN_BOT_MODE` is not set, so scheduled runs skip.
*   **When**: The maintainer runs the workflow by hand three times:
    *   in `dry-run` mode;
    *   in `issues` mode;
    *   in `full` mode, limited to one ID.
*   **Then**:
    *   `dry-run` writes the plan to the job summary and the run record, and
        changes nothing on GitHub. It still runs bob, so the patch can be
        inspected.
    *   `issues` opens and closes issues, but starts no bob session.
    *   `full` with one ID runs bob for that ID only, and opens at most one PR.
        The run record shows how bob's session ended.
    *   The maintainer then sets `VULN_BOT_MODE=full`, and the nightly runs
        start.

### CUJ 8: bob cannot fix it, or the patch is refused

*   **Given**: A fixable ID with no open bot PR.
*   **When**: The nightly run starts, and then one of these happens:
    *   bob reports `not-fixed`;
    *   bob's session reaches its time limit;
    *   the publish checks refuse the patch, for example because it contains a
        binary change.
*   **Then**:
    *   The publish stage records the outcome on the issue: `not-fixed`,
        `timed-out` or `refused`.
    *   It also adds a comment with bob's note, or the reason the patch was
        refused, and a link to the run.
    *   No PR is opened for that ID.
    *   The ID is tried again only when Mend's fix text changes, or when someone
        adds `vuln-bot/retry-update`.

### CUJ 9: A vulnerability in a shipped image, fixed by a patch release

*   **Given**:
    *   `riptano/mission-control` ships `docker.io/grafana/grafana:12.4.14`,
        pinned at `grafana.image.tag` in `charts/values.yaml`.
    *   osv-scanner reports CVE-2026-1001 (high) in a package of that image.
    *   The registry has `12.4.17`, `12.5.3` and `13.0.1`. Grafana released
        `12.4.17` after `13.0.0`.
*   **When**: The nightly run starts.
*   **Then**:
    *   The run opens the issue
        `[vuln-bot] IMAGE:GRAFANA:12.4.14 (high) in docker.io/grafana/grafana`,
        which lists CVE-2026-1001.
    *   It scans `12.4.17`, the newest patch release. The scan no longer
        reports CVE-2026-1001 and adds no new High or Critical ID, so `12.4.17`
        is the target. `12.5.3` is not scanned, and `13.0.1` is never a
        candidate.
    *   The fix stage sets the tag to `12.4.17` in `charts/values.yaml` with
        plain code. bob is not started.
    *   The PR body names the component, `12.4.14` → `12.4.17`, and the
        scanned digest, with `Fixes #<issue>`.

### CUJ 10: Only a major release clears it

*   **Given**: As in CUJ 9, but `12.4.17` and `12.5.3` still have
    CVE-2026-1001, and only `13.0.1` does not.
*   **When**: The nightly run starts, on this night and on the nights after.
*   **Then**:
    *   The issue's status says that no patch or minor release of grafana
        clears it, and names `13.0.1` as the newest major release. bob is not
        started and no PR is opened.
    *   On the first night that a new `12.4.x` or `12.5.x` release clears it,
        the fix text changes and the run goes on as in CUJ 9.
    *   A person who wants the major upgrade makes it by hand.

### CUJ 11: A minor release that needs the chart

*   **Given**: Loki is at chart `6.55.0` with its image pinned at `3.7.11`.
    No `3.7.x` release clears the ID, but chart `6.58.1` carries `3.8.2`,
    which does.
*   **When**: The nightly run starts.
*   **Then**:
    *   The target is chart `6.55.0` → `6.58.1`, image `3.7.11` → `3.8.2`,
        because Loki's `minor` level is `chart`.
    *   bob gets the target as fixed. It changes `Chart.yaml`, `Chart.lock`,
        the pin, and any values the new chart needs, and checks the result
        with `helm template`.
    *   If bob reports another `to`, publish refuses the ID (I-14).

## Technical Plan (Architecture)

### Shape of a run

vuln-bot is a workflow file copied into the target repository (D-3). It has
three jobs (D-1):

*   **The Mend scan.** These are plain workflow steps, copied from the
    repository's existing Mend workflow, and do not use pi (D-2).
*   **Every other stage.** These are a pi command, `/vuln-bot <stage>`, from
    vuln-bot's pi package. Each pi step goes through a composite action in the
    vuln-bot repository, pinned by commit SHA.

```text
                        target repository: .github/workflows/vuln-bot.yml
 schedule (nightly; skipped while VULN_BOT_MODE is unset) ─┐
 workflow_dispatch (mode, ids) ────────────────────────────┴─► concurrency group "vuln-bot"

 ┌──────────────── Job 1: scan-plan ──────────────────────────────────────────┐
 │ token: GITHUB_TOKEN (contents: read, issues: write, pull-requests: read)   │
 │ secrets: the repository's Mend secrets                                     │
 │ 1. checkout the run's ref, record SHA                                      │
 │ 2. Mend CLI, as the repository's Mend workflow runs it, exporting          │
 │    mend-results.json (no --update)                                         │
 │ 3. pi /vuln-bot plan                                                       │
 │      report ─► findings ─► bot issues with their linked PRs ─► planner     │
 │      ─► write issues (unless dry-run) ─► plan.json                         │
 │ outputs: sha, mode, ids, has-fix-work; artifacts: plan.json, run record    │
 └────────────────────────────────┬───────────────────────────────────────────┘
                                  │ plan.json
 ┌──────────────── Job 2: fix (only when has-fix-work) ───────────────────────┐
 │ token: GITHUB_TOKEN (contents: read)   secret: BOB_API_KEY                 │
 │ 1. checkout the scanned SHA (persist-credentials: false)                   │
 │ 2. repository-specific build set-up (toolchain, test prerequisites)        │
 │ 3. pi /vuln-bot fix                                                        │
 │      plan.json ─► prompt ─► one ACP session with bob                       │
 │      bob edits files, runs builds and tests, network allowed               │
 │      ─► session.json + result.json ─► plain code: git diff ─► patch        │
 │ artifacts: patch, session.json, result.json, transcript, run record        │
 └────────────────────────────────┬───────────────────────────────────────────┘
                                  │ fix artifacts (untrusted)
 ┌──────────────── Job 3: publish (after fix, unless the run was cancelled) ──┐
 │ token: App token (contents, pull-requests, issues: write), not in dry-run  │
 │ 1. checkout the scanned SHA (no build, no repository code runs)            │
 │ 2. pi /vuln-bot publish                                                    │
 │      map session end to outcomes ─► check result and patch ─► git apply    │
 │      ─► commit ─► push branch ─► open PR with "Fixes #N"                   │
 │      ─► record attempts on issues ─► remove retry labels the plan saw      │
 │ artifacts: run record; job summary                                         │
 └────────────────────────────────────────────────────────────────────────────┘
```

Each job writes its part of the run record and of the job summary.

### Which job holds what

*   **scan-plan** holds two things:
    *   the repository's Mend secrets, which the scan needs;
    *   its own `GITHUB_TOKEN`, with `issues: write` and `pull-requests: read`,
        which the plan stage needs.

    It holds no App key.
*   **fix** holds `BOB_API_KEY` and its own `GITHUB_TOKEN` with
    `contents: read`. The token is there so that `actions/checkout` works in a
    private repository (R-1).
    *   The checkout uses `persist-credentials: false`, because bob does not
        need git credentials.
    *   bob controls this VM, so the next job treats everything this job
        uploads as untrusted.
*   **publish** is the only job that holds the GitHub App's write token. The
    App's identity is needed for one reason: GitHub starts `pull_request`
    workflows for PRs that the App opens, but not for PRs that the job's own
    `GITHUB_TOKEN` opens (U-10).
    *   The job never builds or runs repository code. It only applies a text
        patch, commits, and calls the GitHub API.
    *   In `dry-run`, it creates no App token. It uses its own `GITHUB_TOKEN`
        with read permissions.

The publish job takes `mode`, `ids` and the scanned SHA from scan-plan's job
outputs, not from `plan.json`. That way the mode cannot be changed by anything
uploaded after the scan-plan job.

### Choosing the mode

| How the run started | Mode |
| --- | --- |
| `workflow_dispatch` | the `mode` input; otherwise `vars.VULN_BOT_MODE`; otherwise `dry-run` |
| `schedule`, with `VULN_BOT_MODE` set | `vars.VULN_BOT_MODE` |
| `schedule`, with `VULN_BOT_MODE` unset | the run is skipped (job-level `if:`) |

A manual run on a branch other than the default branch is always `dry-run`. The
workflow passes `on-default-branch`:

```text
github.event_name == 'schedule' || github.ref_name == github.event.repository.default_branch
```

A scheduled run always checks out the default branch. Issues track the default
branch only, so a scan of another branch must never open, reopen or close them.

| Mode | What happens |
| --- | --- |
| `dry-run` | Computes and prints the plan, and writes nothing to GitHub. The fix job still runs bob, so the patch can be inspected. The publish stage checks the patch but does not push. |
| `issues` | Writes issues. Starts no fix job. |
| `full` | Writes issues, runs the fix job, opens PRs, and records attempts. |

The optional `ids` input limits the run to the given IDs. Issues for other IDs
are left alone: not updated, not closed.

### Where pi sits

Five things run when a stage runs:

1.  **The action step** runs `node <action>/src/cli/main.ts launch <stage> …`
    from `${{ github.workspace }}`.
2.  **The launcher (`vuln-bot launch`)** turns every path option into an
    absolute path. It then starts pi, as a child process, from vuln-bot's own
    `node_modules`.
3.  **pi** runs headless, in print mode. It loads exactly one package, vuln-bot's
    `pi-vuln`, by path. It reads no user or runner configuration: it uses an
    empty private agent directory, no context files, no skills, no prompt
    templates, no themes and no session file. Without loading by path, a
    package already installed on the machine could register a `/vuln-bot`
    command of its own and be run in its place.
4.  **The `/vuln-bot` command** inside pi runs the stage's plain code.
5.  **bob**, in the fix stage only, is a separate process. The stage starts it
    and talks to it over ACP.

pi's `--offline` flag and `PI_OFFLINE=1` stop pi itself from using the network:
no package installs, no update or catalog checks. They do not limit the stage's
own calls to the GitHub API, or bob's network access.

The stage's configuration comes from two places:

*   **The action's agent directory** (`agent/` in the vuln-bot repository) is
    the default.
*   **An optional repository agent directory**, named by `VULN_BOT_AGENT_DIR`,
    is merged over it:
    *   `settings.json` keys under `vulnBot` are merged key by key;
    *   `acp.json` agents are merged by name.

`vulnBot.fixer` names the agent in `acp.json` that the fix stage starts. The
default is `bob`. Changing to another ACP agent is a settings change. v1
supports ACP agents only.

### Data contracts

The typebox schemas live in `src/core/schemas.ts`. Only the markers stored on
GitHub carry a version field (`v`). The files handed between jobs are written
and read by the same vuln-bot commit within one run, so they need none.

**Finding.** The internal form of one vulnerability:

| Field | Meaning | From the Mend report |
| --- | --- | --- |
| `id` | vulnerability ID, in upper case | `vulnerabilities[].name` |
| `severity` | `critical`, `high`, `medium` or `low` | the highest `vulnerabilities[].severity` across all nodes for the ID (lower case in the report) |
| `score` | number | the highest `score` |
| `url`, `description`, `published` | for the issue body | `url`, `description`, `publishDate` |
| `libraries[]` | `{ file, sha1, dependencyFiles[] }`, deduplicated by `file` and `sha1`. `dependencyFiles` goes into the fix prompt only, not into the issue (item 9) | node `name` (a file name with a version, for example `guava-33.4.8-jre.jar`), `sha1`, and `dependencyFile` made relative to the checkout |
| `fix` | `{ available, text, url }` | see below |

How `fix` is built:

*   **`available`** is true when any node for the ID has `topFix.type` equal to
    `UPGRADE_VERSION` and a non-empty `topFix.fixResolution`.
*   **`text`** is the comma-separated tokens of every such
    `topFix.fixResolution`, trimmed, deduplicated, sorted and joined with
    `", "`. Sorting makes the text the same however Mend orders the versions.
*   **`url`** is the first `topFix.url` in that sorted order.

`fixResolutionText` is not used.

**Scan result.** Either `{ usable: true, sha, reportDigest, findings }` or
`{ usable: false, reason }`.

**Issue marker.** The last line of the issue body:

```text
<!-- vuln-bot:issue {"v":1,"id":"CVE-2026-102554","lastAttempt":{"outcome":"declined","fixText":"…","pr":41,"run":"…"}} -->
```

*   **Encoding.** The JSON is encoded with `<`, `>` and `-` written as
    `<`, `>` and `-`, so text from Mend cannot end the comment
    early.
*   **Length.** The line is at most 4 KB.
*   **Reading.** A marker is read only from the body's last line. A body with
    more than one `vuln-bot:` marker line is treated as having no marker.
*   **Fallback.** If an issue with the `vuln-bot` label has no readable marker,
    the bot matches it by its title prefix, `[vuln-bot] <ID> `, and writes the
    marker back.

These parsing rules are copied from review-bot's `src/core/marker.ts`.

**Status block.** The issue body has a block that the bot owns, between
`<!-- vuln-bot:status -->` and `<!-- /vuln-bot:status -->`. It holds:

*   severity and score;
*   the affected libraries and the `build.gradle` files that bring them in;
*   Mend's fix text and link;
*   the bot status: no fix yet, PR #N open, last attempt and why, or waiting
    for a retry.

How it is written:

*   **First seen** is the issue's `created_at`. "Last seen" is not stored, so
    an unchanged finding leaves the body unchanged.
*   **Unchanged body.** The bot skips the update when the rendered body equals
    the current one.
*   **Text outside the block** is never changed.
*   **Comments** are written only when the state changes: opened, reopened,
    closed, PR opened, attempt failed. Each comment links the run.

**Issue title.** `[vuln-bot] <ID> (<severity>) in <first library file>`, with
` and <n> more` appended when there are several libraries. The title is
rewritten when the severity or the library list changes. The `[vuln-bot] <ID> `
prefix never changes.

**PR marker.** The last line of the PR body, with the same encoding and reading
rules:

```text
<!-- vuln-bot:pr {"v":1,"ids":["CVE-…"],"scanSha":"…","run":"…"} -->
```

**Branch name.** `vuln-bot/<h>-<run_id>`. `<h>` is the first 12 hex
characters of the sha256 of the fixed IDs, sorted and joined with `\n`.
`<run_id>` is `GITHUB_RUN_ID`. A re-run of the same workflow run keeps the same
`GITHUB_RUN_ID`, so it can finish a branch that the earlier attempt left. A new
night always gets a new branch, so it never overwrites the branch of a closed
PR.

**plan.json** (written by plan, read by fix and publish):

```text
{ run, mode, scanSha, fix: { ids[], findings[] }, issueNumbers: { <id>: n }, retryLabelSeen: [ids] }
```

**session.json** (written by plain code in the fix stage, not by bob):

```text
{ started, treeChanged, endedBy: "finished"|"cancelled"|"terminated"|"killed"|"error",
  errorKind?: "config"|"provider"|"agent", stopReason?, wallMs, toolCalls }
```

**result.json** (bob's final JSON block, parsed by plain code in the fix
stage):

```text
{ results: [{ id, status: "fixed"|"not-fixed", from, to, files[], note }] }
```

`note` is bob's reason, in one or two sentences.

### Reading issues and their PRs from GitHub

The plan stage reads the bot's issues with one paged GraphQL query:

*   **The issues.** `repository.issues(labels: ["vuln-bot"], states: [OPEN, CLOSED])`.
    GraphQL issue lists do not contain PRs.
*   **For each issue:** number, state, title, body, labels and `createdAt`.
*   **Each issue's linked PRs.**
    `closedByPullRequestsReferences(includeClosedPrs: true)`. These are the PRs
    that close the issue through `Fixes #N`, with number, state, merged flag,
    head branch name, `mergeable` and body.

Only linked PRs whose head branch starts with `vuln-bot/` count as bot PRs.
The issue's **latest bot PR** is the one with the highest number. Labels on
PRs are cosmetic: the bot never looks PRs up by label.

The bot does not use GitHub search, which lags behind writes and would let the
bot create duplicate issues.

### The planner

`plan(scan, issues, config) → { actions[], fix }` is a pure function in
`src/core/planner.ts`.
*   `config` holds the severity threshold, the mode and the optional ID list.
*   Every action carries a reason. The reasons go into the run record and the
    job summary.
*   Only findings at or above the threshold count. Below, "latest PR" means
    the issue's latest bot PR.

**Rules for each ID:**

| State | Action |
| --- | --- |
| Scan not usable | No actions. The run fails. |
| In scan, no bot issue | Open the issue. |
| In scan, issue closed, latest PR merged | Reopen with a comment linking the PR. Record `not-fixed-after-merge` for that PR, unless it is already recorded. |
| In scan, issue closed, any other case | Reopen. |
| In scan, issue open | Rewrite the status block and the title if they changed. |
| Not in scan, issue open | Close with "no longer reported at `<sha>`". If the latest PR is open, list it in the summary as obsolete. |
| In scan below the threshold, issue open | Close with "severity is now `<severity>`, below the threshold". |
| Latest PR closed without merge, and `lastAttempt` is `pr-opened` for that PR | Record `declined` for that PR. |
| Latest PR open, `mergeable` = `CONFLICTING` | List it in the summary as conflicting. |
| Latest PR open, `mergeable` = `UNKNOWN` | List its merge state as unknown. |

**Fix work.** An ID becomes fix work when all of these hold:

1.  it is in the scan, and `fix.available` is true;
2.  its issue exists, and its latest PR is not open;
3.  one of these is true:
    *   it has no recorded attempt;
    *   the recorded `fixText` differs from the current `fix.text`;
    *   the issue has the label `vuln-bot/retry-update`.

Records are only ever made about the latest PR, so a newer attempt is never
overwritten by an older one.

**The retry label (R-2).**
*   The plan stage lists the IDs whose issue had the label in
    `plan.json.retryLabelSeen`.
*   After recording an attempt, the publish stage removes the label from those
    issues only.
*   If no attempt is recorded, the label stays. This happens when publish does
    not run, or when the failure records nothing.

**When the plan stage fails (R-3).** If any GitHub write fails after the
client's retries, the plan stage records the failure and continues with the
other actions. It then exits 1, so the fix and publish jobs do not run. The
next night starts again from GitHub's state.

**How the fix stage's ending maps to an outcome.** The publish stage decides
the outcome for each requested ID from `session.json` first, and only then
checks `result.json`:

| How the fix stage ended | Outcome recorded for each requested ID |
| --- | --- |
| No fix artifact at all (for example, the job timeout killed the fix job) | `timed-out` |
| `started` is false, or `endedBy` is `error` with `errorKind` `config` | none: the ID is tried again the next night |
| `endedBy` is `error` (`provider` or `agent`), and `treeChanged` is false | none: the ID is tried again the next night |
| `endedBy` is `cancelled`, `terminated` or `killed`, or `error` with a changed tree | `timed-out` |
| `finished`, but no valid result after the one correction round | `not-fixed`, with the reason "no result" |
| `finished`, with a valid result | each ID's `status`; a requested ID with no entry gets `not-fixed` ("no status") |
| A valid result whose patch fails the publish checks | `refused`, with the check that failed |
| IDs with `status: "fixed"` whose patch passes and whose PR is opened | `pr-opened` |

The full set of attempt outcomes: `pr-opened`, `not-fixed`, `timed-out`,
`refused`, `declined` and `not-fixed-after-merge`. All of them except
`pr-opened` block further attempts until Mend's fix text changes or the retry
label is added (U-11).

### The fix stage

**One bob session per run** covers every fix-work ID (D-4). The prompt has
these parts, in order:

1.  **The task.** For each ID:
    *   ID and severity;
    *   the affected libraries with their versions;
    *   the `build.gradle` files that bring them in;
    *   Mend's fix text and link.

    The text that comes from Mend is placed in fenced blocks marked as data.
2.  **The policy.** Choose the smallest change that removes the vulnerability:
    *   the newest patch release on the current line that contains the fix;
    *   if there is none, the newest minor release;
    *   if there is none, a major release.

    Mend's fix text lists fixed versions and may mix release lines and package
    groups, so pick from the line the project already uses.
3.  **How to work.**
    *   Find and update every place the library's version is set, including
        constraints, `resolutionStrategy` blocks, build-script classpaths and
        properties.
    *   Keep the repository's existing comment style for vulnerability pins.
    *   Follow the repository's `AGENTS.md` for building and testing (U-17).
    *   Do not edit tests to make them pass.
    *   Do not change anything under `.github/`.
    *   Do not commit.
4.  **The Gradle paragraph** (`src/ecosystems/gradle.ts`): versions may be set
    in any of these places:
    *   `gradle.properties`;
    *   `build.gradle` constraints and `resolutionStrategy`;
    *   `buildscript` blocks;
    *   version catalogs.
5.  **The output format.** One fenced `json` block matching `result.json`,
    with one entry for each requested ID.

v1 supports Gradle only. A repository is Gradle when its root has
`settings.gradle`, `settings.gradle.kts`, `build.gradle` or `build.gradle.kts`.
The fix stage refuses to start bob otherwise, and records the error as `config`.

**The ACP runner** (`src/agent/acp/fix-step.ts`) is new code:

*   **Reused code.** It reuses review-bot's `connection.ts`, copied with a
    provenance note. Its process-group handling is copied from review-bot's
    `src/setup/installer.ts`.
*   **Starting bob.**
    *   bob starts with `detached: true`, so it leads its own process group.
    *   bob inherits the fix step's environment. `GRADLE_OPTS` gets
        `-Dorg.gradle.daemon=false` appended.
*   **The ACP session.**
    *   `initialize` sends `clientInfo` and
        `clientCapabilities: { fs: { readTextFile: false, writeTextFile: false }, terminal: false }`,
        so bob uses its own tools.
    *   `session/new` sends the checkout as `cwd` and `mcpServers: []`.
    *   `session/set_model` is sent only if the agent configuration names a
        model.
*   **Permission requests.** Every `session/request_permission` is answered
    with the first option of kind `allow_once`, otherwise `allow_always`. Each
    request is logged with its tool kind and title.
*   **Limits.**
    *   The session limit is the smaller of 45 minutes and the time left before
        the job's deadline.
    *   The deadline is the job's start time plus `timeout-minutes` minus 3
        minutes, passed in as `--deadline`.
    *   The idle limit is 20 minutes without any ACP message.
    *   There is one correction round when the result block is missing or
        invalid. A `validate` callback that `fix.ts` passes in decides whether
        it is.
    *   There is one more round when a check fails (W-2). The checks run inside
        the session limit, and their time does not count as idle.
*   **Stopping.** Stopping happens on any limit, and on an abort from pi's
    `session_shutdown`, in this order:
    1.  send `session/cancel`;
    2.  wait 30 seconds;
    3.  send SIGTERM to the process group;
    4.  wait 10 seconds;
    5.  send SIGKILL to the process group.
*   **Cleanup.** When the session ends, however it ended, the runner sends
    SIGKILL to the process group, then waits 2 seconds for processes that
    still hold its pipes. This stops Gradle JVMs from outliving the session.

**After the session,** plain code in the fix stage does four things:

1.  It writes `session.json`.
2.  It stages everything (`git add -A`, which skips files covered by
    `.gitignore`).
3.  It writes `git diff --cached <scanSha>`, without `--binary`. A binary
    change then appears as a line that `git apply` refuses, so the publish
    checks refuse the patch.
4.  It redacts known secret values from the ACP transcript and the record:
    the values of `BOB_API_KEY`, of any variable whose name contains `TOKEN`,
    and of `ACTIONS_*` variables.

Everything vuln-bot puts on disk goes under `${{ runner.temp }}`, never in the
checkout: `plan.json`, the fix directory and the records. A repository's own
set-up steps must also keep their files out of the checkout, or covered by
`.gitignore`. Otherwise those files end up in the patch.

### The publish stage

The publish stage first maps the fix stage's ending to outcomes, using the
table above. For the IDs that are left, it checks, in this order:

1.  `result.json` matches its schema.
2.  The IDs reported `fixed` are a subset of the requested IDs.
3.  If any ID is `fixed`, the patch is not empty.
4.  The patch is under 1 MB.
5.  It has no gitlink (mode 160000) entries.
6.  It touches nothing under `.github/`. Paths are read with
    `git apply --numstat -z`, which covers both sides of a rename.
7.  `git apply --check` succeeds on a fresh checkout of `scanSha`.

If a check fails, every requested ID gets `refused`, with the check that
failed. Otherwise, in `full` mode, the stage:

1.  **Re-reads** the issues and their linked PRs. If an open bot PR already
    names the same fixed IDs, it adopts that PR and stops.
2.  **Commits** the patch with the subject `<commitPrefix> Fix <ID>, <ID>`:
    *   `commitPrefix` comes from `vulnBot.commitPrefix`, default
        `chore(deps):`;
    *   author and committer are `<app-slug>[bot]` with the e-mail
        `<user-id>+<app-slug>[bot]@users.noreply.github.com`;
    *   the slug is an output of `create-github-app-token`, and the user ID
        comes from `GET /users/<app-slug>[bot]`;
    *   git runs with `-c commit.gpgsign=false -c core.hooksPath=/dev/null`.
3.  **Pushes** `vuln-bot/<h>-<run_id>` over HTTPS, using the checkout's stored
    App token. If the branch already exists without an open PR, which happens
    when an earlier attempt of the same run crashed, the push is a force push.
    If the push is rejected, for example because the branch requires signed
    commits or a branch named `vuln-bot` already exists, every requested ID
    gets `refused` with the reason, and the publish job fails: a person has to
    remove the cause and add the retry label. `refused` keeps the next runs
    from starting bob again for those IDs meanwhile.
4.  **Opens the PR** against the default branch. The PR body has:
    *   a table of ID, severity, library, from, to and issue, where every cell
        goes through `tableCell()`;
    *   bob's note for each ID, made inert. Inert means that mentions, HTML and
        links do not render or notify anyone, and that `#<digits>` gets a
        zero-width space after the `#`, so bob's text cannot close or
        reference issues;
    *   one `Fixes #N` line for each `fixed` ID, taking the issue numbers from
        `plan.json`;
    *   the PR marker as the last line.

    Then it adds the labels `vuln-bot`, `dependencies` and `security`, and
    requests the reviewers in `vulnBot.reviewers`, if any. With none set, no
    reviewer is requested.
5.  **Records the attempt** on every requested ID's issue, after re-reading the
    issue body just before writing it:
    *   `pr-opened` with the PR number;
    *   or `not-fixed` or `timed-out`, with bob's note.
6.  **Removes** `vuln-bot/retry-update` from the issues in `retryLabelSeen`.

In `dry-run`, the stage runs the checks and renders the PR body into the job
summary. It writes nothing to GitHub, not even the outcomes.

### Run record and summary

Each job writes `runs/<GITHUB_RUN_ID>-<GITHUB_RUN_ATTEMPT>/<job>.json` under
`runner.temp` and uploads it. The fix job also uploads the patch,
`session.json`, `result.json` and the redacted transcript. The record holds:

*   the vuln-bot, pi and bob versions;
*   the scanned SHA, the report's sha256 and the number of project trees;
*   the findings, the plan and its reasons, and the actions taken with their
    results;
*   bob's prompt and the permission log;
*   `session.json`, which includes the wall time and the number of tool calls.

Fix artifacts are kept for 7 days. Records are kept for 30 days.

The job summary is a table with the columns ID, severity, issue, action,
outcome and reason. It also lists conflicting and obsolete bot PRs.

### Ecosystems and finding sources

G-8 is enforced by `src/imports.test.ts`:

*   `src/core/planner.ts` and `src/stages/publish.ts` import nothing from
    `src/sources/` or `src/ecosystems/`;
*   `src/core/` imports nothing from pi, GitHub or Node's process APIs.

v1 has one source (`src/sources/mend.ts`) and one ecosystem
(`src/ecosystems/gradle.ts`). To add Go, add a `go.ts` with its detection rule
and prompt paragraph. To add a new input (PSIRT, advisories), add a reader that
returns a Scan result. Neither change touches the planner or the publisher.

### Dependabot alerts (amendment, S-3 and S-4)

`Repo.listDependabotAlerts` reads the open alerts with the scan-plan job's
`GITHUB_TOKEN`, which needs `vulnerability-alerts: read`.
`src/sources/dependabot.ts` turns them into findings and merges them with
Mend's, before the image findings are added:

*   **ID:** the alert's CVE, or its GHSA ID when it has none.
*   **Severity and score:** the highest of the two sources.
*   **Libraries:** one that both name is listed once, with the build files of
    both.
*   **Fix text:** the tokens of both sources, so a new fixed version in either
    retries a blocked ID (U-11).
*   **`fix.available`:** Mend has a fix, or every alert of the ID has a patched
    version. S-4 overrides both.

This does not reopen Alternative B: Mend stays the compliance list, and
vuln-bot, not Dependabot, makes the change.

### Code scanning alerts as the tracker (amendment, T-1 to T-8)

With `vulnBot.tracker` set to `alerts`, the Security tab replaces issues. The
scan, the fix stage and the publish checks do not change.

**Why.** The first dry run in `riptano/mission-control` would have opened 23
issues, 17 of them with no fix vuln-bot can make, and that repository puts
every new issue on a project board. Five of the 23 already had a Dependabot
alert. `riptano/cassandra-sidecar` has no Advanced Security, so issues stay.

**Who tracks what:**

| Finding | Tracked by | PR from |
| --- | --- | --- |
| An ID with an open Dependabot alert (V-5) | That alert | vuln-bot, with Dependabot's change where there is one (V-1) |
| Any other ID that Mend reports | One code scanning alert | vuln-bot |
| A shipped image version (I-3) | One code scanning alert | vuln-bot |

GitHub's link from a Dependabot alert to its PR is made only by Dependabot
itself: the API can read it, but not set it. So the alert links Dependabot's
own PR, not vuln-bot's. The alert closes when the fixed version is on the
default branch, whoever put it there. When its alert is gone and Mend still
reports the ID, the ID gets a code scanning alert in the next run.

**The plan stage** (`src/core/alert-planner.ts`, `src/stages/plan-alerts.ts`):

1.  Reads `attempts.json`, the bot PRs (T-7) and the dismissed alerts.
2.  Plans. An ID is fix work when it has a fix, its alert is not dismissed, no
    open bot PR covers it, and its last attempt does not block it (U-11).
3.  Writes the SARIF file next to the run record, in every mode.
4.  Unless the mode is `dry-run`, uploads it for the default branch, and waits
    up to a minute for GitHub to process it. A rejected upload fails the run.
5.  Reads the alert numbers, for the links in the PR body.

**The last attempt** of an ID is the newer of two:

*   its entry in `attempts.json`;
*   its latest bot PR, when that is closed: `not-fixed-after-merge` when it was
    merged, else `declined`. The fix text is the one recorded for that PR. If
    none was recorded, the ID waits for a retry run.

**The SARIF file** (`src/core/sarif.ts`) is one run of the tool `vuln-bot` in
the category `vuln-bot`:

*   one rule and one result per ID, with the ID as the rule ID;
*   the path is `dependencies` for libraries and the image repository for
    images, and `primaryLocationLineHash` is a digest of the ID (T-3);
*   `security-severity` is the score, moved into the range GitHub gives the
    finding's severity, so that GitHub shows the severity the threshold used;
*   the rule's help is the status block of an issue, with a link to the open
    PR and the last attempt. It is written again every night.

**The publish stage** opens the PR as before, but its table links the alerts
and it has no `Fixes #N` lines. An alert closes when the next nightly upload
no longer has its ID, so a merge alone closes nothing. The attempts of a run
are written to `attempts.json` in one commit through GitHub's API.

**Tokens.** The scan-plan job needs `security-events: write` in place of
`issues: write`. The publish job's token needs nothing new.

### Dependabot makes the change first (amendment, V-1 to V-5)

**Why.** T-4 left every ID with a Dependabot alert to Dependabot. That fails in
two ways:

*   GitHub gives workflows started by Dependabot only the repository's
    *Dependabot secrets*, never its Actions secrets, also when a person runs
    them again. A CI job that needs an Actions secret fails there. A second
    copy of every secret would fix that, but it is more to maintain.
*   Dependabot makes no PR when another package pins the vulnerable one to a
    release line without a fix. Nobody then works on that ID.

A PR from vuln-bot runs CI with the Actions secrets. Dependabot stays useful as
the deterministic first pass that Alternative S wanted from Renovate, for the
IDs it reports.

**The plan stage** (`src/stages/dependabot-updates.ts`), with
`vulnBot.dependabot`:

1.  Reads the open PRs that pass V-2, and the packages their commit messages
    name. The messages only find candidates: a PR can update a second release
    line of the package that its message does not mention.
2.  For each ID, merges its candidates into a temporary index of the scanned
    commit, never into the working tree. It then reads every resolved version
    of the package from the manifest. The ID is taken when none is left in the
    alerts' vulnerable ranges.
3.  After planning, merges the changes of all taken IDs into one patch in
    `plan.json`. When two conflict, the later ID goes to the agent, or waits
    for a later run when it is below the threshold.
4.  Reads Dependabot's errors for the IDs that are left (V-4).

Merges are three-way: two Dependabot PRs often carry the same unrelated
clean-up of a lockfile, which a plain `git apply` refuses the second time.

**What it can check:** `package-lock.json` and `npm-shrinkwrap.json` (lockfile
version 2 or later), and `go.mod` without a `replace` for the module. An ID in
any other manifest goes to the agent, and so does one for which Mend names a
library that Dependabot does not.

**The fix stage** applies the patch before anything else and starts the agent
only for the rest. When the agent has finished, it checks the versions again,
because a package manager may undo a change. **The publish stage** treats these
IDs as it treats image tags that plain code set (I-14): they count even when
the agent's session failed, and the version must be the one the plan checked.

Dependabot's own PRs stay open, with a red CI, until vuln-bot's PR is merged.
Dependabot then closes them, because the update is no longer needed.

### vuln-bot checks the agent's work (amendment, W-1 to W-5)

**Why.** The prompt told the agent to build and test its change, and to answer
`fixed` only when both pass. It reported a major-version override as fixed
after running some unit tests, and said in its note that it had not built the
project. The production build failed in the PR's CI: a dependent package
imports files that the new major version no longer has. More text in the prompt
does not make an agent follow it, and running a build needs no judgment.

**The checks** (`src/stages/checks.ts`) are in the repository's
`settings.json`. Each has a name, a bash command, the directory it runs in, and
the paths that make it run when they change. A check must install what it
needs, because the installed packages may be those of another tree.

**When they run:**

1.  After Dependabot's changes, then after the image tags (W-5).
2.  Each time the agent answers with at least one `fixed` ID: first
    `go mod tidy` (W-3), then the checks, then the vulnerable versions.

What a check changes in the working tree is undone, so a build cannot add files
to the patch. The commands do not get the job's secrets.

**A failure** is tried once more on the scanned commit (W-4), and goes to the
agent only when it passes there. The agent gets the end of the output, and is
told to fix the cause or to undo that update and report its ID.

**What this is not.** The checks are for quality, not security: the agent
controls the machine they run on. The publish job still treats everything from
the fix job as untrusted, and CI on the PR has the last word.

### CI failures go back to the agent (amendment, C-1 to C-6)

**Why.** The checks (W-1) are builds. The full test suites run only in the PR's
CI, after the agent's session is over. Until now a person had to read a
failure there, and correct the PR or drop an update by hand.

**What starts it.** The workflow also runs on `workflow_run`, each time a
watched workflow finishes on a `vuln-bot/` branch. The job `ci-plan` then looks
at the PR (`src/stages/plan-ci.ts`):

1.  Is it vuln-bot's, open, and untouched (C-4)?
2.  Are all watched jobs done? If not, it stops: the next workflow that
    finishes starts it again. Jobs that are not watched may still be running.
3.  Did a watched job fail, and is the change to blame (C-2)?
4.  It writes `plan.json` with the findings of the run that opened the PR
    (C-6), and with the failed step's log per job, up to the last error that
    GitHub marks. Long logs are shortened to the first error lines and the end.

`ci-plan` can only read. It takes the place of `scan-plan` in the run: there is
no scan, and no issue or alert changes.

**The fix job** checks out the PR's head. Plain code has nothing to do. The
agent gets the logs as data, the tasks, and what was reported when the PR was
opened. For each failure it corrects the change, or undoes that update and
reports `not-fixed`. If no update is to blame, it changes nothing and says so.

**The publish job** (`src/stages/correct.ts`) takes the PR's number, IDs and
commit from `ci-plan`'s outputs, not from a file, and reads the PR again. The
checks on the result and the patch are the same as for a new PR.

| What the fix job left | What happens |
| --- | --- |
| A correction, every update kept | It is pushed; the PR's text stays |
| A correction, some updates undone | It is pushed; title, body and marker lose those IDs (C-5) |
| No patch, a refused patch, or a failed session | Nothing is pushed |
| Every update undone | Nothing is pushed: the comment says the PR can be closed |

In each case one comment on the PR says so, and its marker line stops another
round. When someone has pushed in the meantime, nothing is written.

### Image findings (amendment, I-1 to I-14)

#### What the prototype changed

The first version was written after scanning the 19 public images of Mission
Control's 28 with osv-scanner 2.8.1 and crane 0.22.1. Where the rest of this
amendment differs from this section, this section holds.

*   **One issue per image version, not per CVE (I-3, I-10).** The 19 images
    have 297 different High and Critical IDs, and one image can have over 200.
    An issue per ID would open hundreds, and an ID in several images could
    be fixed only when every one of them had a release without it. A
    repository can change an image's version, so that is what an issue tracks:
    `[vuln-bot] IMAGE:GRAFANA:12.4.14 (high) in docker.io/grafana/grafana`.
    When the tag changes, the old issue closes. If the new version still has
    IDs at the threshold, it gets an issue of its own.
*   **A target need not clear everything (I-7).** Grafana 12.4.18 clears 3 of
    the 29 IDs in 12.4.14. Requiring all of them would mean no updates at all.
*   **No merge by ID (I-1).** The two sources' IDs cannot overlap, so
    `src/sources/merge.ts` (item 51) was not needed, and `Finding` has an
    `image` instead of `images[]`.
*   **Plain edits survive a failed bob session (I-14).** The patch and the
    result then hold the tag edits alone.
*   **bob's image work is checked** in the fix stage: the chart version and the
    declared pins must be the target's, or the ID is `not-fixed`.
*   **The report's shape.** Severity is `groups[].max_severity`, a score as
    text, empty for an unscored group. Distribution advisories have IDs such
    as `ALPINE-CVE-2026-1` with no plain CVE alias, so the CVE is read from
    the ID. Exit codes 1 and 128 are as assumed.
*   **Three images are scanned at a time,** not one.
*   **Not built yet:** chart repositories at `oci://`.
*   **Seen on the real charts:** the default tag rule does not parse nginx's
    `1.31-alpine3.24-slim`, so that component needs a `tagPattern`. Grafana's
    and Loki's chart repositories had no newer chart on the current chart
    major with a newer patch or minor image, so `"minor": "chart"` finds
    nothing for them today.

#### Scope

This amendment adds a second finding source: the container images a
repository ships. The first target is `riptano/mission-control`, which ships
a Hauler bundle of about thirty images next to its own Go code.

**Why Mend does not cover this.** Mend scans the repository's build files.
What Mission Control ships is decided elsewhere:

*   **The image list** is built from the rendered `charts/` chart, including
    every subchart, plus the `image_config.yaml` ConfigMap and
    `scripts/airgap/additional-images.txt` (see
    `scripts/hauler_airgap_package.sh`).
*   **Tags are often overridden.** `charts/values.yaml` pins some subchart
    images, so `Chart.yaml` alone does not say what ships (I-2).
*   **A package fix is not a change the repository can make.** osv-scanner
    reports, for example, openssl 3.0.13 in `docker.io/grafana/grafana:12.4.14`,
    fixed in openssl 3.0.14. The repository cannot change openssl. It can only
    change the image tag or the subchart version, so something has to find the
    tag that no longer has the vulnerability (I-4).

#### Shape of a run with images

Only the scan-plan job and the fix stage change. The planner and the publish
stage stay as they are, apart from the two publish rules below.

```text
 ┌──────────────── Job 1: scan-plan ──────────────────────────────────────────┐
 │ 1. checkout, record SHA                                                    │
 │ 2. Mend CLI (unchanged)                                                    │
 │ 3. REPOSITORY: registry logins; write images.txt from the checkout         │
 │ 4. pi /vuln-bot plan --report mend-results.json --images images.txt        │
 │      images.txt ─► pull + osv-scanner per image ─► components              │
 │      ─► candidate tags or chart versions ─► pull + osv-scanner per         │
 │         candidate ─► targets                                               │
 │      Mend report + image findings ─► merge by ID ─► one scan result        │
 │      ─► planner (unchanged) ─► issues ─► plan.json (with targets)          │
 └────────────────────────────────┬───────────────────────────────────────────┘
 ┌──────────────── Job 2: fix ────▼───────────────────────────────────────────┐
 │ pi /vuln-bot fix: plain-code tag edits ─► bob for the rest, if any         │
 │      ─► one patch, one result.json                                         │
 └────────────────────────────────┬───────────────────────────────────────────┘
 ┌──────────────── Job 3: publish ▼───────────────────────────────────────────┐
 │ unchanged, plus: outcomes without a bob session; a target check            │
 └────────────────────────────────────────────────────────────────────────────┘
```

#### The image list

*   **The repository writes it.** A `REPOSITORY` step in the scan-plan job
    writes `images.txt`, one image reference per line, from the default
    branch's checkout. For Mission Control this is the image-listing half of
    `hauler_airgap_package.sh`, run on `charts/` after
    `helm dependency build`, instead of on the published chart.
*   **Usable** when the file exists, is not empty, and every line parses as an
    image reference with a tag. Otherwise the whole scan is unusable (I-1).
*   **Images the repository builds itself** (for Mission Control: the
    operator, UI, dex and cqlsh images, tagged with the commit) are listed in
    `vulnBot.images.skip` and are not scanned (I-12). Mend covers their code
    dependencies.
*   **A failed pull or scan** of any listed image makes the scan unusable.
    A partial image scan would close the issues of the images it missed (G-2).

#### Scanning

*   **Tools.** The action installs osv-scanner and crane, each pinned by version
    and sha256 (I-13).
*   **Pulling.** osv-scanner's `scan image` shells out to `docker pull` when the
    image is not local. vuln-bot instead pulls each image with
    `crane pull` into a tarball under `runner.temp`, records its digest, and
    scans it with `osv-scanner scan image --archive --format json`. crane reads
    the registry logins that the `REPOSITORY` step made.
*   **Exit codes.** 0 (no vulnerabilities) and 1 (vulnerabilities found) are
    normal. 128 (no packages found, for example a `scratch` image) is normal
    with no findings. Any other exit code makes the scan unusable. Item 46
    confirms these codes.
*   **Order and cost.** Images are scanned one at a time, and each tarball is
    deleted after its scan. The scan-plan job's `timeout-minutes` goes from 30
    to 60.

#### Reading osv-scanner's report (`src/sources/osv.ts`)

One report per image. Each vulnerability group in the report becomes one
image finding:

*   **ID.** The group's `CVE-` ID or alias, in upper case. With several CVE
    aliases, the first in sort order, and the others are listed in the issue.
    With none, the first of the group's IDs in sort order (for example a
    `GHSA-` or `GO-` ID). This keeps one issue per vulnerability when Mend and
    osv-scanner both report it (I-3).
*   **Severity.** From the group's highest CVSS score: 9.0 or more is
    `critical`, 7.0 or more `high`, 4.0 or more `medium`, otherwise `low`. A
    group with no score is `low`. The run record counts unscored groups, so
    they are not lost silently.
*   **What is affected.** `{ image, digest, package, version, ecosystem }` for
    each affected package. OSV's fixed package versions are shown in the issue
    for information. They never make an ID fix work (I-4).

`Finding` gets an optional `images[]` field for this. `libraries[]` stays
Mend's.

#### Components

A component is a group of image repositories whose version is changed in one
way. Components are declared in the repository's agent directory, under
`vulnBot.images` in `settings.json` (I-8). For Mission Control:

```json
{
  "vulnBot": {
    "images": {
      "skip": ["icr.io/cpopen/ibm-ds-mission-control/mission-control", "…"],
      "components": {
        "grafana": {
          "images": ["docker.io/grafana/grafana"],
          "tags": [{ "file": "charts/values.yaml", "path": "grafana.image.tag" }],
          "chart": { "file": "charts/Chart.yaml", "dependency": "grafana" },
          "patch": "tag",
          "minor": "chart"
        },
        "loki-canary": {
          "images": ["docker.io/grafana/loki-canary"],
          "chart": { "file": "charts/Chart.yaml", "dependency": "loki" },
          "patch": "chart",
          "minor": "chart"
        },
        "vector": {
          "images": ["timberio/vector"],
          "tags": [
            { "file": "charts/values.yaml", "path": "aggregator.image.tag" },
            { "file": "charts/values.yaml", "path": "agent.image.tag" }
          ],
          "patch": "tag",
          "minor": "tag"
        },
        "hcd": {
          "images": ["icr.io/ds-mission-control-private/hcd"],
          "tags": [{ "file": "scripts/airgap/additional-images.txt" }],
          "patch": "tag",
          "minor": "none",
          "edit": "agent"
        },
        "medusa": {
          "images": ["icr.io/cpopen/ibm-ds-mission-control/medusa"],
          "patch": "none",
          "minor": "none",
          "note": "Set in k8ssandra-operator: charts/k8ssandra-operator/values.yaml"
        }
      }
    }
  }
}
```

*   **`images`**: image repositories, without a tag. A listed image belongs to
    the component whose repository equals its own.
*   **`tags`**: where the tag is pinned. A location is either a YAML file with a
    dotted `path`, or a text file whose lines are whole image references (as
    `additional-images.txt` is).
*   **`chart`**: the dependency in `Chart.yaml` whose `appVersion` sets the
    image tag. The chart repository is read from that dependency's
    `repository`.
*   **`patch` and `minor`**: how a release of that level is made: `tag`,
    `chart` or `none`. This is how the three cases differ:
    *   **Tag pinned on an older chart** (Grafana, Mimir, Loki). Their charts
        are not released for every patch release, but usually are for minor
        releases. So `patch` is `tag` and `minor` is `chart`.
    *   **A forked chart** that does not follow upstream (Vector, from
        `k8ssandra/helm-charts`). Only a tag pin follows upstream, so both
        levels are `tag`. The pins are added once, by hand, before the
        component is declared.
    *   **Set in another repository** (Medusa and Reaper, in
        k8ssandra-operator). Both levels are `none`, and `note` says where the
        fix goes.
*   **`edit`**: `plain` (the default) or `agent`. See "Who makes the change".
*   **`tagPattern`**: optional, for a tag scheme that the default rule below
    does not parse.

**An image with no component** still gets its issues (G-1). Its status says
that no component is declared, and its IDs are never fix work.

**Several tags of one repository** are separate release lines. For example,
`cass-management-api` ships `4.0.20-ubi`, `4.1.11-ubi` and `5.0.8-ubi`, and
each is resolved on its own line.

#### Choosing a target (I-5, I-6, I-7)

Plain code chooses the version, not bob (I-4). bob is not needed for it: the
question "which tag no longer has this vulnerability" is answered by scanning
the tags.

**Release lines.** A tag parses as `<prefix><major>.<minor>.<patch><variant>`,
where `prefix` is empty or `v`, and `variant` is the rest, for example `-ubi`
or `-distroless-libc`. A candidate must have the current tag's prefix and
variant exactly. This one rule drops:

*   prereleases (`12.5.0-beta1`, `3.7.0-rc.2`), because their rest differs;
*   floating tags (`1.0-ubi`, `latest`) and commit tags, because they do not
    parse;
*   other variants (`0.61.0-debian` for a `-distroless-libc` image).

**Order.** Candidates are ordered by version number within the line. The
release date is never used. Grafana 12.4.17 can be published after 13.0.0, and
that does not make it newer or older than anything on another line.

**Tiers.**

1.  **Patch:** the highest tag with the same major and minor and a higher
    patch.
2.  **Minor:** the highest tag with the same major and a higher minor, if the
    component's `minor` is not `none`.
3.  **Major:** never. The issue status names the newest major release only as
    information.

**For a `chart` level**, the candidates come from the chart repository instead
(`index.yaml` for an HTTP repository, the tag list for an `oci://` one):

*   only chart versions with the same chart major as the current one, and none
    with a prerelease part;
*   the image tag is the chart version's `appVersion`, with the current
    prefix and variant added;
*   the tier is decided by that image tag, as above. For the chosen tag, the
    highest chart version that carries it is used.

**The check.** Each tier's candidate is pulled and scanned like a listed image.

*   It may clear an ID only if the scan no longer reports that ID.
*   It is refused if it brings any ID at or above the threshold that the
    current image does not have. The status block says so, for example
    "12.4.17 clears CVE-A but adds CVE-B".
*   Of the patch and minor candidates, the one that clears the most of the
    line's IDs is the target, with ties going to patch. The minor candidate is
    scanned only when the patch candidate does not clear every ID.
*   This is at most two candidate scans per release line per run.

**Worked example.** The current tag is `12.4.14`. The registry has `12.4.15`,
`12.4.17`, `12.5.0-beta1`, `12.5.3`, `13.0.0` and `13.0.1`.

*   The patch candidate is `12.4.17`. If its scan clears the IDs, it is the
    target.
*   If not, the minor candidate is `12.5.3`.
*   `12.5.0-beta1`, `13.0.0` and `13.0.1` are never candidates.

**A target** is
`{ component, image, from, to, level, via, chartFrom?, chartTo?, digest, clears[] }`.
It goes into the finding, into `plan.json`, and into the issue's status block.

#### Mend and image findings in one scan (I-1, I-10, I-11)

`src/sources/merge.ts` merges the Mend findings and the image findings by ID
into one `ScanResult`, before the planner sees it.

*   **Usable** only if both the Mend report and the image scan are usable. If
    either is unusable, the planner gets an unusable scan and the run fails, as
    before.
*   **Severity and score** are the highest of the two sources.
*   **`fix.available`** is true when both of these hold:
    *   the ID has no Mend libraries, or Mend has a fix for them;
    *   the ID is in no image, or every image that carries it has a target
        that clears it.

    A `Fixes #N` line must mean that the ID is gone (G-4), so an ID that only
    some images can shed stays issue-only (I-10).
*   **`fix.text`** is Mend's fix text, then ` | `, then the targets as
    `<component> <to>`, sorted and joined with `", "`. A new release that
    gives a new target changes the fix text, so a blocked ID is tried again
    with no label (U-11, unchanged).

The planner reads only `fix.available` and `fix.text`, so it does not change.

#### Who makes the change (I-9)

The fix stage first applies the targets it can apply itself, then starts bob
for the rest. If nothing is left for bob, bob is not started.

**Plain code** applies a target when its level is `tag` and the component's
`edit` is `plain`:

*   **In a YAML file,** only the text of the scalar at `path` is replaced, at
    its source position, so comments and layout stay as they are.
*   **In a text file,** the line equal to `<image>:<from>` becomes
    `<image>:<to>`.
*   **If the path is missing, or the line is not there exactly once,** the
    target goes to bob instead.
*   Plain code writes the result entry for that ID itself:
    `status: "fixed"`, `from`, `to`, the files it changed, and a note naming
    the scanned digest.

**bob** gets the rest:

*   targets whose level is `chart`: the `Chart.yaml` version, `Chart.lock`
    through `helm dependency update`, any tag pin moved to the same tag, and
    any values change the new chart version needs;
*   targets of components whose `edit` is `agent`. For HCD, the tag also
    appears in CI, tests, fixtures and the UI's version list;
*   Mend findings, as before.

The prompt gives bob each image target as fixed: "set it to exactly `<to>`;
do not choose another version". The policy section applies to Mend findings
only. An ID with both a Mend part and an image part is `fixed` only if both
parts are.

**Ecosystems.** The fix stage now detects a list of ecosystems, not just
Gradle, and adds each one's paragraph to the prompt. Helm is detected by a
`Chart.yaml` in the repository and Go by `go.mod` at the root. A repository
that matches none is still refused, as before.

#### What publish adds (I-14)

*   **No bob session.** When the fix stage started no bob session because
    plain code applied everything, `session.json` has `agent: false`. The
    outcomes then come straight from `result.json`, and the session-ending
    table does not apply.
*   **Target check (check 8).** For each ID reported `fixed` that has an image
    target, `to` in `result.json` must equal the target's `to`. If not, the
    ID is `refused`.
*   **The PR body** shows, for each image target, the component, the image,
    `from` and `to`, the chart versions if any, and the scanned digest.

**Checking a PR.** The PR's own CI runs as before. No image scan runs on the
PR. The target was already scanned by digest in the scan-plan job, and a tag
moved after that is caught by the next night's scan (CUJ 3).

#### Issues

*   **Title:** `[vuln-bot] <ID> (<severity>) in <first affected item>`, where an
    image item reads `openssl 3.0.13 in docker.io/grafana/grafana:12.4.14`.
*   **Status block:** for each image, the affected packages, OSV's fixed
    package versions, and either the target or why there is none:
    *   no patch or minor release clears it, with the newest major release
        named;
    *   a candidate adds a new ID;
    *   the component's level is `none`, with its `note`;
    *   no component is declared.

## Alternatives Considered

### Approach

#### Alternative A: Mend's own remediation products, or Renovate hosted by Mend

*   **Pros**: They could open issues and PRs for simple version changes, with
    no code of our own.
*   **Cons**:
    *   Whether the company has a licence is unknown.
    *   They offer no path to the planned PSIRT and advisory work.
*   **Reason for Rejection**: vuln-bot is the base of a larger security bot.
    PSIRT cases and advisories will feed the same issue and PR code, and no
    Mend product covers that.

#### Alternative B: Dependabot or Renovate security updates

*   **Pros**: Existing, maintained tools. Dependabot is already configured in
    cassandra-sidecar.
*   **Cons**: Both read GitHub's advisory database or OSV, not Mend, so their
    list of vulnerabilities differs from the compliance list.
*   **Reason for Rejection**: Compliance is measured against Mend. Dependabot
    stays for GitHub Actions updates only (U-8). Amended by V-1: where
    Dependabot has made a change, vuln-bot uses it.

#### Alternative C: Plain code chooses the versions, and the agent handles only hard cases

*   **Pros**: Deterministic, with no model cost for one-property edits. Four of
    the six changes in `88e88afa` were one-property edits.
*   **Cons**: Mend's fix text mixes release lines and Maven groups (jackson
    2.18.12 through 3.2.4 in one string). Turning it into the right version
    needs version parsing, registry lookups and build-file editing for every
    ecosystem.
*   **Reason for Rejection**: Picking the version from that text is the judgment
    task the agent is used for (U-5). G-4 tracks how often its choices work.

#### Alternative D: A list of file paths bob is allowed to change

*   **Pros**: It limits what build code a bot PR can introduce before a person
    reviews it.
*   **Cons**: The list has to name nearly the whole build of every repository,
    and it is wrong for any repository with an unusual layout.
*   **Reason for Rejection**: Every PR is reviewed by a person (U-3). Only
    `.github/`, gitlinks and binary changes are refused, because those cannot
    be reviewed as text. The remaining risk is listed under Risks &
    Mitigations.

#### Alternative E: `Refs #N` instead of `Fixes #N`, so only the scan closes issues

*   **Pros**: There is one closer, the scan, so an issue never closes while
    Mend still reports its ID.
*   **Cons**: Reviewers no longer see which issues a PR targets. GitHub no
    longer links the PR to the issue, and vuln-bot uses that link to find an
    issue's PRs. Issues stay open until the next nightly scan after a merge.
*   **Reason for Rejection**: `Fixes #N` shows reviewers which issues the PR
    targets, and gives the bot its PR link. A wrong close costs one reopen the
    next night (U-4).

#### Alternative F: Close and regenerate a conflicting bot PR, or merge the default branch into it automatically

*   **Pros**: Bot PRs never sit in a conflicted state.
*   **Cons**: Closing loses the review history. Merging automatically needs bob
    to resolve conflicts and push again, which is a second fix path.
*   **Reason for Rejection**: At the launch threshold, the sample report has 2
    IDs, so few bot PRs are open at once. A person merges the default branch in,
    by hand or with Bob desktop (U-9). The job summary lists conflicting bot
    PRs.

#### Alternative G: Read the artifact of the repository's existing Mend workflow

*   **Pros**: There is no second scan, and the Mend set-up stays in one
    workflow.
*   **Cons**: The existing workflow has no schedule, and its steps run only on
    push and PR. Reading another workflow's artifact needs `workflow_run`
    plumbing.
*   **Reason for Rejection**: vuln-bot's own workflow runs the same Mend steps
    in the same repository with the same secrets (U-14). It controls when the
    scan runs, and it gets the report directly.

#### Alternative H: A plain Node program with no pi at all

*   **Pros**: Less to install. One ACP session does not need a harness.
*   **Cons**: The later PSIRT and advisory work will need pi's model
    configuration and packages, as review-bot does.
*   **Reason for Rejection**: pi is the controller from the first version
    (U-20), for consistency with review-bot and for the later work.

#### Alternative S: Renovate makes the version changes, a second Mend scan checks them, and bob takes what is left

*   **Pros**:
    *   A deterministic tool does the common case. Work a deterministic tool
        can do should not go to the agent, whatever the cost difference. bob
        runs only for what Renovate cannot fix, or when Renovate's change
        breaks the build.
    *   No code of ours chooses versions. Renovate tries the update, and the
        second Mend scan decides whether it worked. This answers the objection
        to Alternative C: Mend's fix text never has to be parsed.
    *   The issues, `plan.json` and the `Fixes #N` lines do not change. The
        publish stage sees only a patch and `result.json`. Plain code writes
        the `result.json` entries for the IDs the second scan no longer
        reports.
    *   Renovate also supports Go modules, so the same step serves the Go
        repositories.
*   **How it would run**:
    1.  Renovate, pinned by hash, limited to the libraries of the fix-work IDs,
        patch updates first. Renovate changes only versions that are already
        declared. For a transitive library with no pin, the target is its
        parent in Mend's tree: guava comes in through `vertx-core`.
    2.  The build and the unit tests.
    3.  A second Mend scan.
    4.  bob gets the IDs the second scan still reports, and any failed build.
        It starts from Renovate's changes and the build log, so a breaking API
        change is its to fix.
*   **Changes the design would need**:
    *   Renovate cannot change a local checkout. Its `local` platform supports
        only `dryRun=extract` and `dryRun=lookup`, and creates no branches.
        There are two ways around this:
        *   Renovate pushes a branch with a token that can write contents.
            G-5 and R-1 keep write tokens in the publish job to contain bob. A
            deterministic tool pinned by hash can hold one, as long as the step
            that holds it runs no repository code. Renovate's lockfile and
            wrapper updates run `gradlew`, so they are turned off in that step.
        *   Renovate writes its report (`reportType=file`), and plain code makes
            the edit at the position the report gives. Whether the report
            carries positions on the `local` platform is unchecked, and the
            format is marked experimental.
    *   The build, the tests and the second scan run with a read-only token, as
        the fix job does now. They run repository code and dependency versions
        that were just downloaded.
    *   The second scan needs the Mend secrets in the fix job. They go in the
        Mend step's environment only, never in bob's step. This revises U-10.
*   **Cons**:
    *   Every fix run pays for Renovate, a build, the tests and a second scan
        before bob starts. When Renovate cannot fix an ID, the run takes longer
        than it does now.
    *   Bumping a parent to fix a transitive library is a larger change than
        pinning the library, which the smallest-change policy prefers. Both
        High and Critical findings in the sample report are transitive.
    *   A second fix path to test.
*   **Reason for Deferral**: Not rejected. It is to be investigated after
    launch, starting with Renovate in lookup mode on cassandra-sidecar: does it
    find where guava and jackson-databind are set, and does its report give
    positions plain code can edit?

#### Alternative T: Take the image list from `Chart.yaml` and the subcharts' defaults

*   **Description**: Read the chart dependencies and their default image tags,
    with no list from the repository.
*   **Pros**: No `REPOSITORY` step for the list.
*   **Cons**: Values override tags, and `additional-images.txt` and the
    `image_config.yaml` ConfigMap add images the charts do not name. The
    result would not be what ships.
*   **Reason for Rejection**: I-2.

#### Alternative U: Choose the newest release by date

*   **Description**: Take the most recently published stable tag, excluding
    prereleases.
*   **Pros**: Simple, and needs no tag parsing.
*   **Cons**: Projects that maintain several lines publish older lines later.
    Grafana 12.4.17 can come after 13.0.0, so "newest by date" may jump a
    major, or step back to an older line, depending on the night. 13.0.0 can
    also carry IDs of its own.
*   **Reason for Rejection**: I-5. Order by version number within the line,
    and let the candidate's scan decide.

#### Alternative V: bob chooses image versions from OSV's fixed package versions

*   **Description**: Give bob the vulnerable package and its fixed version,
    and let it find an image tag that contains it, as it does for Mend's fix
    text.
*   **Pros**: One path for all findings.
*   **Cons**: A package version does not name an image tag. To find one, bob
    would have to list tags and scan them, which plain code can do the same
    way every night, at no model cost. `fix.available` would also mean only
    "a package fix exists", so bob would be started for IDs that no image
    release fixes yet.
*   **Reason for Rejection**: I-4. Plain code does what a tool can do.

#### Alternative W: Renovate finds the candidate tags and chart versions

*   **Description**: Run Renovate in lookup mode with its Docker and Helm
    managers, and take its proposed updates as candidates.
*   **Pros**: Renovate already keeps Docker tag variants apart (`-ubi`), and
    finds tags in `values.yaml` when `repository` and `tag` sit side by side.
*   **Cons**: Renovate cannot tell whether a candidate clears an ID, so the
    candidate scans are still needed. The per-component choice between a tag
    pin and a chart bump is still needed as well. It adds a second tool with
    its own configuration for the part that is simplest to write.
*   **Reason for Deferral**: Revisit together with Alternative S.

#### Alternative X: Fix an ID in some images only, with `Refs #N`

*   **Description**: When only some images that carry an ID have a target,
    change those, and link the issue with `Refs #N` instead of `Fixes #N`.
*   **Pros**: Gets the available fixes in sooner.
*   **Cons**: A second kind of link, a partial state on the issue, and a PR
    whose merge does not close anything.
*   **Reason for Rejection**: I-10 for now. Revisit if IDs that are only
    partly fixable turn out to be common.

#### Alternative Y: Make every finding a Dependabot alert

*   **Pros**: One list, and GitHub links the PRs to the alerts.
*   **Cons**: The API can list, dismiss and assign Dependabot alerts, but not
    create them or set their PR.
*   **Reason for Rejection**: Not possible (V-5 uses the Dependabot alert
    where there is one).

#### Alternative Z: Keep attempts in the alert, or in one state issue

*   **Pros**: No extra branch.
*   **Cons**: An alert has no field vuln-bot can write apart from its own
    upload, and only the publish job knows how an attempt ended. A state issue
    can be edited or closed by anyone who triages issues.
*   **Reason for Rejection**: The publish job already holds `contents: write`,
    and a commit per run keeps the history (T-6).

### Design choices

#### Alternative I: Four jobs (scan → plan → fix → publish)

*   **Pros**: The Mend scan would never share a VM with the token that writes
    issues.
*   **Cons**: One more artifact hand-off, about a minute more start-up, and one
    more place a run can fail.
*   **Reason for Rejection**: The only credential the scan shares a job with is
    `issues: write` on one repository, and only while the job runs. The App's
    key is held only by the publish job. Three jobs are enough to separate the
    credentials that matter (D-1).

#### Alternative J: The fix job gets the code as a tarball, so bob holds no token at all

*   **Pros**: bob would hold no GitHub token of any kind.
*   **Cons**: One more artifact, and one more step in scan-plan that must run
    before the Mend scan. The fix job's token can only read a repository that
    bob already has checked out.
*   **Reason for Rejection**: It adds steps without protecting anything bob
    does not already have (R-1).

#### Alternative K: Two jobs, with bob in a Docker container instead of a job of its own

*   **Pros**: Fewer jobs. The image can carry the JDK and Gradle.
*   **Cons**: Needs an image per ecosystem, and cannot use the repository's own
    toolchain set-up steps.
*   **Reason for Rejection**: A separate job uses the runner's toolchain set-up
    and the repository's own set-up steps directly (D-1).

#### Alternative L: pi in every job including the Mend scan, or pi only in the fix job

*   **Pros (pi everywhere)**: One entry point for everything.
*   **Pros (pi only in fix)**: The jobs that hold write tokens load no pi
    packages.
*   **Cons**: Putting the scan in pi would wrap the Mend CLI without adding any
    function. Plain command-line programs for plan and publish would split the
    entry points.
*   **Reason for Rejection**: The scan is plain workflow steps, and the plan,
    fix and publish stages are pi commands (D-2). Later model steps in planning,
    such as PSIRT triage, then already have a place to go.

#### Alternative M: Reuse review-bot's `acp-step.ts` unchanged

*   **Pros**: Less new code.
*   **Cons**: It is built for a reviewer that only reads:
    *   it refuses writes and commands;
    *   it links a read-only workspace;
    *   its prompt text forbids writing;
    *   it imports review-bot's pi extension internals.
*   **Reason for Rejection**: vuln-bot copies review-bot's `connection.ts`,
    `github-client.ts`, `markdown.ts` and `marker.ts`, each with a provenance
    note. It writes a small runner that grants every permission request and
    logs it.

#### Alternative N: A reusable workflow called from a short caller in each repository

*   **Pros**: Updates are made in one place.
*   **Cons**:
    *   Each repository's build set-up must fit the workflow's inputs.
    *   A private vuln-bot repository needs the organization's
        workflow-sharing setting.
    *   The caller caps the permissions.
*   **Reason for Rejection**: Each repository sees its jobs and permissions,
    and sets up its own toolchain and test prerequisites for bob in the fix job
    (D-3).

#### Alternative O: One bob session per library group instead of one per run

*   **Pros**: A bad change fails only its own group. Each session has a smaller
    context.
*   **Cons**: More wall time, and more code: a commit or a revert after each
    group.
*   **Reason for Rejection**: At the launch threshold the sample report has 2
    IDs (D-4). Revisit this when the threshold is lowered and runs carry many
    IDs.

#### Alternative P: Find bot PRs by label, or keep PR lists and attempt counters in the issue marker

*   **Pros**: These do not depend on GitHub's issue-to-PR link.
*   **Cons**:
    *   The REST pulls endpoint cannot filter by label, and adding a label is
        a separate call that can fail.
    *   Lists and counters turn the issue marker into a store of state.
*   **Reason for Rejection**: Each issue's linked PRs are available directly
    from GitHub (`closedByPullRequestsReferences`). Only the latest bot PR
    matters, so nothing beyond `lastAttempt` needs storing.

#### Alternative Q: GitHub search to find bot issues, or a database for state

*   **Pros**: Search is one call. A database gives queries and history.
*   **Cons**: Search results lag behind writes, so the bot would create
    duplicate issues. A database is one more thing to run and secure.
*   **Reason for Rejection**: Listing issues by label through GraphQL reflects
    writes immediately, and needs no other service.

#### Alternative R: Close an issue only after two clean scans, or require a minimum number of project trees

*   **Pros**: A scan that partly failed (one Gradle project not resolving)
    would not close issues.
*   **Cons**:
    *   Both add state, or a threshold to tune.
    *   A minimum tree count changes what "usable" means (U-12).
*   **Reason for Rejection**: A wrong close costs one close and one reopen, the
    same cost U-4 accepts. The record logs the tree count, so a partial scan can
    be seen.

--------------------------------------------------------------------------------

## Non-Functional Requirements

### Security

| Job | Holds |
| --- | --- |
| scan-plan | the repository's Mend secrets; `GITHUB_TOKEN` with `contents: read`, `issues: write`, `pull-requests: read` |
| fix | `BOB_API_KEY`; `GITHUB_TOKEN` with `contents: read` |
| publish | the App token (`contents`, `pull-requests`, `issues` write), except in `dry-run`; `GITHUB_TOKEN` with read permissions |

*   **The App never gets the `workflows` permission.** `src/workflow.test.ts`
    checks the job permissions and that every `uses:` is pinned.
*   **Text from Mend or bob is inert wherever it appears on GitHub.** That
    covers issue bodies, comments, the PR body and table cells. It is rendered
    with review-bot's `markdown.ts` helpers and a `tableCell()` helper, so that
    mentions, HTML, links and `#N` references stay as text.
*   **Markers are read only from their fixed position.** A marker inside bob's
    or Mend's text is never read.
*   **Accepted risks** are listed under Risks & Mitigations.

### Run time and cost

*   bob reports no cost, so cost is bounded by time:
    *   at most 45 minutes per session;
    *   60 minutes for the fix job;
    *   one session per run, and only when there is fix work.
*   Scheduled runs do nothing until `VULN_BOT_MODE` is set.
*   The run record logs wall time and the number of tool calls, as stand-ins
    for cost.
*   GitHub API use per run is low:
    *   **plan stage:** one paged GraphQL query plus one write per changed
        issue;
    *   **publish stage:** under 20 calls.

    At the current scale (2 IDs at the launch threshold in the sample) this
    stays far below the App installation limit of 5,000 requests per hour.

### Rollout and rollback

*   **Rollout:**
    1.  Add the workflow, leaving `VULN_BOT_MODE` unset, so scheduled runs skip.
    2.  Dispatch the workflow by hand in this order:
        1.  `dry-run`;
        2.  `issues`;
        3.  `full`, limited to one ID.
    3.  Once E2E steps 1-5 in the Verification Plan pass, set
        `VULN_BOT_MODE=full`.
    4.  After a week of nightly runs without errors, remove the Gradle entry
        from `dependabot.yml`.
*   **Rollback:**
    *   Unset `VULN_BOT_MODE`, or set it to `dry-run`, or disable the workflow.
    *   Open issues and PRs stay as they are.
    *   To remove the bot, delete the workflow file and the `vuln-bot` labels.
        Nothing else is stored.

--------------------------------------------------------------------------------

## Additional Resources

*   `concepts_brief.md` in this repository: the brainstorm brief, with
    decisions U-1 to U-21.
*   The review reports in this repository:
    *   `consolidated_review_report.md`;
    *   `goldfish_review_report.md`.
*   The review-bot repository. Its design is in `docs/plan/README.md`. These
    files are reused:
    *   `src/agent/acp/connection.ts`;
    *   `src/agent/acp/fake-agent.ts`;
    *   `src/agent/acp/outputs.ts` (the approach only);
    *   `src/setup/installer.ts` (process-group handling);
    *   `src/platform/github-client.ts`;
    *   `src/platform/github-fake.ts`;
    *   `src/core/markdown.ts`;
    *   `src/core/markdown-testing.ts`;
    *   `src/core/marker.ts`;
    *   `src/core/git-env.ts`;
    *   `src/cli/launch.ts`;
    *   `src/cli/command-args.ts`;
    *   `src/cli/ci.ts` (`writeOutputs`);
    *   `src/ci/workflow.test.ts`;
    *   `pi-review/command/index.ts`;
    *   `workflows/review-bot.yml`;
    *   `local/bob-pilot/agent-dir/acp.json`.
*   The cassandra-sidecar repository:
    *   `.github/workflows/mend-vuln-scan.yaml`;
    *   `.github/workflows/ci.yml`;
    *   `.github/dependabot.yml`;
    *   `AGENTS.md`;
    *   commit `88e88afa`.
*   The mission-control repository, for the image amendment:
    *   `scripts/hauler_airgap_package.sh` (how the shipped image list is
        built);
    *   `scripts/airgap/additional-images.txt` and
        `scripts/airgap/helm-overrides.yaml`;
    *   `charts/Chart.yaml` and `charts/values.yaml`;
    *   `docs/qa/dependencies-releases/README.md` (where each component's
        version is changed).
*   osv-scanner 2.7.1: `scan image` pulls through `docker pull` unless
    `--archive` is given.
*   The sample Mend report (2026-10-23, taken before `88e88afa`) is not
    committed. A trimmed copy becomes the fixture `src/sources/fixtures/mend-small.json`.

## Future Improvements

*   **Lower the severity threshold to Medium.** This brings in the asm
    alignment case, and makes one bob session per library group (Alternative O)
    worth revisiting.
*   **Renovate before bob** (Alternative S). Renovate makes the version
    changes, the build, the tests and a second Mend scan check them, and bob
    gets only what is left. The first step is running Renovate in lookup mode
    on cassandra-sidecar.
*   **Go repositories,** then more Gradle repositories.
*   **More inputs:** PSIRT cases and security advisories, as new finding
    sources.
*   **Pin the Mend CLI** by version and checksum, once Mend publishes
    versioned URLs.
*   **Signed commits,** created through the GitHub API, for branches that
    require them.
*   **A comment on each bot PR** saying which IDs the PR's own Mend run no
    longer reports. This would be a plain-code `workflow_run` consumer.
*   **Closing obsolete bot PRs** whose IDs all went away by other means.
*   **Release branches.**
*   **Base images of the images a repository builds itself** (I-12), as their
    own component, once it is known where each base image is set.
*   **Partial image fixes** with `Refs #N` (Alternative X).
*   **An osv-scanner check on bot PRs** that rescans the images whose tags the
    PR changes, as the PR's own Mend run does for libraries.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

The conventions are copied from review-bot's `AGENTS.md`:

*   TypeScript run directly by Node 22.19 or later, using type stripping, with
    no build step.
*   Only erasable syntax, and `.ts` in relative imports.
*   Dependencies pinned exactly, and installed with `npm ci --ignore-scripts`.
*   typebox schemas.
*   `node:test`, with no network and no real model in tests.

Files copied from review-bot start with a comment naming the source file and
the review-bot commit (`7fcb9d0`). A fix to the original in review-bot is
copied over by hand.

### Phases

Each phase ends with `npm run typecheck` and `npm test` passing.

| Phase | Items | Result |
| --- | --- | --- |
| 1. Core | 1-14 | Schemas, the Mend reader, markers, rendering and the planner, with their tests |
| 2. GitHub and plan | 15-22 | The GitHub client, repository operations, configuration, records and the plan stage |
| 3. Fix | 23-30 | The ACP runner, prompt, result parsing, patch helpers and the fix stage |
| 4. Publish and pi | 31-38 | The publish stage, the launcher, the pi command and the default agent directory |
| 5. Delivery | 39-45 | The action, the reference workflow, the docs, and installation in cassandra-sidecar |
| 6. Images | 46-64 | The image amendment: captured reports, the osv reader, release lines, candidate scans, the merge, plain-code edits, and installation in mission-control |

### Target Files to Create/Modify

#### Repository `vuln-bot`: Phase 1

##### 1. `package.json` (Create)

*   **Type / Scope**: Package manifest.
*   **Proposed Changes**:
    *   `"type": "module"`, `engines.node` `>=22.19.0`, and
        `bin.vuln-bot = src/cli/main.ts`.
    *   Scripts:
        *   `typecheck`: `tsc -p tsconfig.json`;
        *   `test`: `node --test "src/**/*.test.ts" "pi-vuln/**/*.test.ts"`.
    *   Dependencies, pinned exactly:
        *   `@earendil-works/pi-coding-agent` 1.5.2;
        *   `@earendil-works/pi-ai` 1.5.2;
        *   `typebox` 1.3.27;
        *   `@ibm/bob` 2.2.0.
    *   Dev dependencies:
        *   `typescript` 7.0.2;
        *   `@types/node` 22.20.5;
        *   `yaml` 2.9.0, which `workflow.test.ts` uses.
    *   bob is a dependency of vuln-bot, so the action installs it from this
        lockfile. Target repositories do not pin a bob version.

##### 2. `package-lock.json` (Create)

*   **Type / Scope**: Lockfile, generated by `npm install`.
*   **Proposed Changes**: Pins every transitive version, including bob's
    ripgrep packages (`@vscode/ripgrep` 1.18.0). Installed only with
    `--ignore-scripts`.

##### 3. `tsconfig.json` (Create)

*   **Type / Scope**: Type-check configuration.
*   **Proposed Changes**: A copy of review-bot's, with `include` set to `src`
    and `pi-vuln`.

##### 4. `.gitignore` (Create)

*   **Type / Scope**: Git ignore rules.
*   **Proposed Changes**: Ignores `node_modules/`, `runs/`, `review_context/`
    and `*.local.*`.

##### 5. `AGENTS.md` (Create)

*   **Type / Scope**: Conventions for contributors and agents.
*   **Proposed Changes**:
    *   The conventions above, and a pointer to `docs/designs/vuln-bot.md`.
    *   Two rules:
        *   everything the fix job uploads is untrusted;
        *   only the publish job holds the App token.
    *   "Never write an API key or token to a file, log or fixture."

##### 6. `src/core/schemas.ts` (Create)

*   **Type / Scope**: Data contracts (typebox).
*   **Proposed Changes**:
    *   **Schemas:**
        *   `Finding`, `Library`, `Fix`;
        *   `ScanResult`;
        *   `IssueMarker`, with `lastAttempt: { outcome, fixText, pr?, run, at }`;
        *   `PrMarker`;
        *   `Plan` (`plan.json`);
        *   `Session` (`session.json`);
        *   `FixResult` (`result.json`).
    *   **Unions:** `AttemptOutcome` (the six outcomes), `Mode`, `Severity`.
    *   **Helpers:**
        *   `atLeast(severity, threshold)`;
        *   `canonicalId(id)`, which returns the ID trimmed and in upper case.
    *   Only `IssueMarker` and `PrMarker` carry `v: 1`.

##### 7. `src/core/markers.ts` (Create)

*   **Type / Scope**: Marker encoding and parsing.
*   **Proposed Changes**: Parsing rules copied from review-bot's
    `src/core/marker.ts`.
    *   **Encoding:** `encodeIssueMarker` and `encodePrMarker` produce one line
        of escaped JSON, with `<`, `>` and `-` written as `<`, `>`
        and `-`, at most 4 KB.
    *   **Decoding:** `decodeIssueMarker` and `decodePrMarker` read only the
        body's last non-empty line. They return `undefined` in any of these
        cases:
        *   the line is not a marker;
        *   the body has more than one `vuln-bot:` marker line;
        *   the JSON or the schema fails.
    *   **Neutralising:** `neutralizeMarkers(text)` breaks any `<!-- vuln-bot:`
        that appears inside untrusted text.
    *   **Status block:** `replaceStatusBlock(body, block)` replaces the status
        block, or adds it before the marker line if it is missing.
    *   **Branch name:** `branchName(ids, runId)` returns
        `vuln-bot/<sha256(sorted canonical ids joined by \n)[0..12]>-<runId>`.
    *   **Titles:**
        *   `issueTitle(finding)` returns
            `[vuln-bot] <id> (<severity>) in <first file>[ and <n> more]`;
        *   `titleId(title)` reads the ID back from the title prefix.

##### 8. `src/core/markdown.ts` and `src/core/markdown-testing.ts` (Create, copied)

*   **Type / Scope**: Helpers for inert Markdown, and the test helper for them.
*   **Proposed Changes**:
    *   Copied from review-bot: `safeText`, `safeLine`, `safeSummary`,
        `codeSpan`, and their dependencies. `markdown-testing.ts` provides
        `liveText`.
    *   **Added:**
        *   `breakIssueRefs(s)`, which puts a zero-width space after `#` when
            digits follow;
        *   `tableCell(s)`, which applies `safeLine`, then writes `|` as
            `&#124;` both inside and outside code spans.
    *   The marker guard covers `vuln-bot:` instead of `review-bot:`.

##### 9. `src/core/render.ts` (Create)

*   **Type / Scope**: Pure Markdown rendering.
*   **Proposed Changes**:
    *   **Issue body:** `issueBody(finding, marker, status)` renders the text,
        the status block, and the marker as the last line.
    *   **Status block:** severity, Mend link, fix, vuln-bot's status, and a
        table of the library files. It leaves out the dependency files: Mend
        attributes a library to a different set of build files from one scan
        of the same commit to the next, and any difference in the block
        rewrites the issue.
    *   **Comments:** `stateComment(kind, details, runUrl)` covers each state
        change and each outcome.
    *   **PR body:** `prBody(results, findings, issueNumbers, marker)` renders:
        *   the table, with every cell through `tableCell`;
        *   bob's notes, through `safeText`, `breakIssueRefs` and
            `neutralizeMarkers`;
        *   the `Fixes #N` lines;
        *   the marker.
    *   **Job summary:** `jobSummary(rows)` renders cells through `tableCell`
        and the whole through `safeSummary`.

##### 10. `src/core/planner.ts` (Create)

*   **Type / Scope**: Pure planner.
*   **Proposed Changes**:
    *   **Signature:** `plan({ scan, issues, config }) → { actions, fix, retryLabelSeen }`.
    *   **Input types:**
        *   `BotIssue` is `{ number, state, title, body, labels, createdAt, marker, latestPr? }`;
        *   `BotPr` is `{ number, state, merged, mergeable, headRef }`.
    *   **`config`** is `{ severity, mode, onlyIds? }`.
    *   **Actions** form a tagged union, each with a `reason`:
        *   `open-issue`, `reopen-issue`, `update-issue`, `close-issue`;
        *   `record-attempt` (`id`, `outcome`, `pr?`);
        *   `note-pr` (`conflicting`, `merge-state-unknown` or `obsolete`);
        *   `ensure-labels`.
    *   **Rules:** it applies the rules table and the fix-work rules from the
        Technical Plan.
    *   **`onlyIds`:** it limits every action and the fix work to those IDs.
    *   **Modes:** in `issues` mode, `fix` is empty. In `dry-run`, `fix` is
        kept; the stages skip the writes.

##### 11. `src/sources/mend.ts` (Create)

*   **Type / Scope**: Mend report reader.
*   **Proposed Changes**:
    *   **Signature:** `readMend(path, checkoutRoot, sha) → ScanResult`.
    *   **Not usable** when:
        *   the file is missing;
        *   the file does not parse;
        *   its top level is not a non-empty array.
    *   **Walk:** it walks `children` recursively, and merges every
        `vulnerabilities[]` entry by `canonicalId(name)`. The merge rules
        (highest severity and score, sorted fix text) are given in "Data
        contracts".
    *   **Paths:** `dependencyFile` is made relative by cutting everything up
        to and including the checkout root. Paths outside the root are kept as
        they are.
    *   **Fields used:** it reads `vulnerabilities[].severity`, not
        `vulnerabilityScoring[].severity`.
    *   **Record:** it also returns the number of project trees.

##### 12. `src/ecosystems/gradle.ts` (Create)

*   **Type / Scope**: The Gradle ecosystem.
*   **Proposed Changes**: Exports two things:
    *   `isGradle(root)`, which checks for `settings.gradle`,
        `settings.gradle.kts`, `build.gradle` or `build.gradle.kts`;
    *   `gradleParagraph`, the prompt paragraph from the Technical Plan.

##### 13. `src/sources/fixtures/` (Create)

*   **Type / Scope**: Test fixtures.
*   **Proposed Changes**:
    *   **`mend-small.json`**, cut from the sample report, holding:
        *   guava (CVE-2026-102554, high);
        *   jackson-databind (CVE-2026-110879, critical, with the mixed fix
            text);
        *   asm 5.0.3 (CVE-2026-110257, medium);
        *   bcprov (CVE-2026-97873, medium, with an empty fix).
    *   **`mend-synthetic.json`**, holding:
        *   a High ID with an empty fix;
        *   a High ID whose `topFix.type` is `REPLACE_PACKAGE`;
        *   one ID on two library versions whose `topFix` values list the same
            versions in different orders and severities.
    *   **`mend-empty.json`**, which is `[]`.
    *   **`mend-not-json.txt`**.

##### 14. Phase 1 tests (Create)

*   **Type / Scope**: Unit tests.
*   **Proposed Changes**:

    | Test file | What it covers |
    | --- | --- |
    | `src/sources/mend.test.ts` | Merging an ID across trees. Library dedupe. Relative paths. Fix available or not. Sorted fix text being equal across different orders. The highest severity winning. Not usable for a missing, empty or non-JSON report. The tree count. |
    | `src/core/markers.test.ts` | Round trips. `-->` in `fixText` survives encoding. Two marker lines read as none. A marker inside the text above the last line is ignored. The status-block replace keeps text outside the block. `branchName` is stable under ID order and changes with the run ID. Title round trip. |
    | `src/core/planner.test.ts` | Table-driven: one case per row of the rules table and per fix-work rule. Includes: threshold filtering; closing on a severity drop; `onlyIds` leaving other issues alone; each mode; `declined` recorded once; `not-fixed-after-merge` from a merged latest PR; a changed fix text; the retry label and `retryLabelSeen`; reopening an issue a person closed; an obsolete open PR; `CONFLICTING` and `UNKNOWN` merge states. |
    | `src/core/render.test.ts` | `Fixes` lines only for fixed IDs. bob's text made inert: mentions, HTML, links, `#7` and an embedded `<!-- vuln-bot:` marker. A `\|` in a table cell. The title format. |
    | `src/core/markdown.test.ts` | review-bot's H-51 cases, copied from `src/pipeline/publish.test.ts`, plus `tableCell` and `breakIssueRefs`. |
    | `src/imports.test.ts` | `src/core/` imports nothing from pi, GitHub or `node:child_process` / `node:process`. `planner.ts` and `stages/publish.ts` import nothing from `sources/` or `ecosystems/`. |

#### Repository `vuln-bot`: Phase 2

##### 15. `src/github/client.ts` (Create, copied)

*   **Type / Scope**: GitHub REST and GraphQL client.
*   **Proposed Changes**: Copied from review-bot's
    `src/platform/github-client.ts`.
    *   **Kept:** the injectable `fetch`; the retries on rate limits and 5xx;
        GraphQL; and the rule that a POST is retried only when the caller
        supplies a probe.
    *   **Changed:**
        *   `clientFromEnv` reads `VULN_BOT_TOKEN`;
        *   the User-Agent and the error text say `vuln-bot`;
        *   `assertInstallationToken` is kept.

##### 16. `src/github/repo.ts` (Create)

*   **Type / Scope**: The GitHub operations vuln-bot uses.
*   **Proposed Changes**:
    *   `listBotIssues()`: one paged GraphQL query, as described in "Reading
        issues and their PRs from GitHub". It returns `BotIssue[]` with
        `latestPr` set to the highest-numbered linked PR whose head branch
        starts with `vuln-bot/`.
    *   `getDefaultBranch()`: not needed. The workflow passes
        `on-default-branch`.
    *   **Writes, each with its retry probe:**

        | Operation | Probe |
        | --- | --- |
        | `createIssue` | lists issues with the label and matches the marker ID |
        | `createPr` | `GET /pulls?head=<owner>:<branch>&state=open` |
        | `comment` | none: a failure is recorded, not retried |
        | `ensureLabels` | none needed: a 422 response means the label exists |
        | `updateIssue` (body, title) | none needed: an idempotent PATCH |
        | `setIssueState`, `addLabels`, `removeLabel`, `requestReviewers` | none needed: idempotent |

    *   `getBotUserId(slug)`: `GET /users/<slug>[bot]`.
    *   **Labels and colours:**
        *   `vuln-bot`: `d73a4a`;
        *   `vuln-bot/retry-update`: `fbca04`;
        *   `dependencies`: `0366d6`;
        *   `security`: `b60205`.

##### 17. `src/github/fake.ts` (Create, adapted)

*   **Type / Scope**: Test fake at the `fetch` level.
*   **Proposed Changes**: Adapted from review-bot's
    `src/platform/github-fake.ts`.
    *   **Routes:**
        *   the GraphQL issues and linked-PR query;
        *   issues, comments, labels, pulls, users and refs.
    *   **Kept from the original:**
        *   paging through `Link` headers;
        *   recording every request;
        *   fault injection: `afterEffect` (the write took effect, then the
            request failed) and `network` errors.

##### 18. `src/core/git-env.ts` (Create, copied)

*   **Type / Scope**: Process environment helper.
*   **Proposed Changes**: Copied from review-bot unchanged. It sets
    `safe.bareRepository=explicit` for vuln-bot's own git calls.

##### 19. `src/config.ts` (Create)

*   **Type / Scope**: Configuration.
*   **Proposed Changes**:
    *   **Agent directories.** It reads the action's `agent/` directory, then
        merges the repository's agent directory over it, if `--agent-dir` is
        given:
        *   `settings.json` `vulnBot` keys are merged key by key;
        *   `acp.json` agents are merged by name.
    *   **Placeholders in `acp.json`.**
        *   `${ACTION_ROOT}` in `command` and `args` is replaced with the
            vuln-bot install root;
        *   a `command` of `node` becomes `process.execPath`.

        Agent entries are validated as review-bot's `readAcpAgents` validates
        them.
    *   **Settings:**
        *   `vulnBot.fixer` (default `bob`);
        *   `vulnBot.commitPrefix` (default `chore(deps):`);
        *   `vulnBot.reviewers` (default none);
        *   `vulnBot.limits.sessionMinutes` (default 45);
        *   `vulnBot.limits.idleMinutes` (default 20).
    *   **Command-line options,** which override settings:
        *   `--mode`, `--severity`, `--ids` (comma-separated);
        *   `--repo` (`owner/name`), `--on-default-branch` (`true`/`false`);
        *   `--sha`, `--run-url`, `--deadline` (epoch seconds);
        *   path options, made absolute by the launcher: `--checkout`,
            `--report`, `--plan`, `--fix-dir`, `--runs-dir`, `--agent-dir`.
    *   **Errors:** an invalid value is a usage error, with exit code 2.

##### 20. `src/record.ts` (Create)

*   **Type / Scope**: Run record and job summary.
*   **Proposed Changes**:
    *   `writeRecord(runsDir, job, data)` writes
        `<runsDir>/<GITHUB_RUN_ID>-<GITHUB_RUN_ATTEMPT>/<job>.json`.
    *   `redact(text, env)` replaces these values with `[redacted]`:
        *   the value of `BOB_API_KEY`;
        *   the value of every variable whose name contains `TOKEN`;
        *   the values of `ACTIONS_*` variables.

        It runs on the record and the transcript before they are written.
    *   `appendSummary(rows)` appends `jobSummary` to `$GITHUB_STEP_SUMMARY`,
        when that variable is set.
    *   `writeOutputs(map)` is copied from review-bot's `src/cli/ci.ts`, and
        appends to `$GITHUB_OUTPUT`.

##### 21. `src/stages/plan.ts` (Create)

*   **Type / Scope**: The plan stage.
*   **Proposed Changes**:
    1.  If `--on-default-branch` is false, force the mode to `dry-run`.
    2.  Read the report with `readMend`. If it is not usable, write the record
        and the summary, and exit 1.
    3.  Run `listBotIssues()`, then `plan()`.
    4.  Unless the mode is `dry-run`, carry out the actions in this order:
        1.  `ensure-labels`;
        2.  opens, reopens and updates;
        3.  closes;
        4.  `record-attempt`.

        Each failed write is recorded, and the stage continues with the other
        actions.
    5.  Write `plan.json` under `--runs-dir`, with `issueNumbers` and
        `retryLabelSeen`.
    6.  Write the outputs `mode`, `ids` (the fix-work IDs, comma-separated)
        and `has-fix-work`. `has-fix-work` is true when `fix.ids` is not empty
        and the mode is not `issues`.
    7.  Write the record and the summary rows.
    8.  Exit 1 if any write failed (R-3), otherwise 0.

##### 22. Phase 2 tests (Create)

*   **Type / Scope**: Unit and stage tests.
*   **Proposed Changes**:

    | Test file | What it covers |
    | --- | --- |
    | `src/github/repo.test.ts` | Against the fetch fake: GraphQL paging; `latestPr` picks the highest-numbered `vuln-bot/` branch and ignores others; each probe under an `afterEffect` failure creates exactly one issue or PR; a 422 from a label counts as success. |
    | `src/config.test.ts` | Merging an agent directory; `${ACTION_ROOT}` and `node` replaced; command-line options override settings; exit 2 on an invalid value. |
    | `src/record.test.ts` | `redact` removes token, key and `ACTIONS_*` values from nested data and from transcript lines; the run-ID directory name. |
    | `src/stages/plan.test.ts` | `dry-run` writes nothing; `--on-default-branch false` forces `dry-run`; an unusable scan writes nothing and exits 1; a failed comment is recorded, other actions continue, and the exit code is 1; outputs are written; `retryLabelSeen` is written. |

#### Repository `vuln-bot`: Phase 3

##### 23. `src/agent/acp/connection.ts` (Create, copied)

*   **Type / Scope**: ACP JSON-RPC over stdio.
*   **Proposed Changes**: Copied from review-bot, with two changes:
    *   the constructor accepts `detached: true` and exposes the child's PID;
    *   `close()` is left as it is, because `fix-step.ts` kills the process
        group itself.

##### 24. `src/agent/acp/fix-step.ts` (Create)

*   **Type / Scope**: The ACP runner for an agent that writes files and runs
    commands.
*   **Proposed Changes**:
    *   **Signature:**

        ```text
        runFixSession({ agent, cwd, prompt, validate, limits: { sessionMs, idleMs, cancelGraceMs: 30000, termGraceMs: 10000, maxCorrections: 1 }, signal })
          → { session: Session, finalText, transcript[], permissions[] }
        ```

    *   **`AcpAgentConfig`** (`command`, `args`, `env`, `model`) is defined
        here. `agent.env` is merged over the inherited environment.
    *   **Protocol:** it follows the Technical Plan's ACP runner section. That
        covers `initialize`, `session/new` with `mcpServers: []`,
        `session/set_model` with `{ sessionId, modelId }`, the permission
        choice, the stop sequence and the cleanup by process group, all copied
        from review-bot's `installer.ts`.
    *   **`endedBy` mapping:**

        | What happened | `endedBy` | `errorKind` |
        | --- | --- | --- |
        | The prompt round ended (any stop reason) | `finished` | — |
        | Stopped by a limit or `signal`, and cancel answered within the grace period | `cancelled` | — |
        | Stopped, and SIGTERM ended it | `terminated` | — |
        | Stopped, and only SIGKILL ended it | `killed` | — |
        | The agent could not start, or `acp.json` is invalid | `error` | `config` |
        | Authentication was required, or the provider returned an error | `error` | `provider` |
        | The agent exited mid-session, the protocol versions did not match, or a reply was malformed | `error` | `agent` |

        `stopReason` records an ACP stop reason (`end_turn`, `refusal`,
        `max_tokens`, `max_turn_requests`) when there is one.
    *   **Correction round:** when `validate(finalText)` fails, it sends one
        correction prompt with the validation error.

##### 25. `src/agent/acp/fake-agent.ts` (Create, adapted)

*   **Type / Scope**: Fake agent for tests.
*   **Proposed Changes**: Adapted from review-bot's scripted agent.
    *   **Kept:** the `deaf` scenario, which ignores cancel.
    *   **Replaced:** the opening calls to `fs/read_text_file` and
        `fs/write_text_file`, with direct file writes in `cwd`.
    *   **Added scenarios:**
        *   ask for permission;
        *   stay silent for a set time;
        *   start a child process that ignores SIGTERM;
        *   exit mid-session;
        *   reply `AUTH_REQUIRED`;
        *   end with a given text, including text with a ```diff block
            before the `json` block.
    *   **Logging:** it logs its environment, through `FAKE_ACP_LOG`.

##### 26. `src/agent/prompt.ts` (Create)

*   **Type / Scope**: Prompt builder.
*   **Proposed Changes**: `buildFixPrompt(findings, gradleParagraph, repoName)`
    writes the five parts from the Technical Plan in order. Text from Mend goes
    inside fenced blocks marked as data.

##### 27. `src/agent/result.ts` (Create)

*   **Type / Scope**: Result parsing.
*   **Proposed Changes**:
    *   **`extractResult(finalText)`** walks the fenced blocks in order. It
        pairs each opening fence with its matching close, as review-bot's
        `markdown.ts` `readBlocks` does. It takes the last block whose info
        string is `json`, and checks it against `FixResult`. It returns either
        `FixResult` or `{ error }`.
    *   **`checkClaims(result, requestedIds)`** returns
        `{ errors, missingIds }`. Three cases:
        *   an ID that was not requested is an error;
        *   a requested ID with no entry goes into `missingIds`;
        *   a missing ID becomes `not-fixed` ("no status") and does not reject
            the whole result.

##### 28. `src/stages/patch.ts` (Create)

*   **Type / Scope**: Patch helpers.
*   **Proposed Changes**:
    *   `makePatch(checkout, baseSha)`: `git add -A`, then
        `git diff --cached <baseSha>` (without `--binary`). Also returns
        `treeChanged`.
    *   `checkPatch(patch, checkout)` checks, in order:
        1.  size under 1 MB;
        2.  no mode-160000 entries (from `git apply --numstat -z` plus
            `--summary`);
        3.  no path, on either side of a rename, under `.github/`;
        4.  `git apply --check` succeeds.

        It returns the first failure.
    *   `applyPatch(patch, checkout)`.
    *   git runs with `git-env.ts`'s environment and `core.hooksPath=/dev/null`.

##### 29. `src/stages/fix.ts` (Create)

*   **Type / Scope**: The fix stage.
*   **Proposed Changes**:
    1.  Read `plan.json`, and check that `HEAD` of `--checkout` equals
        `scanSha`. If either fails, write a `config` error `session.json` and
        exit 0.
    2.  If `isGradle(checkout)` is false, write a `config` error and exit 0.
    3.  Build the prompt.
    4.  Run `runFixSession`, with:
        *   `sessionMs = min(sessionMinutes, deadline − now)`;
        *   the abort signal from the pi command;
        *   `validate` = `extractResult` succeeds.
    5.  Write the following into `--fix-dir`, which is under `runner.temp`:
        *   `session.json`;
        *   `result.json` (if a result was extracted);
        *   `patch.diff`;
        *   the redacted `transcript.jsonl`;
        *   the record.

    It exits 0 whenever it wrote `session.json`, so the publish stage can
    record the outcome. It exits 1 only when it could not write its files.

##### 30. Phase 3 tests (Create)

*   **Type / Scope**: Runner and stage tests.
*   **Proposed Changes**:

    | Test file | What it covers |
    | --- | --- |
    | `src/agent/acp/fix-step.test.ts` | With the fake agent: permission requests granted (`allow_once` first) and logged; the idle and session limits; cancel honoured (`cancelled`); cancel ignored, so SIGTERM is sent (`terminated`); a child that ignores SIGTERM, so SIGKILL is sent (`killed`), and the child is gone afterwards; the agent exiting (`error`/`agent`); `AUTH_REQUIRED` (`error`/`provider`); a start failure (`error`/`config`); the environment inherited plus `agent.env`; `GRADLE_OPTS` daemon flag added; the correction round. |
    | `src/agent/prompt.test.ts` | Order of the parts; Mend text inside data fences; one entry per finding. |
    | `src/agent/result.test.ts` | The last `json` block wins over an earlier ```diff block; schema errors; IDs that were not requested; missing IDs reported, not rejected. |
    | `src/stages/patch.test.ts` | New files included; ignored build output excluded; a binary change refused by `git apply --check`; an untracked nested git repository refused as a gitlink; `.github/` refused, including a rename into it; the size limit. |
    | `src/stages/fix.test.ts` | `HEAD` differs from `scanSha` (`config` error, exit 0); a non-Gradle repository; the deadline shortens the session limit; an abort mid-session still writes `session.json`, the record and the patch; the transcript is redacted. |

#### Repository `vuln-bot`: Phase 4

##### 31. `src/stages/publish.ts` (Create)

*   **Type / Scope**: The publish stage.
*   **Proposed Changes**:
    1.  Take `mode`, `ids` and `sha` from command-line options, which the
        workflow fills from scan-plan's outputs.
    2.  Read `plan.json` from scan-plan's artifact, for the findings,
        `issueNumbers` and `retryLabelSeen`. Read the fix directory if it
        exists.
    3.  Map the session's ending to outcomes, using the outcome table in the
        Technical Plan. A missing fix directory means `timed-out` for every
        ID.
    4.  For the IDs that are left, run the checks in the Technical Plan's
        order. A failure means `refused` for those IDs.
    5.  Unless the mode is `dry-run`, carry out publish steps 1-6 from the
        Technical Plan: re-read and adopt, commit, push, open the PR, record
        the attempts, remove the retry labels.
    6.  In `dry-run`, render the PR body into the summary and write nothing to
        GitHub.
    7.  Write the record and the summary.

    If no ID is `fixed`, it opens no PR and only records attempts. It exits 1
    when a GitHub write failed or the push was rejected, otherwise 0.

##### 32. `src/cli/command-args.ts` (Create, copied)

*   **Type / Scope**: Argument splitting for pi command text.
*   **Proposed Changes**: Copied from review-bot. Only the doc comments
    change.

##### 33. `src/cli/launch.ts` (Create, adapted)

*   **Type / Scope**: The pi launcher.
*   **Proposed Changes**: Adapted from review-bot's `src/cli/launch.ts`.
    *   **What it runs:**

        ```text
        node <pi cli.js> -ne -e <pi-vuln> -ns -np --no-themes -nc -na --no-session --offline -p "/vuln-bot <stage> <quoted options>"
        ```

    *   **Process settings:**
        *   cwd: a new, empty temporary directory, checked with
            `assertIsolatedLocation`, copied from review-bot's
            `src/platform/snapshot.ts`;
        *   stdin: ignored;
        *   signals: SIGTERM, SIGINT and SIGHUP are forwarded.
    *   **Environment:** the parent's, plus:
        *   `PI_CODING_AGENT_DIR=<empty private dir>`;
        *   `PI_OFFLINE=1`;
        *   `PI_SKIP_VERSION_CHECK=1`;
        *   `PI_TELEMETRY=0`;
        *   the `safe.bareRepository` setting from `git-env.ts`.
    *   **Options:** the six path options are made absolute against the
        launcher's working directory. The option table is vuln-bot's own, in
        `config.ts`, and replaces review-bot's `review.ts`.
    *   **Exit code:** the command's.

##### 34. `src/cli/main.ts` (Create)

*   **Type / Scope**: CLI entry.
*   **Proposed Changes**:
    *   `vuln-bot launch <plan|fix|publish> …` starts the stage through pi, as
        above. CI uses this path.
    *   `vuln-bot plan|fix|publish …` runs a stage directly, without pi. This
        is for local debugging.
    *   `vuln-bot --help`.

##### 35. `pi-vuln/package.json` (Create)

*   **Type / Scope**: pi package manifest.
*   **Proposed Changes**: `"pi": { "extensions": ["./command/index.ts"] }`,
    and peer dependencies on pi and typebox, as in review-bot's
    `pi-review/package.json`.

##### 36. `pi-vuln/command/index.ts` (Create)

*   **Type / Scope**: The `/vuln-bot` pi command.
*   **Proposed Changes**: Following review-bot's `pi-review/command/index.ts`,
    it:
    *   registers `vuln-bot`;
    *   splits the arguments with `command-args.ts`, and dispatches to
        `stages/<stage>.ts` with an `AbortController` signal;
    *   on `session_shutdown`, aborts that controller and waits for the stage,
        so a cancelled job still writes its files;
    *   refuses a second run while one is active;
    *   catches every error and sets the exit code;
    *   writes results only to files;
    *   ends the process after the run with an unref'd timer
        (`PRINT_EXIT_GRACE_MS`, 5 s).

##### 37. `agent/settings.json` and `agent/acp.json` (Create)

*   **Type / Scope**: The default agent directory, shipped with the action.
*   **Proposed Changes**:
    *   **`settings.json`:**

        ```json
        { "vulnBot": { "fixer": "bob", "commitPrefix": "chore(deps):",
          "limits": { "sessionMinutes": 45, "idleMinutes": 20 } } }
        ```

    *   **`acp.json`:**

        ```json
        { "agents": { "bob": { "command": "node",
          "args": ["${ACTION_ROOT}/node_modules/@ibm/bob/dist/bob.js", "acp",
                   "--accept-license", "--disable-mcp", "--log-level", "warn"] } } }
        ```

##### 38. Phase 4 tests (Create)

*   **Type / Scope**: Stage and launcher tests.
*   **Proposed Changes**:

    | Test file | What it covers |
    | --- | --- |
    | `src/stages/publish.test.ts` | With the fetch fake and prepared fix directories, one case per row of the outcome table, including a missing fix directory. Also: each check refusing; a missing status for one ID; `dry-run` writes nothing, not even outcomes; adopting an open PR; force-pushing only this run's own branch when no PR exists; a rejected push recorded as `refused`, with exit code 1; the commit identity; labels and reviewers; the retry label removed only for `retryLabelSeen`; the issue body re-read before writing. |
    | `src/cli/launch.test.ts` | The argument list and environment; stdin closed; path options made absolute; exit code passed through. |
    | `pi-vuln/command/command.test.ts` | Through the launcher, with the faux provider: a stage runs and sets the exit code; a thrown error gives a non-zero exit; `session_shutdown` aborts a running stage and its files are still written. |

#### Repository `vuln-bot`: Phase 5

##### 39. `action/action.yml` (Create)

*   **Type / Scope**: Composite GitHub Action. It runs on the runner, not in a
    container.
*   **Proposed Changes**:
    *   **Inputs:**
        *   `stage`;
        *   `token`;
        *   `mode`, `ids`, `severity`;
        *   `agent-dir`, `report`, `plan`, `fix-dir`;
        *   `sha`, `on-default-branch`, `deadline`.
    *   **Steps:**
        1.  `actions/setup-node`, pinned by SHA (the current v4 release,
            chosen at implementation), Node 22.
        2.  `npm ci --ignore-scripts` in `${{ github.action_path }}/..`.
        3.  From `${{ github.workspace }}`, run
            `node "${{ github.action_path }}/../src/cli/main.ts" launch <stage>`
            with these options:
            *   `--checkout ${{ github.workspace }}`;
            *   `--repo ${{ github.repository }}`;
            *   `--runs-dir ${{ runner.temp }}/vuln-bot/runs`;
            *   `--run-url`;
            *   the inputs.

            The token goes in as the environment variable `VULN_BOT_TOKEN`,
            never as an argument.
    *   **Outputs:** `has-fix-work`, `mode`, `ids`, all from `$GITHUB_OUTPUT`.

##### 40. `workflows/vuln-bot.yml` (Create)

*   **Type / Scope**: Reference workflow, copied into each target repository.
*   **Proposed Changes**:
    *   **Triggers:**
        *   `schedule: cron "23 2 * * *"`;
        *   `workflow_dispatch`, with inputs `mode` (`dry-run`, `issues` or
            `full`; default `dry-run`) and `ids` (a string, optional).
    *   **Workflow level:**
        *   `permissions: {}`;
        *   `concurrency: { group: vuln-bot, cancel-in-progress: false }`.
            GitHub replaces a pending run with a newer one in the same group,
            so a second manual dispatch waiting behind a running one replaces
            the first.
    *   **Action pins.** Every `uses:` is pinned by SHA:
        *   `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1`;
        *   `actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc` (v3.4.0);
        *   `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` (v7.0.2);
        *   `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333` (v8.0.2);
        *   the vuln-bot action at a commit SHA;
        *   `setup-java` (or another toolchain action) pinned at its current
            release SHA.

        Every job runs on `ubuntu-24.04`.
    *   **Job `scan-plan`:**
        *   **When it runs:**
            `if: github.event_name != 'schedule' || vars.VULN_BOT_MODE != ''`.
        *   **Permissions:** `contents: read`, `issues: write`,
            `pull-requests: read`.
        *   **Settings:** `timeout-minutes: 30`.
        *   **Outputs:**
            *   `sha`, from a step;
            *   `mode`, `ids` and `has-fix-work`, from the action.
        *   **Steps:**
            1.  `actions/checkout` of the run's ref.
            2.  `sha=$(git rev-parse HEAD)` into `$GITHUB_OUTPUT`.
            3.  The repository's toolchain set-up for Mend, if the Mend
                workflow has one.
            4.  The Mend scan steps, copied from the repository's Mend
                workflow, with two changes: `--export-results`
                `${{ runner.temp }}/vuln-bot/mend-results.json`, and no
                `--update`.
            5.  The vuln-bot action, `stage: plan`, with:
                *   `token: ${{ github.token }}`;
                *   `mode: ${{ inputs.mode || vars.VULN_BOT_MODE || 'dry-run' }}`;
                *   `ids: ${{ inputs.ids }}`;
                *   `severity: ${{ vars.VULN_BOT_SEVERITY || 'high' }}`;
                *   `agent-dir: ${{ vars.VULN_BOT_AGENT_DIR }}`;
                *   `report`;
                *   `sha: ${{ steps.sha.outputs.sha }}`;
                *   `on-default-branch: ${{ github.event_name == 'schedule' || github.ref_name == github.event.repository.default_branch }}`.
            6.  Upload `plan.json` as the artifact `vuln-bot-plan`, kept for
                7 days.
            7.  Upload the record, with `if: always()`.
    *   **Job `fix`:**
        *   **Needs:** `scan-plan`.
        *   **When it runs:**
            `if: needs.scan-plan.outputs.has-fix-work == 'true'`.
        *   **Permissions:** `contents: read`.
        *   **Settings:** `timeout-minutes: 60`.
        *   **Steps:**
            1.  `date +%s` into the step output `start`.
            2.  `actions/checkout` of `needs.scan-plan.outputs.sha`, with
                `persist-credentials: false`.
            3.  The repository's build set-up for bob: toolchain, test
                prerequisites, and environment variables bob's builds need.
            4.  Download `vuln-bot-plan` into `runner.temp`.
            5.  The vuln-bot action, `stage: fix`, with:
                *   `BOB_API_KEY` from secrets, in its environment;
                *   `agent-dir`;
                *   `plan`;
                *   `fix-dir: ${{ runner.temp }}/vuln-bot/fix`;
                *   `deadline: start + (60 − 3) × 60`.
            6.  Upload the fix directory as `vuln-bot-fix` (7 days), and the
                record, both with `if: always()`.
    *   **Job `publish`:**
        *   **Needs:** `[scan-plan, fix]`.
        *   **When it runs:**
            `if: !cancelled() && needs.scan-plan.outputs.has-fix-work == 'true'`.
        *   **Permissions:** `contents: read`, `issues: read`,
            `pull-requests: read`.
        *   **Settings:** `timeout-minutes: 15`.
        *   **Steps:**
            1.  `create-github-app-token`, with the App's `client-id`,
                `contents`, `pull-requests` and `issues` write, only if the
                mode output is not `dry-run`.
            2.  `actions/checkout` of `sha`. The token is the App token, or
                `github.token` in `dry-run`. `persist-credentials: true`, so
                the push can use the stored credentials. No repository code
                runs in this job.
            3.  Download `vuln-bot-plan`, and `vuln-bot-fix` with
                `continue-on-error: true`, since it may not exist.
            4.  The vuln-bot action, `stage: publish`, with:
                *   `token`;
                *   `mode`, `ids` and `sha` from `needs.scan-plan.outputs`;
                *   `plan`;
                *   `fix-dir`;
                *   `agent-dir`.
            5.  Upload the record.

##### 41. `src/workflow.test.ts` (Create)

*   **Type / Scope**: Static check of the reference workflow.
*   **Proposed Changes**: Based on review-bot's `src/ci/workflow.test.ts`. It
    parses `workflows/vuln-bot.yml` with `yaml` and checks:
    *   the top-level `permissions: {}`;
    *   each job's permissions exactly as in item 40;
    *   that no job requests `workflows`;
    *   that `create-github-app-token` appears only in `publish`;
    *   that the fix job holds no secret except `BOB_API_KEY`, and checks out
        with `persist-credentials: false`;
    *   that every `uses:` is pinned by a 40-character hex SHA;
    *   the scan-plan `if:` and the publish `if:`;
    *   that the plan step's `with:` block contains every input in item 40.

##### 42. `README.md` (Create)

*   **Type / Scope**: Overview.
*   **Proposed Changes**: A summary of what vuln-bot does, with links to the
    design and to `docs/installing.md`.

##### 43. `docs/installing.md` (Create)

*   **Type / Scope**: Operator guide.
*   **Proposed Changes**:
    *   **The GitHub App:**
        *   permissions: `contents`, `pull-requests` and `issues` write; never
            `workflows`;
        *   installed on the target repository;
        *   if the vuln-bot repository is private, its "Actions access"
            setting must allow the target repository.
    *   **Secrets:** `VULN_BOT_APP_PRIVATE_KEY` and `BOB_API_KEY`, plus the
        repository's existing Mend secrets.
    *   **Variables:**

        | Variable | Purpose | Default |
        | --- | --- | --- |
        | `VULN_BOT_APP_CLIENT_ID` | The App's client ID (`create-github-app-token` no longer takes the App ID) | required |
        | `VULN_BOT_MODE` | The mode for scheduled runs; unset means scheduled runs skip | unset |
        | `VULN_BOT_SEVERITY` | The lowest severity that gets an issue | `high` |
        | `VULN_BOT_AGENT_DIR` | The repository's agent directory, merged over the default | none |

    *   **Copying the workflow:** copy `workflows/vuln-bot.yml`, then:
        *   set the action SHA;
        *   copy the Mend steps from the repository's Mend workflow;
        *   add the build set-up bob needs to the fix job.

        Files created by that set-up must be outside the checkout or covered by
        `.gitignore`.
    *   **Rollout and rollback,** as in Non-Functional Requirements.
    *   **Keep the repository's own Mend workflow.** It is the check that runs
        on bot PRs (U-10).

#### Repository `riptano/cassandra-sidecar`

##### 44. `.github/workflows/vuln-bot.yml` (Create)

*   **Type / Scope**: The installed workflow.
*   **Proposed Changes**: A copy of `workflows/vuln-bot.yml`, with:
    *   the action SHA set;
    *   the Mend steps copied from `mend-vuln-scan.yaml`;
    *   `setup-java` Temurin 17 in scan-plan and fix, matching `ci.yml`;
    *   the repository's own set-up for bob's unit tests in the fix job. The
        dtest jar that `AGENTS.md` describes is the repository's concern, not
        vuln-bot's.

##### 45. `.github/dependabot.yml` (Modify)

*   **Type / Scope**: Dependabot configuration.
*   **Proposed Changes**: Remove the `gradle` entry and keep
    `github-actions`. This is rollout step 4.

`.github/workflows/mend-vuln-scan.yaml` stays as it is. On bot PRs it checks
that the fixed IDs no longer appear in a scan of the PR branch (U-10). The
repository's CI checks that the build and tests pass.

#### Repository `vuln-bot`: Phase 6 (image amendment)

##### 46. Captured osv-scanner reports (Spike, then Create)

*   **Type / Scope**: Fixtures, and the facts the reader depends on.
*   **Proposed Changes**:
    *   Pull a few Mission Control images with crane and scan them with the
        pinned osv-scanner, `--archive --format json`: grafana, a
        distroless image (vector), a UBI image, and one with no packages if
        there is one.
    *   Confirm:
        *   that crane's tarball is accepted by `--archive`;
        *   the group fields (IDs, aliases, highest severity) and where the
            fixed versions are;
        *   the exit codes for "vulnerabilities found" and "no packages".
    *   Answer Open Question 4 in this document, then trim the reports into
        `src/sources/fixtures/osv-*.json`.

##### 47. `src/core/schemas.ts` (Modify)

*   **Type / Scope**: Data contracts.
*   **Proposed Changes**:
    *   `ImageItem` `{ image, digest, package, version, ecosystem, fixed[] }`
        and `ImageTarget` as in "Choosing a target".
    *   `Finding.images` (optional) holding, for each image release line, its
        items and its target or the reason it has none.
    *   `ImagesConfig`: `skip[]` and `components`, with `images[]`, `tags[]`,
        `chart`, `patch`, `minor`, `edit`, `tagPattern` and `note`.
    *   `session.json` gets `agent: boolean`.

##### 48. `src/core/release-line.ts` (Create)

*   **Type / Scope**: Tag parsing and candidate choice. Pure, no I/O.
*   **Proposed Changes**:
    *   `parseTag(tag, pattern?) → { prefix, major, minor, patch, variant } | undefined`.
    *   `candidates(current, tags, minorAllowed) → { patch?, minor?, newestMajor? }`.
    *   `chartCandidates(currentChart, currentTag, index, minorAllowed)`, the
        same for chart versions, by `appVersion`.
    *   `pickTarget(lineIds, patchScan?, minorScan?, threshold)`, the check
        and the tie rule.

##### 49. `src/sources/osv.ts` (Create)

*   **Type / Scope**: osv-scanner report reader.
*   **Proposed Changes**:
    *   **Signature:** `readOsv(path, image, digest, exitCode) → ImageScan`.
    *   The ID, severity and affected-item rules from "Reading osv-scanner's
        report".
    *   **Not usable** for an exit code other than 0, 1 or 128, a missing file,
        or a file that does not parse.

##### 50. `src/sources/images.ts` (Create)

*   **Type / Scope**: The image source.
*   **Proposed Changes**:
    *   **Signature:** `scanImages(listPath, config, threshold, tools) → ImageScanResult`.
        `tools` runs crane, osv-scanner and HTTP fetches. Tests pass a fake.
    *   Reads and checks the image list, skips `skip`, and assigns components.
    *   Pulls and scans each image, then lists tags (`crane ls`) or chart
        versions (`index.yaml`, or `crane ls` for `oci://`) for each release
        line that has an ID at or above the threshold.
    *   Scans the candidates and sets the targets, through
        `release-line.ts`.
    *   Deletes each tarball after its scan.

##### 51. `src/sources/merge.ts` (Create)

*   **Type / Scope**: One scan result from Mend and images.
*   **Proposed Changes**: `mergeScans(mend, images) → ScanResult`, with the
    rules from "Mend and image findings in one scan". It also returns the
    record's counts: images scanned, candidates scanned, unscored groups.

##### 52. `src/ecosystems/helm.ts` and `src/ecosystems/go.ts` (Create)

*   **Type / Scope**: Two more ecosystems.
*   **Proposed Changes**:
    *   `isHelm(root)`, true when there is a `Chart.yaml` outside `.git` and
        `node_modules`; `helmParagraph`, on `Chart.yaml` and `Chart.lock`,
        `helm dependency update`, values pins, and checking with
        `helm template` and `helm lint`.
    *   `isGo(root)` (`go.mod` at the root) and `goParagraph`, for Mission
        Control's Mend findings.
    *   `src/ecosystems/index.ts`: `detect(root)` returns the matching
        ecosystems and their paragraphs.

##### 53. `src/stages/image-edits.ts` (Create)

*   **Type / Scope**: Plain-code tag edits in the fix stage.
*   **Proposed Changes**:
    *   `applyTagTarget(checkout, target, locations) → { files[] } | { handOff: reason }`.
    *   **YAML:** parse with the `yaml` package (pinned exactly), find the
        scalar at `path`, and replace only its source range in the file text.
    *   **Text:** replace the one line equal to `<image>:<from>`.
    *   It hands off to bob when the path is missing, the scalar's value is not
        `from`, or the line is not there exactly once.

##### 54. `src/stages/plan.ts` and `src/config.ts` (Modify)

*   **Type / Scope**: The plan stage and its options.
*   **Proposed Changes**:
    *   A new option `--images FILE`. Without it, the plan stage works as
        before, with Mend only.
    *   With it, it reads `vulnBot.images` from the agent directory, runs
        `scanImages`, and merges the result with Mend's through `mergeScans`.
    *   `plan.json` carries the findings with their targets, as it already
        carries findings.

##### 55. `src/stages/fix.ts` and `src/agent/prompt.ts` (Modify)

*   **Type / Scope**: The fix stage and the prompt.
*   **Proposed Changes**:
    *   Use `detect(root)` instead of `isGradle`.
    *   Apply the plain-code targets first, through `image-edits.ts`.
    *   Start bob only if any ID has work left. Otherwise write `session.json`
        with `agent: false` and the plain-code results.
    *   Merge plain-code and bob result entries, per ID, by the rule in "Who
        makes the change".
    *   **Prompt:** wording that names each finding's source instead of
        always Mend, an image task section with the fixed targets, and the
        ecosystem paragraphs in turn.

##### 56. `src/stages/publish.ts` (Modify)

*   **Type / Scope**: The publish stage.
*   **Proposed Changes**:
    *   With `agent: false`, outcomes come from `result.json` alone.
    *   Check 8: a `fixed` ID with an image target must report its target's
        `to`.
    *   Still imports nothing from `sources/` or `ecosystems/` (G-8).

##### 57. `src/core/render.ts` and `src/core/markers.ts` (Modify)

*   **Type / Scope**: Rendering.
*   **Proposed Changes**: The image title form, the image part of the status
    block, and the image rows of the PR table, with the digest. Every cell
    goes through `tableCell()`, and text from the reports goes in as data.

##### 58. `action/action.yml` (Modify)

*   **Type / Scope**: The composite action.
*   **Proposed Changes**: A step that installs osv-scanner and crane into
    `runner.temp`, from their GitHub releases, each checked against a sha256
    in the action. It runs in the scan-plan job only, and only when the
    workflow passes `images`.

##### 59. `workflows/vuln-bot.yml` and `src/workflow.test.ts` (Modify)

*   **Type / Scope**: The reference workflow.
*   **Proposed Changes**:
    *   A commented-out `REPOSITORY` step for registry logins and
        `images.txt`, and `--images` passed to the plan stage when that file
        is set.
    *   The scan-plan job's `timeout-minutes` goes to 60.
    *   The fix job's set-up comment mentions `helm` for chart targets.
    *   The workflow test checks the new step's placement.

##### 60. Phase 6 tests (Create)

*   **Type / Scope**: Unit tests.
*   **Proposed Changes**:

    | Test file | What it covers |
    | --- | --- |
    | `src/core/release-line.test.ts` | The Grafana example: `12.4.17` before `12.5.3`, and `13.x` and `12.5.0-beta1` never. Variants kept (`-ubi`, `-distroless-libc`), the `v` prefix, floating tags dropped. `minor: none`. Chart candidates by `appVersion`, never across a chart major, and the highest chart version for the chosen tag. The tie rule, and refusal when a candidate adds an ID. |
    | `src/sources/osv.test.ts` | The captured fixtures. CVE alias chosen over GHSA and GO IDs. Several CVE aliases. Score bands, and no score. Exit codes 0, 1, 128 and others. |
    | `src/sources/images.test.ts` | With fake tools: a skipped image, an image with no component, one repository on several lines, a failed pull making the scan unusable, at most two candidate scans per line. |
    | `src/sources/merge.test.ts` | The same ID from Mend and an image becomes one finding. `fix.available` false when one image has no target. The fix text changes when a target changes. Either side unusable makes the result unusable. |
    | `src/stages/image-edits.test.ts` | A YAML scalar replaced with comments and layout kept. A missing path or a different current value handed off. A text line replaced, and a duplicate line handed off. |
    | `src/stages/fix.test.ts` (extended) | Plain-code targets only: bob is not started, and `agent` is false. Mixed: bob gets only the rest, with fixed targets in the prompt. |
    | `src/stages/publish.test.ts` (extended) | `agent: false` outcomes. Check 8 refusing a different `to`. |
    | `src/imports.test.ts` | `release-line.ts` is in `src/core/`, so the existing rules cover it. |

##### 61. `docs/installing.md` (Modify)

*   **Type / Scope**: Installation guide.
*   **Proposed Changes**: How to write `images.txt`, the registry logins, the
    `vulnBot.images` settings, and the `helm` set-up in the fix job.

##### 62. `README.md` (Modify)

*   **Type / Scope**: Readme.
*   **Proposed Changes**: One paragraph on image findings, linking the
    installation guide.

#### Repository `riptano/mission-control`

##### 63. `.github/workflows/vuln-bot.yml` (Create)

*   **Type / Scope**: The installed workflow.
*   **Proposed Changes**: A copy of `workflows/vuln-bot.yml`, with:
    *   the Mend steps from the repository's Mend workflow, if it has one;
    *   registry logins for Docker Hub and `icr.io`;
    *   a step that writes `images.txt`: `helm dependency build charts`, then
        the listing part of `scripts/hauler_airgap_package.sh` run on
        `charts/` with `scripts/airgap/helm-overrides.yaml`, plus
        `scripts/airgap/additional-images.txt`;
    *   Go and `helm` in the fix job.

    The listing part could move into its own script, used by both, so the
    two lists cannot drift apart.

##### 64. The repository's agent directory (Create)

*   **Type / Scope**: `settings.json` with `vulnBot.images`.
*   **Proposed Changes**: One component per section of
    `docs/qa/dependencies-releases/README.md`, as in the example in
    "Components". The images the repository builds go in `skip`.

### Verification Plan

*   **Compilation/Build**: There is no build step. `npm run typecheck` must
    pass.
*   **Unit Tests**: `npm test` must pass with no network access.
*   **Static Analysis & Linting**:
    *   `tsc`, in strict mode as configured;
    *   `src/workflow.test.ts`, the static check of the workflow;
    *   `src/imports.test.ts`, the check on module imports.
*   **Test Coverage Requirement**: Every row of the planner's rules table,
    every row of the outcome table, every mode, every publish check and every
    `endedBy` value has at least one test. Line coverage is not measured.
*   **E2E/Integration**: Run on cassandra-sidecar with `workflow_dispatch`:
    1.  **`dry-run`.** The summary lists the current `high` and `critical` IDs
        from the Mend report, and no issue changes.
    2.  **`issues`.** One issue per ID, and the labels are created. A second
        `issues` run changes nothing.
    3.  **`full`, with `ids` set to one fixable ID.**
        *   One PR, with one `Fixes #N`.
        *   The PR's Mend run and CI start.
        *   `session.json` shows how bob's session ended.
    4.  **Close that PR without merging, then dispatch `full` again.** The
        issue shows `declined`, and no new PR is opened.
    5.  **Add `vuln-bot/retry-update`, then dispatch `full`.** A new attempt
        runs, and the label is removed.
    6.  **Known fix from commit `88e88afa`.**
        *   Commit the workflow file onto a branch at the parent of `88e88afa`.
        *   Dispatch on that branch. The run is forced to `dry-run`.
        *   The run is limited to CVE-2026-110879 and CVE-2026-102554, after
            confirming in the summary that that tree reports both.
        *   The patch artifact moves jackson-databind to 2.22.4 and guava to
            33.7.2-jre or later.
        *   Nothing changes on GitHub.

    After rollout, a maintainer computes G-4 from the issue and PR markers, as
    G-4 defines.
*   **E2E for the image amendment**: run on mission-control with
    `workflow_dispatch`:
    1.  **`dry-run`.** The summary lists the image IDs at `high` and above,
        each with its target or the reason it has none. The record shows how
        many images and candidates were scanned, and how many groups had no
        score.
    2.  **`dry-run` again, the same night.** The targets and the fix texts are
        the same.
    3.  **`full`, with `ids` set to one ID whose target is a tag.** The patch
        changes only the pin. bob is not started. One PR with `Fixes #N` and
        the scanned digest.
    4.  **`full`, with `ids` set to one ID whose target is a chart.** bob's
        patch changes `Chart.yaml`, `Chart.lock` and the pin, and the reported
        `to` equals the target.
    5.  **After the PR in step 3 is merged,** the next night's scan no longer
        reports the ID for that image, and its issue stays closed.

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
