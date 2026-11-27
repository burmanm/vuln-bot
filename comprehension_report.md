# Stage 6: Comprehension Test

**Target:** `docs/designs/vuln-bot.md`. FeatureRange is lines 1-829 and DetailedRange is lines 830-1498.
**Reviewer:** `egm-comprehension`. No document standard applies to this stage.
**Status:** completed. The reviewer paraphrased the design from the document alone and did not need the context files.

### What this proposes

vuln-bot is a GitHub Actions workflow that is copied into a target repository. The first target is cassandra-sidecar; Go repositories come later. It runs every night in three jobs.

1. **scan-plan** runs the Mend CLI on the default branch. A pure planner then compares the High and Critical vulnerability IDs in the report with the bot's existing issues and PRs, which it finds by label and by hidden JSON markers. Based on that comparison it:
   - opens, reopens, updates and closes one issue per ID;
   - records the outcomes of past attempts, such as a declined PR;
   - picks the IDs that are "fix work". An ID is fix work when Mend offers an upgrade, no open bot PR covers it, and one of these is true: there was no earlier attempt, Mend's fix text has changed, or someone added a retry label.
2. **fix** holds no GitHub credentials. It starts IBM's bob agent over ACP in one session. bob edits the build to the smallest version change that fixes each ID, runs the build, and returns a JSON result. Plain code then turns the working tree into a patch.
3. **publish** holds the write token. It treats the patch and the result as untrusted and checks them. If they pass, it commits, pushes a branch named from a hash of the IDs, and opens one PR with a `Fixes #N` line for each fixed issue. It then records the attempt on each issue.

A person always reviews and merges. If the next scan still reports an ID, its issue is reopened. A manual trigger offers `dry-run`, `issues` and `full` modes and can be limited to chosen IDs. The core is meant to know nothing about Mend or Gradle, so other finding sources (PSIRT cases, advisories) and ecosystems (Go) can be added later.

### How the existing system works, per this document

- **cassandra-sidecar's Mend workflow.** It already runs on pushes and PRs. It is `continue-on-error`, so it blocks nothing. It has no schedule and downloads an unpinned Mend CLI. Its findings are fixed by hand in occasional batches, such as commit `88e88afa`. The only record of what stays unfixed is in commit messages.
- **Dependabot.** Version updates run weekly for Gradle and GitHub Actions. Dependabot's security updates read GitHub's advisory database, whose list differs from Mend's, and compliance is measured against Mend.
- **review-bot.** It is a separate, existing bot built on the "pi" harness. vuln-bot borrows from it:
  - the launcher pattern;
  - the ACP connection code;
  - the GitHub client;
  - the safe-Markdown helpers;
  - the routed agent step;
  - a "bob pilot" configuration.

### How the implementation delivers it

- **The package.** vuln-bot is a TypeScript package with no build step. It contains:
  - pure core modules: schemas, markers, planner, render;
  - adapters: a Mend reader (`src/sources/`), Gradle and Go modules (`src/ecosystems/`), and a GitHub REST client with a fake for tests (`src/github/`);
  - a new ACP runner in write mode, with logic to stop bob's whole process group;
  - three stage modules (plan, fix, publish) and patch helpers;
  - a pi extension that registers `/vuln-bot <stage>`.
- **The action.** A composite action installs the package and launches pi for each stage.
- **The workflow.** A reference workflow holds the three jobs and their permission split, and a test checks that split.
- **cassandra-sidecar.** The workflow is installed with Java 17 and the dtest-jar set-up from `ci.yml`. Dependabot's Gradle entry is removed as the last rollout step.

## Findings

The reviewer could paraphrase every section, so there are no Blockers. The findings are gaps and contradictions where a fresh reader would misunderstand the design or be unable to explain one of its mechanisms.

### 1. 🟡 Major: the outcome when bob fails to start, times out, or returns no JSON contradicts the stated rules

**Where:** lines 438-446, 527-536, 553-554, 1188-1201 and 1219-1235.

**What a reader cannot work out:**

- **The rule.** Line 444 says a failure "before bob changed anything (bob did not start, or the API failed at the start) is not recorded as an attempt", so the ID is tried again the next night.
- **What the steps actually do.** The fix stage writes "`result.json` (or a `{ error }` result)" and exits 0, so that publish can record the outcome (lines 1197-1201). Publish's first check is "`result.json` matches its schema", and "if a check fails, every requested ID gets attempt `refused`" (lines 530 and 536).
- **The contradiction.** Read literally, bob failing to start becomes `refused`. That is a recorded attempt, so the ID is not retried, which is the opposite of line 444.
- **`timed-out` is hard to reach.** A session cut off by its time limit usually has no valid JSON block, so it fails the schema check and also becomes `refused`. `timed-out` is assigned only when the result is valid, "from `endedBy`" (line 1230).
- **`endedBy` has no route to publish.** It is not part of the `result.json` schema (line 387), so it is unclear how publish learns it.
- **The job timeout is not covered.** Nothing says what is recorded when the 60-minute job timeout kills the fix job, and no artifact may exist.

**Recommendation:** Add one table mapping each way the fix job can end to the attempt that is recorded, and whether the ID is retried the next night. Cover:

- bob never started;
- an early API failure;
- no JSON after the correction round;
- the session limit hit;
- the job timeout;
- a valid result.

Also name the file that carries `endedBy` to publish.

### 2. 🟡 Major: "swap bob for a direct model by changing settings" contradicts v1 routing

**Where:** lines 319-322 and 1135-1142.

**The contradiction:** The Technical Plan says "Replacing bob with another ACP agent, or with a model pi talks to directly, is a settings change, not a code change." But `routing.ts` makes any provider other than `acp/<name>` a configuration error: "only ACP fixers are supported". A reader takes away the wrong capability from the Technical Plan.

**Recommendation:** Say in the Technical Plan that v1 supports only ACP fixers. If it matters, add that direct models come later.

### 3. 🟡 Major: pi, review-bot and ACP are never introduced, and the only links do not resolve

**Where:** line 29 ("the pi agent harness, as review-bot is"), line 91 (the first use of "ACP"), lines 298-325, and Additional Resources (lines 801-813).

**What a reader cannot understand:**

- The whole architecture is described in terms of pi and of review-bot's code and patterns: pi packages, commands, `-ne -e`, `--no-approve`, `--offline`, agent directories.
- Neither pi nor review-bot gets a one-line definition or a working link.
- "ACP" is never expanded or linked.
- Additional Resources uses relative paths that do not resolve, and a personal download path (`~/Downloads/mend-results.json`) that no other reader has.
- So a new reader cannot tell what pi adds, when plan and publish are mostly plain code, or what ACP guarantees.

**Recommendation:**

- Add a short glossary or inline definitions for:
  - pi: what it is, with a link to its repository or docs;
  - review-bot: what it is, with a link;
  - ACP: Agent Client Protocol, with a link to the spec;
  - bob: IBM's agent, with a link;
  - PSIRT.
- Change Additional Resources to repository URLs or paths that resolve.
- Say where other readers can find the sample report, or that it is not shared.

### 4. 🟡 Major: the "Where pi sits" launcher description cannot be followed

**Where:** lines 300-317.

**What a reader cannot understand:**

- The text mentions "an empty private agent directory for the parent pi", and separately "the operator's agent directory" read with `--agent-dir`.
- It never says:
  - which process is the parent;
  - what the child is (bob, or a second pi);
  - why there are two agent directories, or what each contains.
- "So nothing else can shadow the command" assumes the reader knows how pi resolves commands from installed packages.
- `<pi-vuln>` is used before it is defined at line 1277.

**Recommendation:** Add three or four sentences or a small diagram showing:

- the chain of processes: the vuln-bot CLI starts pi, pi loads the `/vuln-bot` extension, and the extension talks to bob over ACP;
- which configuration directory each process reads;
- what "shadowing" would mean without `-ne -e`.

### 5. 🟡 Major: what `--offline` means, when the stages call GitHub and the launcher always passes it

**Where:** lines 324-325 and 1260.

**What a reader would misunderstand:**

- Line 324 says `--offline` "is used in `plan` and `publish`", which suggests it is not used in `fix`. But the launcher passes `--offline` for every stage.
- Plan and publish make GitHub API calls, so "offline" cannot mean "no network".
- In jobs that hold the write token, a reader judging the security split needs to know what this flag actually restricts.

**Recommendation:** Say in one sentence:

- what pi's `--offline` disables, for example pi's own network features for models and packages;
- what it does not disable: the stage code's GitHub calls and bob's network.

Make line 324 match the launcher.

### 6. 🟡 Major: no component computes the G-4 metric

**Where:** lines 82-85 and 1497-1498.

**What a reader cannot work out:**

- G-4's metric is the share of IDs named in merged bot PRs that are gone at the next usable scan. The design says it is "tracked from the run records".
- But no file in the plan computes it, no run-record field is defined for it, and no person or process owns it.
- The planner does record `not-fixed-after-merge`, but nothing records the success case, "merged and gone".
- So a reader cannot tell how anyone will know whether the nine-in-ten target is met.

**Recommendation:** Say how the number is produced, and which record fields it uses. It could be:

- a summary row;
- a field in the plan stage's record;
- a script;
- a manual query of the issue markers.

### 7. 🟢 Nit: how publish finds issue numbers, and what `plan.json`'s `ecosystem` field is for

**Where:** lines 382-383, 486-488 and 1192-1193.

**What is unclear:**

- `plan.json` carries no issue numbers, yet publish writes `Fixes #N` and records attempts on issues. The reader has to guess that publish lists the issues again.
- `plan.json` has a single `ecosystem` field, but the fix stage detects ecosystems itself, and a repository can have two.

**Recommendation:** Say how publish maps IDs to issue numbers. Either remove `ecosystem` from `plan.json` or say what it is for.

### 8. 🟢 Nit: which IDs the branch hash covers

**Where:** lines 380, 543 and 1226.

**What is unclear:** Line 380 says the branch name is a hash of "the sorted IDs". The publish stage uses `branchName(fixedIds)`, while the PR marker holds `ids`. It is unclear whether this means the requested IDs or only the fixed ones. That matters for the rule that adopts an existing PR.

**Recommendation:** Say "the IDs bob reported fixed" in the Technical Plan.

### 9. 🟢 Nit: how the sample-report examples relate to commit `88e88afa` and today's branch

**Where:** lines 39-60, CUJ 1, CUJ 2, line 724 and lines 1492-1495.

**What is confusing:**

- The Problem section and CUJ 1 present jackson 2.22.3 and guava 33.4.8 as the current versions.
- But step 6 of the end-to-end test says to branch from the parent of `88e88afa` to reproduce them, which implies `88e88afa` already fixed them.
- A reader cannot tell whether the sample report predates `88e88afa`, or whether the IDs in the CUJs are still live. That affects step 3's expectation of "one fixable ID".

**Recommendation:** Add one sentence dating the sample report relative to `88e88afa`, and say what the default branch reports today.

### 10. 🟢 Nit: dry-run behaviour in publish is incomplete

**Where:** lines 452 and 1219-1223.

**What is unclear:**

- Whether the step that records `refused` after a failed check is also skipped in `dry-run`.
- Why the publish job still creates a write-scoped App token in `dry-run`.

**Recommendation:** State that publish makes no GitHub writes at all in `dry-run`, including refused attempts. Optionally say why it still needs the token, for example for the branch and PR lookups.

### 11. 🟢 Nit: "the fix artifact exists" as a job condition

**Where:** line 1384.

**What is unclear:** A GitHub `if:` expression cannot test whether an artifact exists, so the reader cannot tell how this condition works.

**Recommendation:** Name the mechanism, such as an output of the fix job or a `needs.fix.result` check.

### 12. 🟢 Nit: "the user" chose and accepted things

**Where:** lines 620, 668, 686, 714 and 762.

**What is unclear:** A reader of the design document does not know who "the user" is. This matters most for the accepted security risk at line 762, where the reader cannot tell who owns that risk.

**Recommendation:** Name the role (the maintainer, the security owner, or the author) and point to the decision ID.

### 13. 🟢 Nit: decision and finding IDs from other documents are not defined

**Where:**

- U-10 (lines 921 and 1468);
- U-1 to U-21 (line 803);
- H-51 (line 755);
- P-1, P-3, P-5 and D-2, D-5, D-19 (line 805).

**What is unclear:** These IDs point into documents the reader cannot open (see finding 3), and the document does not say what they mean.

**Recommendation:** Give a one-line meaning beside each ID, or drop the ID where the surrounding sentence already says it, as it does for U-10.

### 14. 🟢 Nit: small undefined terms

**Where and what:**

- **"Bob desktop"** (lines 107 and 648): not explained.
- **`createRoutedAgentStep`** (line 320): needs a one-line meaning.
- **The Mend scope.** The `--scope …` placeholder, and how `VULN_BOT_MEND_PROJECT` relates to the existing `MEND_PRODUCTNAME` (lines 1357 and 1457-1458).
- **`PRINT_EXIT_GRACE_MS`** (line 1293).
- **Two different bob start commands.** The Technical Plan starts bob as `bob acp --accept-license --disable-mcp` (line 315), but the shipped `acp.json` uses `node …/bob.js acp … --log-level warn` (lines 1307-1309).

**Recommendation:** Add a short explanation beside each. Make the two bob start commands match, or say that the Technical Plan line is shorthand.

### 15. 🟢 Nit: why turning off the Gradle daemon matters for the token

**Where:** lines 280-283.

**What is unclear:** The document says no daemon is running when the token is created, but not what the threat is. The reader has to infer it: a daemon started by repository code could outlive the scan and read the token.

**Recommendation:** Add that clause.

## Verdict

There are no Blockers. The main problems are:

- an internal contradiction about how failed, timed-out and unstarted bob sessions are recorded (finding 1);
- a contradiction about whether a fixer other than an ACP agent is supported (finding 2);
- missing definitions and broken links for pi, review-bot and ACP, which the architecture depends on (findings 3-5);
- a goal metric, G-4, that nothing computes (finding 6).
