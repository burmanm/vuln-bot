# Installing vuln-bot in a repository

This guide sets vuln-bot up in a target repository. The design is
[designs/vuln-bot.md](designs/vuln-bot.md).

## 1. The GitHub App

vuln-bot opens PRs as a GitHub App, so that the PRs' own `pull_request`
workflows (the Mend check and CI) run. For a PR opened with a job's
`GITHUB_TOKEN`, GitHub holds them until a person approves them.

- **Permissions:** Contents, Pull requests and Issues: read and write. With
  the `alerts` tracker, Issues is not needed: leave out `permission-issues`
  in the workflow's App token step. An App the repository already has will do
  if it has these. Never
  give it the Workflows permission: vuln-bot must not be able to change
  `.github/`.
- **Installation:** install the App on the target repository.
- **A private vuln-bot repository:** its Settings → Actions → General →
  "Access" must allow the target repository to use its action.

### Without a GitHub App

When no App can be given these permissions, the publish job can use its own
`GITHUB_TOKEN`. vuln-bot finds its PRs by the `vuln-bot/` branch prefix, not
by author, so no code changes; only the workflow's publish job does:

```yaml
  publish:
    # Write in every mode: the publish stage writes nothing in dry-run.
    permissions:
      contents: write
      issues: write
      pull-requests: write
    steps:
      # No "GitHub App token" step.
      - name: Check out the scanned commit
        uses: actions/checkout@…
        with:
          ref: ${{ needs.scan-plan.outputs.sha }}
          token: ${{ github.token }}
          persist-credentials: true
      # … the two downloads, unchanged …
      - name: Publish
        uses: VULN_BOT_OWNER/vuln-bot/action@…
        with:
          stage: publish
          token: ${{ github.token }}
          app-slug: github-actions # the commit is made as github-actions[bot]
          # … the other inputs, unchanged …
```

- **Repository setting:** Settings → Actions → General → "Allow GitHub
  Actions to create and approve pull requests" must be on, or opening the PR
  fails.
- **CI on bot PRs:** GitHub holds the workflows of a PR opened with
  `GITHUB_TOKEN`. To run CI and the Mend check on a vuln-bot PR, a person with
  write access selects "Approve workflows to run" on it. There is no setting
  to approve them automatically; use an App for that.
- **Secrets and variables:** `VULN_BOT_APP_PRIVATE_KEY` and
  `VULN_BOT_APP_CLIENT_ID` are not needed.
- **What still holds:** `GITHUB_TOKEN` cannot change `.github/workflows`, and
  the fix job still has no write token.
- **Workflow tests:** `src/workflow.test.ts` checks the reference workflow,
  which uses an App. A copy changed this way fails its App and publish
  permission checks, as intended.

## 2. Secrets and variables

Secrets, in the target repository:

| Secret | Purpose |
| --- | --- |
| `VULN_BOT_APP_PRIVATE_KEY` | The App's private key; only the publish job uses it |
| `BOB_API_KEY` | bob's API key, dedicated to vuln-bot, with a provider spending limit where one is offered; only the fix job has it |
| The repository's Mend secrets | As its own Mend workflow uses them (for example `MEND_USER_KEY`, `MEND_EMAIL`, `MEND_PRODUCTNAME`) |

Variables:

| Variable | Purpose | Default |
| --- | --- | --- |
| `VULN_BOT_APP_CLIENT_ID` | The App's client ID (`create-github-app-token` no longer takes the App ID) | required |
| `VULN_BOT_MODE` | The mode of scheduled runs: `dry-run`, `issues` or `full`. Unset, scheduled runs skip | unset |
| `VULN_BOT_SEVERITY` | The lowest severity that gets an issue; images can have their own (`vulnBot.images.severity`) | `high` |
| `VULN_BOT_AGENT_DIR` | The repository's agent directory, merged over vuln-bot's default | none |

### The repository's agent directory (optional)

`VULN_BOT_AGENT_DIR` names a directory in the repository holding
`settings.json` and/or `acp.json`. Its `vulnBot` settings are merged over
the defaults key by key, and its agents over the default agents by name:

```json
{ "vulnBot": { "reviewers": ["octocat"], "commitPrefix": "chore(deps):", "limits": { "sessionMinutes": 45, "idleMinutes": 20 } } }
```

| Setting | Default |
| --- | --- |
| `vulnBot.fixer` | `bob`: the agent in `acp.json` the fix job starts |
| `vulnBot.commitPrefix` | `chore(deps):` |
| `vulnBot.reviewers` | none |
| `vulnBot.issueLabels` | none: labels for the issues vuln-bot opens, next to `vuln-bot`. Missing ones are created; issues that already exist are not relabelled |
| `vulnBot.tracker` | `issues`; `alerts` uses the Security tab, see [Code scanning alerts](#code-scanning-alerts-instead-of-issues-optional) |
| `vulnBot.dependabot` | `false`: read the open Dependabot alerts too, see [Dependabot alerts](#dependabot-alerts-optional) |
| `vulnBot.checks` | none: commands that must pass before a change becomes a PR, see [Checks](#checks) |
| `vulnBot.ci` | none: CI jobs whose failure on a bot PR goes back to bob, see [CI failures](#ci-failures-optional) |
| `vulnBot.limits.sessionMinutes` | 45, checks of the agent's work included |
| `vulnBot.limits.idleMinutes` | 20 |

In `acp.json`, `${ACTION_ROOT}` is the vuln-bot install, and a `command` of
`node` is the Node that runs vuln-bot.

### Checks

Agents do not always build what they change. List the commands that show a
dependency update works, and vuln-bot runs them itself:

```json
{ "vulnBot": { "checks": [
  { "name": "UI build", "directory": "ui", "run": "npm ci --ignore-scripts && npm run build", "minutes": 15 },
  { "name": "Go build", "paths": ["go.mod", "go.sum"], "run": "go build ./... && go vet ./..." }
] } }
```

| Field | What |
| --- | --- |
| `name` | Shown in the summary and in notes |
| `run` | A bash command. It passes when it exits with 0 |
| `directory` | Where it runs; the root by default |
| `paths` | The files and directories that make it run when they change; its `directory` by default |
| `minutes` | The time it may take, 10 by default |

- When one fails, the agent gets the output and one chance to correct its
  change. When one fails again, the agent's changes are dropped and its IDs are
  `not-fixed`.
- **Choose builds, not full test suites.** The PR's CI runs those, the time
  counts towards the session limit, and a test that fails now and then would
  drop good updates.
- **A check must install what it needs,** from the lockfile.
- **It gets no secrets.** Fetch private packages in the job's set-up steps, so
  that they come from a cache.
- A check that also fails without the change is not used in that run.
- `go mod tidy` needs no check: vuln-bot runs it in each module the agent
  changed.

## 3. The workflow

Copy [`workflows/vuln-bot.yml`](../workflows/vuln-bot.yml) to
`.github/workflows/vuln-bot.yml` in the target repository, then:

1. **Set the action's SHA.** Replace every
   `VULN_BOT_OWNER/vuln-bot/action@0000…` with the vuln-bot repository and
   the commit to run.
2. **Copy the Mend steps** from the repository's Mend workflow into the
   scan-plan job, replacing the steps marked `REPOSITORY`, with two changes:
   `--export-results "$RUNNER_TEMP/vuln-bot/mend-results.json"`, and no
   `--update`. Keep the same CLI, environment, scope and secrets. Download
   the CLI into `$RUNNER_TEMP`, not the checkout.
3. **Add the build set-up bob needs** to the fix job: the toolchain, test
   prerequisites and the environment variables its builds need. bob follows
   the repository's `AGENTS.md` for building and testing. Then list the
   [checks](#checks) that vuln-bot runs on its change.

4. **List the shipped images,** if the repository ships any: see
   [Images](#images-optional).

Files created by the set-up must be outside the checkout, or covered by
`.gitignore`: otherwise they end up in the patch, and a binary one makes the
publish job refuse it.

**Keep the repository's own Mend workflow.** It is the check that runs on
bot PRs and shows that the fixed IDs are gone.

### Dependabot alerts (optional)

vuln-bot can also read the repository's open Dependabot alerts. It merges them
with Mend's findings by ID, so a vulnerability both report has one issue.

1. Enable Dependabot alerts in the repository's settings, and Dependabot
   security updates too: where Dependabot has a PR that fixes an ID, vuln-bot
   puts that change into its own PR without starting the agent. With them off,
   the agent makes every change.
2. Give the scan-plan job `vulnerability-alerts: read` and
   `pull-requests: read`.
3. Set `vulnBot.dependabot` to `true` in the agent directory's `settings.json`.

- An alert has an issue when its severity is at or above `VULN_BOT_SEVERITY`,
  and fix work when GitHub names a patched version.
- An alert for a file under `.github/`, such as an action in a workflow, gets
  an issue but no PR: vuln-bot never changes that directory.
- Dismissing an alert on GitHub closes its issue in the next run, unless Mend
  reports the ID too.
- When the alerts cannot be read, the run fails and no issue changes.
- Merge vuln-bot's PR, not Dependabot's. CI on a Dependabot PR gets only the
  repository's Dependabot secrets, so steps that need an Actions secret fail
  there. Dependabot closes its PR when the update is on the default branch.
- vuln-bot checks a Dependabot change in `package-lock.json` and `go.mod`. An
  ID in another kind of manifest goes to the agent.

### Code scanning alerts instead of issues (optional)

With `vulnBot.tracker` set to `alerts`, vuln-bot opens no issues. Its findings
are alerts under Security → Code scanning, from the tool `vuln-bot`: one per
vulnerability ID and one per shipped image version.

1. **Check the licence.** A private or internal repository needs GitHub Code
   Security (Advanced Security). Without it the run fails with a 403.
2. **Change the scan-plan job's permissions:** `security-events: write` in
   place of `issues: write`. The other jobs stay as they are.
3. **Set** `"tracker": "alerts"` under `vulnBot` in the agent directory's
   `settings.json`.
4. **Use the Dependabot alerts too,** if you want them
   ([above](#dependabot-alerts-optional)). An ID with an open Dependabot alert
   is tracked by that alert and gets no code scanning alert. vuln-bot still
   opens its PR, and also takes changes that Dependabot has made for IDs below
   `VULN_BOT_SEVERITY`.
5. **Check the first upload.** Run `issues` mode twice. The second run must
   leave the same alerts open, with the same numbers.

What differs from issues:

- **Closing.** Merging a bot PR closes nothing. The alert closes when the next
  nightly run no longer finds the ID.
- **Won't fix.** Dismiss the alert. vuln-bot makes no PR for it until someone
  reopens it.
- **Retrying.** Run the workflow by hand with the IDs in `ids` and `retry` on.
  There is no label.
- **`ids`** limits only the fix work. The alerts always show the whole scan.
- **Attempts** are kept in `attempts.json` on the branch `vuln-bot-state`,
  which the publish job creates. Deleting it makes vuln-bot try blocked IDs
  again. A ruleset that covers every branch must let the publish token write
  to it.
- **A check that PRs link an issue** fails for bot PRs. Exclude `vuln-bot/**`
  from it.
- **Existing vuln-bot issues** are not touched. Close them by hand.

### CI failures (optional)

When CI fails on a bot PR, vuln-bot can give the failed jobs' logs to bob, and
push the correction to the same PR.

1. **List the jobs** under `vulnBot.ci` in the agent directory's
   `settings.json`, by workflow name. `*` matches anything:

   ```json
   { "vulnBot": { "ci": {
     "CI": ["Build UI image *", "Unit tests"],
     "UI tests": ["jest"]
   } } }
   ```

2. **Turn on the trigger:** in the workflow, uncomment `workflow_run` and list
   the same workflow names.
3. **Try it.** Run the workflow by hand from the default branch, with a bot
   PR's number in `pr` and the mode `dry-run`. The summary shows what it would
   push and the comment it would leave.

- **List steady jobs only,** such as builds and unit tests. Leave out:
  - the Mend scan: it also fails for IDs that have no fix yet;
  - end-to-end tests that sometimes fail by themselves.
- vuln-bot waits until all listed jobs are done. It ignores a failure that the
  default branch has too, and one in a set-up or login step.
- **One round per PR.** bob corrects an update, or undoes it so that the others
  can be merged. A comment on the PR says which. If CI fails again, a person
  has to look. For another round, run the workflow by hand with `pr` and
  `retry`.
- **A PR that a person has pushed to is left alone.**
- It works for 7 days after the PR was opened, as long as the run's artifacts
  are kept.
- [Without a GitHub App](#without-a-github-app), the correction does not start
  CI by itself.

### Images (optional)

vuln-bot can also scan the container images the repository ships, for example
through a Helm chart, and update their versions. Each shipped image version
with a vulnerability at the threshold gets one issue
(`IMAGE:GRAFANA:12.4.14`).

1. **Write the list.** In the scan-plan job, before the plan step, log in to
   the registries and write `$RUNNER_TEMP/vuln-bot/images.txt`: one image
   reference with a tag per line. Take it from the rendered chart, since
   values override the tags in subcharts.
2. **Pass it** to the plan step: `images: ${{ runner.temp }}/vuln-bot/images.txt`.
   The action then installs crane and osv-scanner, pinned by sha256.
3. **Say how each image is updated,** under `vulnBot.images` in the agent
   directory's `settings.json`:

```json
{
  "vulnBot": {
    "images": {
      "skip": ["registry.example.com/our/operator"],
      "components": {
        "grafana": {
          "images": ["docker.io/grafana/grafana"],
          "tags": [{ "file": "charts/values.yaml", "path": "grafana.image.tag" }],
          "chart": { "file": "charts/Chart.yaml", "dependency": "grafana" },
          "patch": "tag",
          "minor": "chart"
        }
      }
    }
  }
}
```

| Setting | Meaning |
| --- | --- |
| `severity` | The lowest severity that counts for images; `VULN_BOT_SEVERITY` when not set |
| `skip` | Repositories that are not scanned, such as the images this repository builds |
| `images` | The component's image repositories, without a tag |
| `tags` | Where the tag is pinned: a dotted `path` in a YAML `file`, or a `file` with one image reference per line |
| `chart` | The dependency in `Chart.yaml`, by its alias if it has one, whose `appVersion` is the image's version |
| `patch`, `minor` | How a release of that level is made: `tag`, `chart` or `none` |
| `edit` | `plain` (default): vuln-bot changes the pins itself. `agent`: bob does, for tags that other files repeat |
| `tagPattern` | A regular expression for tags that are not `X.Y.Z`, with the named groups `major` and `minor`, and optionally `prefix`, `patch` and `variant` |
| `note` | Shown in the issue when both levels are `none` |

- vuln-bot scans the newest patch release, then the newest minor one, and
  takes the first that removes a vulnerability and adds none. It never chooses
  a major release or a prerelease.
- An image in no component still gets an issue, but no update.
- An image that cannot be pulled or scanned fails the run, and no issue
  changes. Put images the job cannot pull in `skip`.
- The fix job needs `helm` if any component uses `chart`.

## 4. Rollout

1. Add the workflow and leave `VULN_BOT_MODE` unset, so scheduled runs skip.
2. Run the workflow by hand (Actions → vuln-bot → Run workflow), in order:
   1. `dry-run`: the job summary lists the High and Critical IDs; nothing on
      GitHub changes. bob still runs when a fix is listed, so the patch can be
      inspected in the `vuln-bot-fix` artifact.
   2. `issues`: one issue per ID, and the labels are created. A second
      `issues` run changes nothing.
   3. `full`, with `ids` set to one fixable ID: one PR with one `Fixes #N`.
      `session.json` in the `vuln-bot-fix` artifact shows how bob's session
      ended.
3. Once these and the design's E2E steps pass, set `VULN_BOT_MODE=full`.
4. After a week of nightly runs without errors, remove the `gradle` entry
   from `.github/dependabot.yml` and keep `github-actions`.

A manual run on a branch other than the default branch is always `dry-run`.

## 5. Day to day

- To retry a blocked ID (after `not-fixed`, `timed-out`, `refused`,
  `declined` or `not-fixed-after-merge`), add the label
  `vuln-bot/retry-update` to its issue. vuln-bot removes it once it records
  the next attempt. It also retries when the fix text changes.
- When a bot PR conflicts with the default branch, merge the default branch
  into it by hand; the job summary lists conflicting bot PRs.
- With the `alerts` tracker, see
  [what differs](#code-scanning-alerts-instead-of-issues-optional).
- To stop tracking an ID, add it to Mend's bypass list, and dismiss its
  Dependabot alert if there is one; vuln-bot has no "won't fix" state.
- Each run uploads its records (`vuln-bot-record-*`, 30 days) and the fix
  job's files (`vuln-bot-fix`, 7 days).

## 6. Rollback

- Unset `VULN_BOT_MODE`, set it to `dry-run`, or disable the workflow. Open
  issues and PRs stay as they are.
- To remove vuln-bot, delete the workflow file and the `vuln-bot` labels. With
  the `alerts` tracker, also delete the branch `vuln-bot-state` and vuln-bot's
  code scanning analyses. Nothing else is stored.
