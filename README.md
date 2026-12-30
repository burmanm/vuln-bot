# vuln-bot

vuln-bot tracks the known vulnerabilities in a repository's dependencies as
GitHub issues, and opens PRs that fix them. It works like Dependabot security
updates, but reads Mend, the scanner the company uses for compliance.

Every night, a workflow in the target repository:

1. scans the default branch with the Mend CLI;
2. keeps one GitHub issue per vulnerability ID at High or Critical severity,
   matched to the scan: it opens, reopens and closes them;
3. has an ACP agent (IBM's `bob`) make the dependency change for every
   vulnerability that Mend lists a fix for and that no open bot PR covers,
   in a job whose GitHub token can only read the repository;
4. opens one PR with a `Fixes #N` line for each issue the change fixes.

It can also read the repository's Dependabot alerts next to Mend's findings.
Where Dependabot has already made the change, vuln-bot checks it and puts it
into its own PR without the agent ([Dependabot alerts](docs/installing.md#dependabot-alerts-optional)).

It can track its findings as code scanning alerts in GitHub's Security tab
instead of issues ([Code scanning alerts](docs/installing.md#code-scanning-alerts-instead-of-issues-optional)).

It can also scan the container images a repository ships with osv-scanner, keep
one issue per vulnerable image version, and update the tag or the Helm chart
to a patch or minor release that it has scanned
([Images](docs/installing.md#images-optional)).

A person reviews and merges every PR. If the next scan still reports a
vulnerability, vuln-bot reopens its issue.

The bookkeeping and every GitHub write are plain TypeScript; the agent only
chooses the version and changes the build. vuln-bot runs the repository's own
[checks](docs/installing.md#checks) on the change before it opens a PR, and can
give [CI failures](docs/installing.md#ci-failures-optional) on that PR back to
the agent once. The stages run as the `/vuln-bot` command of a pi package
(`pi-vuln/`), started by the composite action in `action/`.

- Design: [docs/designs/vuln-bot.md](docs/designs/vuln-bot.md)
- Installing it in a repository: [docs/installing.md](docs/installing.md)
- Conventions for contributors and agents: [AGENTS.md](AGENTS.md)

## Layout

| Path | What |
| --- | --- |
| `src/core/` | Schemas, markers, rendering, SARIF and the two planners (issues, alerts): pure, no pi, GitHub or process APIs |
| `src/sources/mend.ts` | The Mend report reader |
| `src/sources/dependabot.ts` | The Dependabot alerts, and merging them with Mend's findings |
| `src/sources/images.ts`, `osv.ts` | The shipped images: scanning, and choosing their updates |
| `src/ecosystems/` | Gradle, Go, npm and Helm detection and their prompt paragraphs |
| `src/github/` | The GitHub client, repository operations, and a fetch-level fake for tests |
| `src/agent/` | The ACP runner, the fix prompt and result parsing |
| `src/stages/` | The plan, fix and publish stages, trying Dependabot's PRs (`dependabot-updates.ts`), the repository's checks (`checks.ts`), and a PR whose CI failed (`plan-ci.ts`, `correct.ts`) |
| `src/cli/` | The CLI and the pi launcher |
| `pi-vuln/` | The pi package with the `/vuln-bot` command |
| `agent/` | The default agent directory (`settings.json`, `acp.json`) |
| `action/action.yml` | The composite action |
| `workflows/vuln-bot.yml` | The reference workflow, copied into each target repository |

## Development

```bash
npm ci --ignore-scripts
```

```bash
npm run typecheck
```

```bash
npm test
```

Tests use no network and no model. A stage can be run locally without pi,
for debugging:

```bash
VULN_BOT_TOKEN=… node src/cli/main.ts plan --mode dry-run --repo owner/name --sha <commit> --report mend-results.json --runs-dir /tmp/vuln-bot-runs
```
