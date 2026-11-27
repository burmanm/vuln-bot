# vuln-bot

A nightly GitHub Actions bot: it scans the default branch with Mend, keeps one
GitHub issue per High or Critical vulnerability ID, has an ACP agent (IBM's
`bob`) make the dependency change, and opens a PR with `Fixes #N`. The design
is `docs/designs/vuln-bot.md`; decision IDs (U-, D-, R-) and item numbers
from its Detailed Implementation Plan are stable: cite them in commits and
code comments where a rule comes from the design.

## Conventions

- TypeScript run directly by Node (type stripping, Node >= 22.19). No build
  step. Only erasable syntax: no `enum`, no `namespace`, no parameter
  properties. Relative imports use the `.ts` extension.
- `npm run typecheck` and `npm test` (node:test) must pass before a commit.
- Dependencies are pinned exactly and installed with
  `npm ci --ignore-scripts`.
- Schemas use `typebox`.
- Tests never use the network or a real model. The ACP runner is tested with
  the scripted agent in `src/agent/acp/fake-agent.ts`, GitHub with the fetch
  fake in `src/github/fake.ts`.
- `src/core/` imports nothing from pi, GitHub or Node's process APIs. The
  planner and the publish stage import nothing from `src/sources/` or
  `src/ecosystems/` (G-8, `src/imports.test.ts`).
- Files copied from review-bot start with a comment naming the source file
  and the review-bot commit they were copied from. A fix to the original is
  copied over by hand.

## Rules

- Everything the fix job uploads is untrusted: the publish job checks it
  before it writes anything to GitHub.
- Only the publish job holds the GitHub App's write token.
- Never write an API key or token to a file, log or fixture.
