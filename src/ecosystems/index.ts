/**
 * The ecosystems of a repository (item 52): each one's prompt paragraph, for
 * those found in the checkout. A repository may have several (Mission
 * Control has Go, npm and Helm).
 */
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { gradleParagraph, isGradle } from "./gradle.ts";

const goParagraph = `This repository has Go modules. A module's version is set in \`go.mod\`; a repository may have several \`go.mod\` files, and each one that resolves the vulnerable version must change.

- Raise a module with \`go get <module>@<version>\` in the directory of its \`go.mod\`, then run \`go mod tidy\`. vuln-bot runs it again in each module you changed. Commit-worthy changes are in \`go.mod\` and \`go.sum\` only, unless the new version needs a change in the code.
- A \`replace\` directive or a \`vendor/\` directory overrides \`go.mod\`; change those too when they apply.
- An indirect module can be raised directly, without updating the module that brings it in.
- A vulnerability in the Go standard library is fixed by the \`go\` or \`toolchain\` line, and by the Go version of the build images.

Check the result in each module you changed: \`go list -m all\` shows the versions, and \`go build ./...\` and \`go vet ./...\` must pass. \`go vet\` also compiles the tests.`;

const npmParagraph = `This repository has npm packages. A version is set in \`package.json\` and resolved in the lockfile next to it; a repository may have several.

- Use the package manager whose lockfile is there (\`package-lock.json\`, \`yarn.lock\` or \`pnpm-lock.yaml\`), and let it write the lockfile.
- Raise a transitive package by updating the package that brings it in, or with \`overrides\` (npm, pnpm) or \`resolutions\` (yarn). \`npm explain <package>\` shows who asks for it, and for which range.

Check the result with the package manager's \`ls\` or \`why\` command, then with the package's production build (usually \`npm run build\`). Unit tests alone are not enough: they may not load the modules that the build resolves.`;

const helmParagraph = `This repository has Helm charts. A subchart's version is set under \`dependencies\` in \`Chart.yaml\` and locked in \`Chart.lock\`; image tags are often pinned in \`values.yaml\`.

- After changing a dependency's version, run \`helm dependency update <chart directory>\` so that \`Chart.lock\` matches. Leave downloaded chart archives out of the change unless the repository already tracks them.
- Compare the subchart's default values between the two versions, and change \`values.yaml\` where a value this repository sets was renamed or removed.

Check the result with \`helm template\` before and after the change.`;

/** Whether the file is at the root or one directory below it. */
function hasNearRoot(root: string, file: string): boolean {
  if (existsSync(join(root, file))) return true;
  return readdirSync(root, { withFileTypes: true }).some((d) => d.isDirectory() && !d.name.startsWith(".") && d.name !== "node_modules" && existsSync(join(root, d.name, file)));
}

const ECOSYSTEMS: ReadonlyArray<{ name: string; detect: (root: string) => boolean; paragraph: string }> = [
  { name: "Gradle", detect: isGradle, paragraph: gradleParagraph },
  { name: "Go", detect: (root) => existsSync(join(root, "go.mod")), paragraph: goParagraph },
  { name: "npm", detect: (root) => hasNearRoot(root, "package.json"), paragraph: npmParagraph },
  { name: "Helm", detect: (root) => hasNearRoot(root, "Chart.yaml"), paragraph: helmParagraph },
];

export const ECOSYSTEM_NAMES = ECOSYSTEMS.map((e) => e.name);

export function detectEcosystems(root: string): Array<{ name: string; paragraph: string }> {
  return ECOSYSTEMS.filter((e) => e.detect(root)).map(({ name, paragraph }) => ({ name, paragraph }));
}
