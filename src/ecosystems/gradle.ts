/**
 * The Gradle ecosystem (item 12): how to recognise a Gradle repository, and
 * the prompt paragraph that tells the agent where Gradle sets versions.
 * Another ecosystem (Go) adds a module like this one; the planner and the
 * publisher do not change (G-8).
 */
import { existsSync } from "node:fs";
import { join } from "node:path";

const ROOT_FILES = ["settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"] as const;

/** A repository is Gradle when its root has a settings or build script. */
export function isGradle(root: string): boolean {
  return ROOT_FILES.some((name) => existsSync(join(root, name)));
}

export const gradleParagraph = `This is a Gradle build. A dependency's version may be set in any of these places, and every one that applies must change:

- \`gradle.properties\` (a version property used by the build scripts);
- \`build.gradle\` / \`build.gradle.kts\` \`dependencies\` blocks, \`constraints\` blocks and \`resolutionStrategy\` (\`force\`, \`eachDependency\`) in any project;
- \`buildscript\` blocks and plugin classpaths, which resolve separately from the projects' own dependencies;
- version catalogs (\`gradle/libs.versions.toml\` or another \`*.versions.toml\`).

A transitive dependency can be raised with a constraint or a \`resolutionStrategy\` rule in the project that brings it in. Check the result with \`dependencies\` or \`dependencyInsight\` (for example \`./gradlew :<project>:dependencyInsight --dependency <name> --configuration runtimeClasspath\`) for each project that brings the library in.`;
