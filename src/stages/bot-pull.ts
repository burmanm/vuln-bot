/** The bot PR a correction is for, and whether vuln-bot may still push to it (C-4). Both the plan and the publish job look. */
import { BRANCH_PREFIX, decodePrMarker, isCiComment } from "../core/markers.ts";
import type { PrMarker } from "../core/schemas.ts";
import type { PullInfo, Repo } from "../github/repo.ts";

/** The fix job's checkout has the PR's commits and the scanned one (`fetch-depth` in the workflow). */
const MAX_COMMITS = 4;

/** Why there is nothing to do. */
export class Nothing extends Error {}

const isBot = (login: string): boolean => login.endsWith("[bot]");

/** The PR and its marker, when vuln-bot may push to it (C-4). */
export async function untouchedPull(repo: Repo, pr: number | string, retry: boolean): Promise<{ pull: PullInfo; marker: PrMarker }> {
  const number = typeof pr === "number" ? pr : (await repo.findOpenPr(pr))?.number;
  if (number === undefined) throw new Nothing(`no open PR from ${pr}`);
  const pull = await repo.getPull(number);
  const no = (why: string) => new Nothing(`PR #${number} ${why}`);
  if (pull.state !== "open") throw no("is not open");
  if (!pull.sameRepo || !pull.headRef.startsWith(BRANCH_PREFIX) || !isBot(pull.author)) throw no("is not vuln-bot's");
  const marker = decodePrMarker(pull.body);
  if (marker === undefined) throw no("has no vuln-bot marker");
  const commits = await repo.pullCommits(number);
  if (commits.length === 0 || commits.some((c) => !isBot(c.author))) throw no("has a commit from someone else, so it is left to them");
  if (commits.length > MAX_COMMITS) throw no(`has more than ${MAX_COMMITS} commits`);
  if (commits[0]!.parents.length !== 1 || commits[0]!.parents[0] !== marker.scanSha) throw no("is no longer on the commit that was scanned");
  if (!retry) {
    if (commits.length > 1) throw no("has already been corrected once");
    if ((await repo.comments(number)).some((c) => isBot(c.author) && isCiComment(c.body))) throw no("has already been through a correction");
  }
  return { pull, marker };
}
