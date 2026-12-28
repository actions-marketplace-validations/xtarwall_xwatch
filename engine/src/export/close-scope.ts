/**
 * May this `xwatch check --upload` run close fixed findings? (AUTO-SEC-W13H item 2, review PR #50 finding 1)
 *
 * Record Ids carry no branch, so a run on any branch other than the default one would close the default branch's real
 * findings just because that branch deleted or changed the file. So closing happens only:
 *   - on the DEFAULT branch, as the CI says it (GitHub Actions: GITHUB_REF vs the event's repository.default_branch;
 *     GitLab: CI_COMMIT_BRANCH vs CI_DEFAULT_BRANCH), or
 *   - when the caller passes `--close-fixed` (they promise this run is the default branch's full check).
 * NEVER on a pull-request / merge-request run, not even with `--close-fixed`. An unknown CI, an unknown ref or a run
 * outside CI closes nothing without the flag (fail closed: Rules.md 1).
 *
 * On GitHub Actions and GitLab CI the event is an ALLOW-list (AUTO-SEC-W13H item 8), checked before the flag: only
 * push, schedule and workflow_dispatch (GitLab CI_PIPELINE_SOURCE push, schedule, web) may close, and only when the
 * scanned repo's HEAD is the commit the run is about (GITHUB_SHA / CI_COMMIT_SHA). workflow_run, issue_comment,
 * merge_group, external_pull_request_event, an unknown or missing event, a missing sha or an unreadable HEAD never
 * close, even with `--close-fixed` (a workflow_run on the default branch can check out a fork's PR commit).
 */
import { open } from "node:fs/promises";
import { git } from "../mcp/repo.ts";

export type Env = { [k: string]: string | undefined };
export type CloseScope = { ok: true } | { ok: false; why: string };

const HINT = "pass --close-fixed on your default branch's full run to close fixed findings";
const MAX_EVENT_BYTES = 8 * 1024 * 1024;

/** A pull-request / merge-request run on a CI we know, else undefined. */
export function pullRequestRun(env: Env): string | undefined {
  const ev = env.GITHUB_EVENT_NAME;
  if (env.GITHUB_ACTIONS === "true" && (ev === "pull_request" || ev === "pull_request_target")) return `a GitHub ${ev} run`;
  if (env.GITLAB_CI && (env.CI_PIPELINE_SOURCE === "merge_request_event" || env.CI_MERGE_REQUEST_IID)) return "a GitLab merge-request run";
  if (env.BITBUCKET_PR_ID) return "a Bitbucket pull-request run";
  if (env.TF_BUILD && (env.SYSTEM_PULLREQUEST_PULLREQUESTID || env.BUILD_REASON === "PullRequest")) return "an Azure Pipelines pull-request run";
  if (env.CIRCLE_PULL_REQUEST) return "a CircleCI pull-request run";
  if (env.BUILDKITE_PULL_REQUEST && env.BUILDKITE_PULL_REQUEST !== "false") return "a Buildkite pull-request run";
  if (env.CHANGE_ID && env.JENKINS_URL) return "a Jenkins pull-request run";
  return undefined;
}

async function githubDefaultBranch(path: string | undefined): Promise<string | undefined> {
  if (!path) return undefined;
  try {
    const fh = await open(path, "r");
    try {
      const st = await fh.stat();
      if (!st.isFile() || st.size > MAX_EVENT_BYTES) return undefined;
      const j = JSON.parse(await fh.readFile({ encoding: "utf8" })) as { repository?: { default_branch?: unknown } };
      const b = j?.repository?.default_branch;
      return typeof b === "string" && b !== "" ? b : undefined;
    } finally { await fh.close(); }
  } catch { return undefined; }
}

const GITHUB_CLOSING_EVENTS = new Set(["push", "schedule", "workflow_dispatch"]);
const GITLAB_CLOSING_SOURCES = new Set(["push", "schedule", "web"]);
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

/** The scanned repo's HEAD commit through the hardened git wrapper, or undefined (no commit, refused config, no git). */
async function headCommit(top: string): Promise<string | undefined> {
  try {
    const h = (await git(top, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])).trim().toLowerCase();
    return SHA_RE.test(h) ? h : undefined;
  } catch { return undefined; }
}

/** GitHub / GitLab: the event may close AND the scanned HEAD is the run's commit; else why not. Other CIs: undefined. */
async function ciGate(env: Env, top: string): Promise<string | undefined> {
  let what: string, sha: string | undefined;
  if (env.GITHUB_ACTIONS === "true") {
    const ev = env.GITHUB_EVENT_NAME;
    if (!ev || !GITHUB_CLOSING_EVENTS.has(ev)) return `a GitHub ${ev ? ev.slice(0, 40).replace(/[^\w-]/g, "?") : "(unknown event)"} run never closes findings (only push, schedule and workflow_dispatch on the default branch do)`;
    what = "GITHUB_SHA"; sha = env.GITHUB_SHA;
  } else if (env.GITLAB_CI) {
    const src = env.CI_PIPELINE_SOURCE;
    if (!src || !GITLAB_CLOSING_SOURCES.has(src)) return `a GitLab ${src ? src.slice(0, 40).replace(/[^\w-]/g, "?") : "(unknown source)"} pipeline never closes findings (only push, schedule and web on the default branch do)`;
    what = "CI_COMMIT_SHA"; sha = env.CI_COMMIT_SHA;
  } else return undefined;
  const want = sha?.trim().toLowerCase();
  if (!want || !SHA_RE.test(want)) return `${what} is not set, so the checked commit is unknown and nothing was closed`;
  const head = await headCommit(top);
  if (head !== want) return `the scanned repo's HEAD is not ${what} (the commit this run is about), so nothing was closed`;
  return undefined;
}

/** `top`: the scanned repo (its HEAD must be the CI run's commit). Required, so no caller can skip the commit check. */
export async function closeScope(env: Env, closeFixed: boolean, top: string): Promise<CloseScope> {
  const pr = pullRequestRun(env);
  if (pr) return { ok: false, why: `${pr} never closes findings (record Ids carry no branch, so it would close the default branch's)` };
  const gate = await ciGate(env, top); // before the flag: --close-fixed never overrides the event or commit check
  if (gate) return { ok: false, why: gate };
  if (closeFixed) return { ok: true };
  if (env.GITHUB_ACTIONS === "true") {
    const def = await githubDefaultBranch(env.GITHUB_EVENT_PATH);
    if (def && env.GITHUB_REF === `refs/heads/${def}`) return { ok: true };
    return { ok: false, why: def ? `this run is not on the default branch (${def}), so nothing was closed` : `the default branch is unknown, so nothing was closed (${HINT})` };
  }
  if (env.GITLAB_CI) {
    if (env.CI_COMMIT_BRANCH && env.CI_DEFAULT_BRANCH && env.CI_COMMIT_BRANCH === env.CI_DEFAULT_BRANCH) return { ok: true };
    return { ok: false, why: env.CI_DEFAULT_BRANCH ? `this run is not on the default branch (${env.CI_DEFAULT_BRANCH}), so nothing was closed` : `the default branch is unknown, so nothing was closed (${HINT})` };
  }
  return { ok: false, why: `this run's branch is not known to be the default one, so nothing was closed (${HINT})` };
}
