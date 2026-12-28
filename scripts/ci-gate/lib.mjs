/**
 * The rules of CI's gate (#1543): the `ci-ok` job, the one check the ruleset
 * of `main` requires, and of the `changes` and `other-workflows` jobs it needs.
 * `jobs.mjs`, `docs-only.mjs` and `other-workflows.mjs` are the CLIs the three
 * jobs run, and `cancel-closed.mjs` the one of the workflow that ends a closed
 * pull request's runs; this module holds the rules, so the tests drive them on
 * plain values.
 *
 * Every rule fails closed. A job that did not succeed fails the gate whatever
 * the reason, a job of the workflow the gate does not wait for fails it too,
 * and so does another workflow's run that cannot be read in time. One failure
 * alone is waited out: a job no runner was found for, which
 * `rerun-no-runner.mjs` starts again. A difference
 * that cannot be read, or holds a file that is not on the list of prose, runs
 * every job.
 *
 * Zero runtime dependencies — no imports at all.
 */

/**
 * The jobs that may be skipped, because another job of the gate decides
 * whether the skip was right: `ui-checks` passes over a skipped
 * `ui-checks-project` only when no UI project is affected.
 */
export const MAY_SKIP = Object.freeze(['ui-checks-project']);

/**
 * The jobs that run on a pull request only, so a push to `main` skips them. On
 * a pull request a skipped one fails the gate like any other.
 */
export const PULL_REQUEST_ONLY = Object.freeze(['gitleaks']);

/** The job that says whether the pull request changes prose alone (`docs-only.mjs`). */
export const CHANGES_JOB = 'changes';

/** That job's output; only the string `true` lets the jobs below be skipped. */
export const DOCS_ONLY_OUTPUT = 'docs-only';

/**
 * The jobs that read no file {@link isProse} accepts, so a pull request that
 * changes prose alone skips them. A skipped one passes the gate only when
 * {@link CHANGES_JOB} succeeded and said so.
 */
export const SKIPPED_FOR_DOCS = Object.freeze([
  'coverage-shard',
  'coverage',
  'stable-surface',
  'docker-smoke',
  'wire-suite',
  'conformance-matrix',
  'portal-smoke',
  'ceremony-smoke',
  'proxy-headers',
  'console-smoke',
]);

/**
 * Where prose lives: the Markdown at the root and under `docs/`, the pages of
 * the docs site, and the instructions for coding agents. Not every Markdown
 * file: a package's README is packed or tested with the package, and an
 * `api-report.md` is generated from its code. A test that reads a file these
 * patterns match must run in the `docs-checks` job, or the file goes into
 * {@link CHECKED_WITH_CODE}.
 */
const PROSE = Object.freeze([
  /^[^/]+\.md$/,
  /^docs\/(?:[^/]+\/)*[^/]+\.md$/,
  /^apps\/docs-site\/src\/content\/docs\/(?:[^/]+\/)*[^/]+\.mdx?$/,
  /^\.claude\/(?:agents|skills)\/(?:[^/]+\/)*[^/]+\.md$/,
]);

/**
 * The pages among them that the unit tests of an app or a library compare with
 * its code, or generate from it. Those tests run in `coverage`, so a change to
 * one of these pages runs everything.
 */
export const CHECKED_WITH_CODE = Object.freeze([
  'apps/docs-site/src/content/docs/operate/consoles.md',
  'apps/docs-site/src/content/docs/operate/keycloak-migration.md',
  'apps/docs-site/src/content/docs/reference/account-api.md',
  'apps/docs-site/src/content/docs/reference/admin-permissions.md',
  'apps/docs-site/src/content/docs/reference/api-conventions.md',
  'apps/docs-site/src/content/docs/reference/events.md',
  'apps/docs-site/src/content/docs/reference/interaction-api.md',
  'apps/docs-site/src/content/docs/reference/problem-types.md',
  'apps/docs-site/src/content/docs/reference/security-operations.md',
  'apps/docs-site/src/content/docs/reference/ssf-events.md',
  'docs/spec-pin-log.md',
]);

/** The conclusions of another workflow's run that let a pull request through. */
const PASSING = new Set(['success', 'skipped', 'neutral']);

const JOB_KEY = /^ {2}([A-Za-z_][\w-]*):\s*(?:#.*)?$/;

/**
 * The job ids of a workflow, in file order. The file is read line by line, not
 * parsed as YAML: under `jobs:`, a line indented by two spaces is a job's key
 * or a comment, and anything else there is refused rather than passed over.
 *
 * @param {string} text the workflow file's contents
 * @returns {string[]}
 * @throws Error when the file has no `jobs:`, or a line that cannot be read
 */
export function jobsOf(text) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((line) => /^jobs:\s*(?:#.*)?$/.test(line));
  if (start === -1) throw new Error('the workflow has no `jobs:` line');
  const jobs = [];
  for (const line of lines.slice(start + 1)) {
    if (/^\s*(?:#.*)?$/.test(line) || /^ {3}/.test(line)) continue;
    if (/^\S/.test(line)) break;
    const key = JOB_KEY.exec(line);
    if (key === null) throw new Error(`cannot read a job from the line "${line}"`);
    jobs.push(key[1]);
  }
  if (jobs.length === 0) throw new Error('the workflow has no job');
  return jobs;
}

/**
 * Whether a file is prose that no job of {@link SKIPPED_FOR_DOCS} reads.
 *
 * @param {string} path relative to the repository root
 * @returns {boolean}
 */
export function isProse(path) {
  return PROSE.some((pattern) => pattern.test(path)) && !CHECKED_WITH_CODE.includes(path);
}

const RAW_ENTRY = /^:(\d{6}) (\d{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z])\d*$/;
const REGULAR_FILE = '100644';
const NO_FILE = '000000';

/**
 * What keeps a difference from being prose alone. Only an edit of a prose
 * file, or a new one, is prose: a deleted or renamed page can be named by a
 * file no docs check reads, and a symbolic link reaches any file.
 *
 * @param {string} raw the output of `git diff --raw -z --no-renames`
 * @returns {string[]} one reason per change that is not prose; empty when the
 *   difference is prose alone
 * @throws Error when the output cannot be read, or names no change
 */
export function notProse(raw) {
  const fields = raw.split('\0');
  if (fields.pop() !== '' || fields.length === 0 || fields.length % 2 !== 0) {
    throw new Error('the difference is empty or cut off');
  }
  const reasons = [];
  for (let index = 0; index < fields.length; index += 2) {
    const entry = RAW_ENTRY.exec(fields[index]);
    const path = fields[index + 1];
    if (entry === null || path === '')
      throw new Error('the difference holds a line of another form');
    const [, before, after, status] = entry;
    const edited = status === 'M' && before === REGULAR_FILE && after === REGULAR_FILE;
    const added = status === 'A' && before === NO_FILE && after === REGULAR_FILE;
    if (!isProse(path)) reasons.push(`${path} is not on the list of prose`);
    else if (!edited && !added) reasons.push(`${path} is not a plain edit or a new file`);
  }
  return reasons;
}

/**
 * What the jobs of the gate's own workflow say against it.
 *
 * @param {Record<string, { result: string, outputs?: Record<string, string> }>} needs the job's `needs` context
 * @param {readonly string[]} jobs every job of the workflow ({@link jobsOf})
 * @param {string} gate the gate's own job id
 * @param {string} event the name of the event that started the workflow
 * @returns {string[]} one sentence per problem; empty when every job passed
 */
export function jobProblems(needs, jobs, gate, event) {
  if (!jobs.includes(gate)) return [`the workflow has no job \`${gate}\``];
  const problems = jobs
    .filter((job) => job !== gate && !Object.hasOwn(needs, job))
    .map((job) => `\`${job}\` is not in the \`needs\` of \`${gate}\`: add it there`);
  const changes = Object.hasOwn(needs, CHANGES_JOB) ? needs[CHANGES_JOB] : undefined;
  const docsOnly =
    event === 'pull_request' &&
    changes?.result === 'success' &&
    changes.outputs?.[DOCS_ONLY_OUTPUT] === 'true';
  const maySkip = [
    ...MAY_SKIP,
    ...(event === 'pull_request' ? [] : PULL_REQUEST_ONLY),
    ...(docsOnly ? SKIPPED_FOR_DOCS : []),
  ];
  for (const [job, { result }] of Object.entries(needs)) {
    if (result === 'success') continue;
    if (result === 'skipped' && maySkip.includes(job)) continue;
    problems.push(`\`${job}\` ended as ${result}`);
  }
  return problems;
}

/**
 * The platforms crypto-native.yml builds the native binding on. The two Linux
 * ones are built through the auth-server image's builder stage; the others on
 * the machine itself, which reads the package alone.
 */
export const NATIVE_LEGS = Object.freeze([
  { target: 'linux-x64-gnu', os: 'ubuntu-26.04', reproducible: 'require', image: true },
  { target: 'linux-arm64-gnu', os: 'ubuntu-24.04-arm', reproducible: 'require', image: true },
  { target: 'darwin-arm64', os: 'macos-15', reproducible: 'report', image: false },
  { target: 'win32-x64-msvc', os: 'windows-2025', reproducible: 'report', image: false },
]);

/**
 * What a build on the machine itself reads: the package, the workflow that runs
 * it, and what the install takes the build's command-line tool from.
 */
const HOST_BUILD = Object.freeze([
  /^libs\/core\/crypto-native\//,
  /^\.github\/workflows\/crypto-native\.yml$/,
  /^scripts\/ci-gate\/(?:lib|native-legs)\.mjs$/,
  /^pnpm-(?:lock|workspace)\.yaml$/,
]);

/** The files of the package no build of the binding reads. */
const NOT_BUILT = Object.freeze([
  /^libs\/core\/crypto-native\/src\/[^/]+\.ts$/,
  /^libs\/core\/crypto-native\/(?:README\.md|\.gitignore|tsconfig[^/]*\.json|vitest\.config\.mts)$/,
]);

/**
 * The platforms to build in this run. A pull request that changes no file the
 * build on macOS and Windows reads leaves those two out: the image's
 * Dockerfile, the shared vectors and the package's TypeScript cannot change
 * their bytes, and a macOS machine can take longer to get than the build.
 *
 * @param {readonly string[] | null} changed the files a pull request changes; null for every other
 *   run (a push to `main`, a release tag, one by hand) and for a difference that cannot be read
 * @returns {readonly (typeof NATIVE_LEGS)[number][]}
 */
export function nativeLegs(changed) {
  const everywhere =
    changed === null ||
    changed.length === 0 ||
    changed.some(
      (path) =>
        HOST_BUILD.some((pattern) => pattern.test(path)) &&
        !NOT_BUILT.some((pattern) => pattern.test(path))
    );
  return everywhere ? NATIVE_LEGS : NATIVE_LEGS.filter(({ image }) => image);
}

/**
 * How often a run may start in all when no runner is found for a job of it.
 */
export const MAX_RUN_ATTEMPTS = 3;

/**
 * Whether a run failed only because no runner was found for a job, as
 * happens when the hosted macOS machines are taken: the service gives up after
 * about 15 minutes and cancels the job, which then has no runner and not one step. The run ends
 * as `failure`; one that a newer push or a person cancelled ends as
 * `cancelled`, and its jobs may look the same. A job that ran and did not pass
 * is a real failure, whatever the others did.
 *
 * @param {{ status: string, conclusion: string | null }} run
 * @param {readonly { conclusion: string | null, runner_id: number | null, steps?: readonly unknown[] }[]} jobs
 *   the jobs of its latest attempt
 * @returns {boolean}
 */
export function lackedRunner(run, jobs) {
  if (run.status !== 'completed' || run.conclusion !== 'failure') return false;
  const ended = jobs.filter(({ conclusion }) => !PASSING.has(conclusion));
  return (
    ended.length > 0 &&
    ended.every(
      ({ conclusion, runner_id: runner, steps }) =>
        conclusion === 'cancelled' && !runner && (steps ?? []).length === 0
    )
  );
}

/**
 * Where the other workflows of a pull request stand: the latest run of each,
 * among the runs of its head commit. A workflow whose path filter the pull
 * request does not match has no run, and is not waited for.
 *
 * @param {readonly { id: number, workflow_id: number, run_number: number, path: string,
 *   status: string, conclusion: string | null, startsAgain?: boolean }[]} runs `startsAgain` marks
 *   a failed run that `rerun-no-runner.mjs` starts again, which is waited for
 * @param {number} ownRunId this CI run
 * @returns {{ pending: string[], failed: string[], passed: string[] }}
 * @throws Error when this CI run is not listed: the list is not this pull
 *   request's, or not complete
 */
export function otherWorkflows(runs, ownRunId) {
  const own = runs.find((run) => run.id === ownRunId);
  if (own === undefined) throw new Error('the list of runs does not hold this run');
  /** @type {Map<number, (typeof runs)[number]>} */
  const latest = new Map();
  for (const run of runs) {
    if (run.workflow_id === own.workflow_id) continue;
    const known = latest.get(run.workflow_id);
    if (known === undefined || run.run_number > known.run_number) latest.set(run.workflow_id, run);
  }
  const standing = { pending: [], failed: [], passed: [] };
  for (const { path, status, conclusion, startsAgain } of latest.values()) {
    if (status !== 'completed' || startsAgain === true) standing.pending.push(path);
    else if (PASSING.has(conclusion)) standing.passed.push(path);
    else standing.failed.push(`${path} ended as ${conclusion}`);
  }
  return standing;
}

/**
 * Wait until every other workflow of the pull request has passed, or one has
 * failed. A list that cannot be read is asked for again until the time is up.
 *
 * @param {object} options
 * @param {() => Promise<Parameters<typeof otherWorkflows>[0]>} options.list reads the runs of the head commit
 * @param {number} options.ownRunId
 * @param {number} options.maxWaitMs
 * @param {number} options.intervalMs
 * @param {(ms: number) => Promise<unknown>} options.sleep
 * @param {() => number} options.now
 * @param {(line: string) => void} options.log
 * @returns {Promise<string[]>} one sentence per problem; empty when all passed
 */
export async function waitForOtherWorkflows({
  list,
  ownRunId,
  maxWaitMs,
  intervalMs,
  sleep,
  now,
  log,
}) {
  const deadline = now() + maxWaitMs;
  for (;;) {
    let waitingFor;
    try {
      const { pending, failed, passed } = otherWorkflows(await list(), ownRunId);
      if (failed.length > 0) return failed;
      if (pending.length === 0) {
        for (const path of passed) log(`${path} passed`);
        return [];
      }
      waitingFor = `${pending.join(', ')} to end`;
    } catch (error) {
      waitingFor = `the runs of this commit (${error.message})`;
    }
    if (now() + intervalMs > deadline) return [`gave up waiting for ${waitingFor}`];
    log(`waiting for ${waitingFor}`);
    await sleep(intervalMs);
  }
}

/** The events whose runs belong to a pull request: its workflows, and CodeQL's default setup. */
const PULL_REQUEST_EVENTS = new Set(['pull_request', 'dynamic']);

/**
 * The runs a closed pull request leaves behind. GitHub empties a run's list of
 * pull requests when one closes, so they are found by the branch and the
 * repository it came from. A run started after the close is a reopened pull
 * request's.
 *
 * @param {readonly { id: number, event: string, status: string, created_at: string,
 *   head_branch: string | null, head_repository: { full_name: string } | null }[]} runs
 * @param {{ branches: readonly string[], repository: string, closedAt: string, ownRunId: number }} closed
 *   the names the pull request's runs carry as their branch, the repository of
 *   its branch, when it closed, and the run that asks
 * @returns {number[]} the ids of the runs to end
 */
export function runsToCancel(runs, { branches, repository, closedAt, ownRunId }) {
  const closed = Date.parse(closedAt);
  if (Number.isNaN(closed)) throw new Error(`"${closedAt}" is no time`);
  return runs
    .filter(
      (run) =>
        run.id !== ownRunId &&
        run.status !== 'completed' &&
        PULL_REQUEST_EVENTS.has(run.event) &&
        branches.includes(run.head_branch) &&
        run.head_repository?.full_name === repository &&
        Date.parse(run.created_at) <= closed
    )
    .map((run) => run.id);
}
