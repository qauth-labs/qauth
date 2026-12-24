/**
 * The rules of CI's gate (#1543): the `ci-ok` job, the one check the ruleset
 * of `main` requires, and the `other-workflows` job it needs. `jobs.mjs` and
 * `other-workflows.mjs` are the CLIs the two jobs run; this module holds the
 * rules, so the tests drive them on plain values.
 *
 * Every rule fails closed. A job that did not succeed fails the gate whatever
 * the reason, a job of the workflow the gate does not wait for fails it too,
 * and so does another workflow's run that cannot be read in time.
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
 * What the jobs of the gate's own workflow say against it.
 *
 * @param {Record<string, { result: string }>} needs the job's `needs` context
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
  const maySkip = event === 'pull_request' ? MAY_SKIP : [...MAY_SKIP, ...PULL_REQUEST_ONLY];
  for (const [job, { result }] of Object.entries(needs)) {
    if (result === 'success') continue;
    if (result === 'skipped' && maySkip.includes(job)) continue;
    problems.push(`\`${job}\` ended as ${result}`);
  }
  return problems;
}

/**
 * Where the other workflows of a pull request stand: the latest run of each,
 * among the runs of its head commit. A workflow whose path filter the pull
 * request does not match has no run, and is not waited for.
 *
 * @param {readonly { id: number, workflow_id: number, run_number: number, path: string,
 *   status: string, conclusion: string | null }[]} runs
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
  for (const { path, status, conclusion } of latest.values()) {
    if (status !== 'completed') standing.pending.push(path);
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
