/**
 * What a command reaches outside itself, so a test runs the CLI in process:
 * the environment, the network, the two output streams and the clock. Files
 * are read and written with `node:fs` directly.
 */
export interface Runtime {
  /** The environment the remote mode reads its settings and credentials from. */
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly fetch: typeof fetch;
  /** Write `text` to standard output, as it is. */
  readonly stdout: (text: string) => void;
  /** Write `text` to standard error, as it is. */
  readonly stderr: (text: string) => void;
  /**
   * Whether standard output is a terminal, where what is printed is seen and
   * not kept. A CI job's log, a pipe and a file are not, and a CI job has none
   * even when its runner gives the step a terminal.
   */
  readonly stdoutIsTerminal: boolean;
  /** The time, in epoch milliseconds. */
  readonly now: () => number;
  /** Wait `ms` milliseconds. */
  readonly sleep: (ms: number) => Promise<void>;
}

/** Variables that CI runners set in every job, for the ones that may not set `CI`. */
const CI_MARKERS = [
  'BUILDKITE',
  'JENKINS_URL',
  'TEAMCITY_VERSION',
  'TF_BUILD',
  'CODEBUILD_BUILD_ID',
] as const;

/** Whether the process runs in a CI job, whose log keeps what it prints. */
function isCiJob(env: Runtime['env']): boolean {
  const ci = env['CI']?.trim().toLowerCase() ?? '';
  return (
    !['', '0', 'false'].includes(ci) ||
    CI_MARKERS.some((name) => Boolean(env[name]))
  );
}

/** The runtime of the `qauth` process. */
export function processRuntime(): Runtime {
  return {
    env: process.env,
    fetch: globalThis.fetch,
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    stdoutIsTerminal: process.stdout.isTTY === true && !isCiJob(process.env),
    now: () => Date.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  };
}
