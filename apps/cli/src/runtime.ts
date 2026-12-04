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
   * not kept. A CI job's log, a pipe and a file are not.
   */
  readonly stdoutIsTerminal: boolean;
  /** The time, in epoch milliseconds. */
  readonly now: () => number;
  /** Wait `ms` milliseconds. */
  readonly sleep: (ms: number) => Promise<void>;
}

/** The runtime of the `qauth` process. */
export function processRuntime(): Runtime {
  return {
    env: process.env,
    fetch: globalThis.fetch,
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    stdoutIsTerminal: process.stdout.isTTY === true,
    now: () => Date.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  };
}
