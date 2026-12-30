/**
 * Starts `delurio replay`, for `graphs:replay`, `ui-checks:replay` and `ui-checks:gallery` (#565, #566, #568, #567).
 *
 * delur.io walks a few replays of a workspace at once, and so many an hour. Two pull requests whose CI
 * runs meet pass that together, and delurio then refuses the second at once: nothing was replayed, and
 * nothing is wrong with the change. So a refused replay is asked for again until there is a place, for
 * as long as `patience` says, and only then does it fail as delurio does. A replay that could not run
 * for another reason, such as a connection to delur.io that broke, is started again as often as
 * `retries` says. One that ran and did not match never is.
 *
 * delurio 0.29.0 can also stay after its last result, with every report written and deaf to signals: it
 * does after each replay of `core.token`, the largest flow. A caller that knows which reports it waits
 * for says so (`reported`), and a delurio that stays longer than `grace` after them is ended.
 */
import { type ChildProcess, spawn } from 'node:child_process';
import { once } from 'node:events';
import { statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

/** delurio's code for a replay that could not run. */
const COULD_NOT_RUN = 2;
/** The code of a replay whose reports are all written, and that had to be ended; delurio has none like it. */
export const ENDED_AFTER_REPORTS = 3;
/** What delurio says when the workspace has no place left (LIMIT_REACHED). */
const NO_PLACE = 'the workspace has as many replays at work';

/** The pinned delurio, as a command. */
export const DELURIO: readonly string[] = Object.freeze([
  process.execPath,
  join(
    dirname(
      createRequire(import.meta.url).resolve('@delurio/cli/package.json')
    ),
    'js/cli.js'
  ),
]);

export interface ReplayOptions {
  /** Where delurio reads the graphs. */
  readonly cwd?: string;
  /** What starts delurio, in place of the pinned one. */
  readonly command?: readonly string[];
  /** How long to wait for a place, in ms. */
  readonly patience?: number;
  /** How often to ask for one, in ms. */
  readonly every?: number;
  /** How often to start a replay again that could not run for another reason. */
  readonly retries?: number;
  /** Whether every report of the replay that started then (in ms) is written. */
  readonly reported?: (since: number) => boolean;
  /** How long delurio may stay once they are, in ms. */
  readonly grace?: number;
}

/** Whether a run that started then (in ms) wrote the last file of a flow's report. */
export function isReported(folder: string, since: number): boolean {
  const at = statSync(join(folder, 'coverage.json'), {
    throwIfNoEntry: false,
  })?.mtimeMs;
  return at !== undefined && at >= since;
}

/** Ends the process once `reported` was true for `grace` ms; gives back whether it had to, and how to stop looking. */
function endAfterReports(
  child: ChildProcess,
  reported: () => boolean,
  grace: number
) {
  const watch = { ended: false, stop: () => clearInterval(timer) };
  let since: number | undefined;
  const timer = setInterval(
    () => {
      if (!reported()) return;
      since ??= Date.now();
      if (Date.now() - since < grace) return;
      watch.ended = true;
      watch.stop();
      child.kill('SIGKILL');
    },
    Math.min(grace, 1000)
  );
  return watch;
}

/**
 * Runs `delurio replay` with the arguments, and gives its own code: 0 every step matched, 1 one did
 * not, 2 it could not run. {@link ENDED_AFTER_REPORTS} says that the reports are for the caller to judge.
 */
export async function replay(
  args: readonly string[],
  options: ReplayOptions = {}
): Promise<number> {
  const {
    cwd,
    command = DELURIO,
    patience = 10 * 60_000,
    every = 30_000,
    retries = 0,
    reported,
    grace = 30_000,
  } = options;
  const [file = '', ...before] = command;
  const until = Date.now() + patience;
  let left = retries;
  for (;;) {
    const since = Date.now();
    const child = spawn(file, [...before, 'replay', ...args], {
      cwd,
      stdio: ['inherit', 'inherit', 'pipe'],
    });
    let said = '';
    child.stderr.setEncoding('utf8').on('data', (text: string) => {
      said += text;
      process.stderr.write(text);
    });
    const watch =
      reported && endAfterReports(child, () => reported(since), grace);
    const [code] = (await once(child, 'close')) as [number | null];
    watch?.stop();
    if (watch?.ended) return ENDED_AFTER_REPORTS;
    if (code !== COULD_NOT_RUN) return code ?? COULD_NOT_RUN;
    const full = said.includes(NO_PLACE);
    if (full ? Date.now() + every > until : left-- <= 0) return code;
    const why = full
      ? 'for a place at delur.io'
      : 'and starting the replay again';
    console.error(`waiting ${Math.round(every / 1000)} seconds ${why}`);
    await sleep(every);
  }
}
