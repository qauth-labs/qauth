import type { FlowTestFailure } from './flow-test-errors';

/** Where a run is, as the console's server says (`server/flow-test-runs.ts`). */
export type FlowTestRunStep =
  | 'authorizing'
  | 'code_received'
  | 'exchanging'
  | 'finished'
  | 'failed';

export type StepState = 'done' | 'current' | 'stopped' | 'waiting';

/**
 * The state of steps 2 to 5 of a run: the steps before the one a failure
 * stopped are done, and those after it never came; otherwise the run's step
 * says how far it got.
 */
export function stepStates(
  step: FlowTestRunStep,
  failure: FlowTestFailure | null
): Record<2 | 3 | 4 | 5, StepState> {
  if (failure !== null) {
    // The realm's error comes back at sign-in; a refused answer at its check;
    // the console's checks at the exchange stop it, as the token endpoint does.
    const stopped = { authorization: 2, callback: 3, console: 4, token: 4 }[
      failure.stage
    ];
    const at = (n: number): StepState =>
      n < stopped ? 'done' : n === stopped ? 'stopped' : 'waiting';
    return { 2: at(2), 3: at(3), 4: at(4), 5: at(5) };
  }
  switch (step) {
    case 'authorizing':
      return { 2: 'current', 3: 'waiting', 4: 'waiting', 5: 'waiting' };
    case 'code_received':
    case 'exchanging':
      return { 2: 'done', 3: 'done', 4: 'current', 5: 'waiting' };
    case 'finished':
      return { 2: 'done', 3: 'done', 4: 'done', 5: 'done' };
    case 'failed':
      return { 2: 'waiting', 3: 'waiting', 4: 'waiting', 5: 'waiting' };
  }
}
