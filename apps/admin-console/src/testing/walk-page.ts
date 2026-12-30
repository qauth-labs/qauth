import type {
  WalkEvent,
  WalkPath,
} from '@qauth-labs/shared-testing/flow-walk-browser';

/** One way through a flow's screens: a walk's plan, and its name in the test's report. */
export interface Way {
  readonly what: string;
  readonly given?: Readonly<Record<string, string | boolean>>;
  readonly events: readonly WalkEvent[];
  readonly ends: string;
}

/**
 * TEST SUPPORT: a flow's screens as a page test walks them. What each event of the graph is on the page,
 * and what the page shows in each state; `null` for a state the page shows nothing of, such as a decision.
 */
export interface PageSteps {
  /** An event is told the state it leaves: two states may take it from two buttons. */
  readonly events: Readonly<Record<string, (from: string) => unknown>>;
  readonly states: Readonly<Record<string, (() => unknown) | null>>;
}

/**
 * Makes a walk happen on the page, and holds every state on its way. An event or a state the test says
 * nothing about fails the walk, so none is counted that nobody looked at.
 */
export async function walkPage(
  path: WalkPath,
  { events, states }: PageSteps
): Promise<void> {
  for (const [i, transition] of path.transitions.entries()) {
    const [, event = ''] = transition.split('|');
    if (event !== 'always') {
      const happens = events[event];
      if (happens === undefined)
        throw new Error(`the test does not say what ${event} is on the page`);
      await happens(path.states[i] ?? '');
    }
    const state = path.states[i + 1] ?? '';
    const shows = states[state];
    if (shows === undefined)
      throw new Error(`the test does not say what the page shows in ${state}`);
    await shows?.();
  }
}
