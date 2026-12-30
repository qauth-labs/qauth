import type { WalkPath, WalkPlan } from './flow-walk';

/**
 * WALKS OF A FLOW GRAPH BY A TEST IN VITEST BROWSER MODE (`*.browser.test.tsx`): `flow-walk.ts` for what
 * happens on a page alone, such as a wizard's steps or a dialog that is cancelled. A browser replay walks a
 * flow's main story and the shortest way to each exit, so the other ways through a page are walked here.
 */

export type { WalkEvent, WalkPath, WalkPlan } from './flow-walk';

/** What the page asks of Vitest's server (vitest.browser.mts): the page cannot read a graph or write a report. */
interface FlowWalkCommands {
  flowWalkPath: (folder: string, plan: WalkPlan) => Promise<WalkPath>;
  flowWalkAnswered: (
    folder: string,
    plan: WalkPlan,
    answered: unknown
  ) => Promise<void>;
}

export interface PageFlowWalks {
  /** As `FlowWalks.walk`. What `run` returns goes to Vitest's server, so it is JSON. */
  walk(plan: WalkPlan, run: (path: WalkPath) => unknown): Promise<void>;
}

/**
 * @param folder the flow's folder under graphs/flows, such as `developer/add-app`
 * @param commands `commands` of `vitest/browser`, handed in by the test: this library does not depend on Vitest.
 *   They hold the two of vitest.browser.mts, which Vitest's own type does not know
 */
export function flowWalks(folder: string, commands: object): PageFlowWalks {
  const { flowWalkPath, flowWalkAnswered } = commands as FlowWalkCommands;
  return {
    async walk(plan, run) {
      const answered = await run(await flowWalkPath(folder, plan));
      await flowWalkAnswered(folder, plan, answered);
    },
  };
}
