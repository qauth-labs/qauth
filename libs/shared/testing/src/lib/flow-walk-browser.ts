import { commands } from 'vitest/browser';

import type { WalkPath, WalkPlan } from './flow-walk';

/**
 * WALKS OF A FLOW GRAPH BY A TEST IN VITEST BROWSER MODE (`*.browser.test.tsx`): `flow-walk.ts` for what
 * happens on a page alone, such as a wizard's steps or a dialog that is cancelled. A browser replay walks a
 * flow's main story and the shortest way to each exit, so the other ways through a page are walked here.
 */

export type { WalkEvent, WalkPath, WalkPlan } from './flow-walk';

declare module 'vitest/browser' {
  interface BrowserCommands {
    flowWalkPath: (folder: string, plan: WalkPlan) => Promise<WalkPath>;
    flowWalkAnswered: (
      folder: string,
      plan: WalkPlan,
      answered: unknown
    ) => Promise<void>;
  }
}

export interface PageFlowWalks {
  /** As `FlowWalks.walk`. What `run` returns goes to Vitest's server, so it is JSON. */
  walk(plan: WalkPlan, run: (path: WalkPath) => unknown): Promise<void>;
}

/** @param folder the flow's folder under graphs/flows, such as `developer/add-app` */
export function flowWalks(folder: string): PageFlowWalks {
  return {
    async walk(plan, run) {
      const answered = await run(await commands.flowWalkPath(folder, plan));
      await commands.flowWalkAnswered(folder, plan, answered);
    },
  };
}
