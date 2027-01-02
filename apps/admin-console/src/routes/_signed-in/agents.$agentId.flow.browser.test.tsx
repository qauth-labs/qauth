import { type AdminSchemas, isSecurityOperation } from '@qauth-labs/admin';
import type { WalkPath } from '@qauth-labs/shared-testing/flow-walk-browser';
import { describe, expect, vi } from 'vitest';
import { page } from 'vitest/browser';

import type { AgentView } from '../../server/agents';
import {
  ask,
  button,
  heading,
  leavesBy,
  REVIEW_EVENTS,
  type Steps,
  VIEW,
  walkWays,
} from '../../testing/user-page-walk';

/**
 * THE WAYS THROUGH AN AGENT'S PAGE (#1730, graphs/flows/admin/user-agents): an end of its sessions
 * cancelled in its dialog or in its review, refused, tried again, or run, after which the page goes to
 * its own address with what was done; and the page of an admin who may only read. What the Agents tab
 * shows, and what the page says once it loads again, is in `src/agents.test.ts`. The step-up function's
 * answers are the test's.
 */

vi.mock('../../server/agents', () => ({
  loadAgent: vi.fn(),
  MAX_ENDED_TYPES: 5,
}));
// The page's loader runs on the server alone: the browser loads no server runtime.
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (fn: unknown) => fn,
}));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

import { Route } from './agents.$agentId';

const AgentPage = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const BOT = 'a9000000-0000-4000-8000-000000000001';
const GRACE = 'e1000000-0000-4000-8000-000000000001';
const TYPE = 'c1000000-0000-4000-8000-000000000005';
const AT = '2026-12-28T09:30:00.000Z';

const session = (n: number): AdminSchemas.AdminAgentSession => ({
  treeId: `ab000000-0000-4000-8000-00000000000${n}`,
  agentType: {
    id: TYPE,
    client_id: 'report-agent',
    kind: 'unverified',
    newClient: false,
  },
  startedAt: AT,
  liveNodes: 1,
  refreshFamily: null,
});

/** The agent's page as a walk starts it. */
const agentOf = (given: WalkPath['given']): AgentView => {
  const sessions = given['sessions'] === 'live' ? [session(1), session(2)] : [];
  return {
    kind: 'shown',
    realm: VIEW.selected,
    agent: {
      id: BOT,
      handle: 'release-bot',
      displayName: 'Release bot',
      description: null,
      avatar: null,
      profileVisibility: 'private',
      active: true,
      rootCeiling: { scopes: [], rights: {} },
      liveSessions: sessions.length,
      liveNodes: sessions.length,
      createdAt: AT,
      updatedAt: AT,
      ownerUserId: GRACE,
      platformNames: [],
      caller: { mayRevoke: given['role'] === 'mayRevoke' },
    },
    ownerLabel: 'Grace Hopper',
    sessions: {
      kind: 'shown',
      items: sessions,
      nextCursor: null,
      firstPage: true,
    },
    done: null,
    endedTypes: [],
    security: { 'agents.revoke': isSecurityOperation('agents.revoke') },
  };
};

const REVOKE = 'Revoke this agent\u0027s sessions';
const LEAVE = leavesBy('Agents of Grace Hopper', `/users/${GRACE}?tab=agents`);
const TO_REVIEW = ['REVOKE', 'CONFIRM'] as const;

const EVENTS: Steps = {
  ...REVIEW_EVENTS,
  NAVIGATE: LEAVE.NAVIGATE,
  REVOKE: ask(REVOKE),
  // Of the dialog and of the review alike: the button that asked has the focus again.
  CANCEL: async (...step) => {
    await REVIEW_EVENTS['CANCEL']?.(...step);
    await expect.element(button(REVOKE)).toHaveFocus();
  },
  DONE: (at, given) =>
    at.answer({
      kind: 'done',
      status: 200,
      data: { endedSessions: given['sessions'] === 'live' ? 2 : 0 },
    }),
};

const STATES: Steps = {
  left: LEAVE.left,
  agentShown: async (_at, given) => {
    await expect.element(heading('Release bot')).toBeVisible();
    await (given['role'] === 'mayRevoke'
      ? expect.element(button(REVOKE)).toBeEnabled()
      : expect
          .element(page.getByText('Your role does not let you end them.'))
          .toBeVisible());
    expect(button(REVOKE).elements()).toHaveLength(
      given['role'] === 'mayRevoke' ? 1 : 0
    );
  },
  sessionsRevoked: (at) =>
    expect
      .poll(() => at.wentTo())
      .toBe(`/agents/${BOT}?done=revoked&types=${TYPE}`),
  nothingLive: (at) =>
    expect.poll(() => at.wentTo()).toBe(`/agents/${BOT}?done=nothing-live`),
};

describe('an agent of a user', () => {
  const given = {
    opened: 'agent',
    tree: 'on',
    agent: 'held',
    role: 'mayRevoke',
    sessions: 'live',
  };
  walkWays({
    flow: 'user-agents',
    content: (start) => {
      vi.spyOn(Route, 'useLoaderData').mockReturnValue(agentOf(start) as never);
      return <AgentPage />;
    },
    events: EVENTS,
    states: STATES,
    ways: [
      {
        what: 'goes on when the end is cancelled in its dialog, and then in its review',
        given,
        events: ['REVOKE', 'CANCEL', ...TO_REVIEW, 'CANCEL', 'NAVIGATE'],
      },
      {
        what: 'goes on when the end is refused, tried again and given up',
        given,
        events: [
          ...TO_REVIEW,
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      {
        what: 'has its sessions ended, and the page loads again with the agent types they were of',
        given,
        events: [...TO_REVIEW, 'SAVE', 'DONE'],
        ends: 'sessionsRevoked',
      },
      {
        what: 'has nothing ended where nothing was live, and the page loads again and says so',
        given: { ...given, sessions: 'none' },
        events: [...TO_REVIEW, 'SAVE', 'DONE'],
        ends: 'nothingLive',
      },
      {
        what: 'is shown with no button to an admin who may only read',
        given: { ...given, role: 'mayRead' },
        events: ['NAVIGATE'],
      },
    ],
  });
});
