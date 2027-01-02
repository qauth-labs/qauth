import { interactionStepView } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  AGENT_TASK_TYPE,
  type AgentRootCeiling,
  type AgentTaskRequest,
  parseAgentTaskRequest,
} from '@qauth-labs/shared-validation';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { env } = vi.hoisted(() => ({ env: { AUTHORITY_TREE_ENABLED: true } }));
vi.mock('../../config/env', () => ({ env }));

import { CONSENT_STEP, consentStep } from './authorization-interaction';
import type { InteractionStep } from './interaction-record';
import { agentAvatarPath } from './root-agent-display';
import {
  approvalStartsTree,
  showedCeiling,
  shownEnd,
  type TreeApproval,
  treeCeiling,
} from './tree-ceiling';

/** What the consent step shows of the tree an approval starts (ADR-014 §11, #1714). */

const type: typeof AGENT_TASK_TYPE = AGENT_TASK_TYPE;
const RIGHTS = { locations: ['https://git.example.com/a'], actions: ['read'] };
const TASK: AgentTaskRequest = {
  details: [{ type, purpose: 'Release', ...RIGHTS }],
  sessionRef: 's 1',
};
const END = Date.UTC(2027, 0, 31, 9, 30);
/** An approval that asks for the least. */
const LEAST: TreeApproval = {
  client: {},
  agents: [],
  agentTask: null,
  bindingCode: null,
  endsAt: null,
};
/** An approval with something of everything. */
const WHOLE: TreeApproval = {
  client: { registeredRights: { github: RIGHTS } },
  agents: [
    { clientId: 'reviewer', name: 'Reviewer' },
    { clientId: 'tester', name: 'Tester' },
  ],
  agentTask: TASK,
  bindingCode: 'K7PX29QD',
  endsAt: END,
};

/** The agent of the person's own that a tree roots in (#1696). */
const BOT = {
  id: '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e',
  handle: 'release-bot',
  name: 'Release bot',
};

/** The consent step of `approval`, as an interaction gives it back. */
function stepOf(approval: TreeApproval | null): InteractionStep {
  const step = consentStep(['openid'], [], {
    clientAudience: [],
    agent: true,
    ...(approval === null ? {} : { tree: treeCeiling(approval) }),
    ssoMaxLifespan: null,
  });
  if (typeof step === 'string') throw new Error(step);
  expect(() => interactionStepView(step)).not.toThrow();
  return JSON.parse(JSON.stringify(step)) as InteractionStep;
}

beforeEach(() => {
  env.AUTHORITY_TREE_ENABLED = true;
});

describe('approvalStartsTree', () => {
  it('holds for an agent while the Authority Tree is on, a mode or not', () => {
    expect(approvalStartsTree({ isAgent: true })).toBe(true);
    expect(approvalStartsTree({ isAgent: false })).toBe(false);
    expect(approvalStartsTree({})).toBe(false);
    env.AUTHORITY_TREE_ENABLED = false;
    expect(approvalStartsTree({ isAgent: true })).toBe(false);
  });
});

describe('treeCeiling', () => {
  it('has the agents, the depth, the end, the code, the words and every right', () => {
    expect(treeCeiling(WHOLE)).toEqual({
      agents: [
        { client_id: 'reviewer', name: 'Reviewer' },
        { client_id: 'tester', name: 'Tester' },
      ],
      max_depth: 4,
      ends_at: '2027-01-31T09:30:00.000Z',
      continues: false,
      binding_code: 'K7PX29QD',
      purpose: 'Release',
      session_ref: 's 1',
      rights: [{ adapters: ['github'], ...RIGHTS }],
    });
  });

  it('has the agent the tree roots in, when the request names one (#1696)', () => {
    expect(treeCeiling({ ...LEAST, principal: BOT })).toEqual({
      principal: BOT,
      agents: [],
      max_depth: 4,
      continues: false,
      rights: [],
    });
    // The longest name and handle an agent may have fit the step.
    const longest = {
      ...BOT,
      name: 'n'.repeat(100),
      handle: 'h'.repeat(63),
      avatar: {
        url: agentAvatarPath(BOT.id, 'ab'.repeat(32)),
        width: 1024,
        height: 1024,
      },
    };
    expect(stepOf({ ...WHOLE, principal: longest }).params['agent']).toEqual({
      tree: treeCeiling({ ...WHOLE, principal: longest }),
    });
  });

  it('says nothing of what there is not', () => {
    expect(treeCeiling(LEAST)).toEqual({
      agents: [],
      max_depth: 4,
      continues: false,
      rights: [],
    });
  });

  it('has the rights object by object, each with every adapter that holds all of it, and the words once', () => {
    const other = { locations: ['https://ci.example.com'], actions: ['run'] };
    const words = { purpose: 'Release', task: 'pr-open' };
    expect(
      treeCeiling({
        ...LEAST,
        client: {
          registeredRights: {
            github: RIGHTS,
            ci: { actions: ['run'] },
            mirror: { actions: ['read', 'run'] },
            elsewhere: { ...RIGHTS, locations: [] },
          },
        },
        agentTask: {
          details: [
            { type, ...words, ...RIGHTS },
            { type, ...words, ...other },
          ],
        },
      })
    ).toMatchObject({
      ...words,
      rights: [
        { adapters: ['github', 'mirror'], ...RIGHTS },
        { adapters: ['ci', 'mirror'], ...other },
      ],
    });
  });

  it('has a right under the adapters alone that the root ceiling of the agent holds it for too (#1705)', () => {
    const approval = {
      ...WHOLE,
      principal: BOT,
      client: { registeredRights: { github: RIGHTS, mirror: RIGHTS } },
    };
    const adaptersIn = (rights: AgentRootCeiling['rights']) =>
      treeCeiling({ ...approval, rootCeiling: { scopes: [], rights } })[
        'rights'
      ];
    expect(adaptersIn({ mirror: RIGHTS })).toEqual([
      { adapters: ['mirror'], ...RIGHTS },
    ]);
    expect(adaptersIn({ mirror: RIGHTS, github: RIGHTS })).toEqual([
      { adapters: ['github', 'mirror'], ...RIGHTS },
    ]);
    expect(treeCeiling(approval)['rights']).toEqual([
      { adapters: ['github', 'mirror'], ...RIGHTS },
    ]);
  });

  it('has no right for an object that asks for none', () => {
    const details = [{ type, purpose: 'Look' }];
    expect(treeCeiling({ ...LEAST, agentTask: { details } })).toMatchObject({
      purpose: 'Look',
      rights: [],
    });
  });

  it('names an agent as a page may show it, and by its client_id alone where that leaves nothing', () => {
    const agents = [
      { clientId: 'a', name: '<b>Agent</b>\u202E' },
      { clientId: 'b', name: '\u200B' },
      { clientId: 'c' },
    ];
    expect(treeCeiling({ ...LEAST, agents })['agents']).toEqual([
      { client_id: 'a', name: 'bAgent/b' },
      { client_id: 'b' },
      { client_id: 'c' },
    ]);
  });
});

describe('the consent step of a tree', () => {
  it('carries the whole ceiling, and none for an agent whose approval starts no tree', () => {
    expect(stepOf(WHOLE).params['agent']).toEqual({ tree: treeCeiling(WHOLE) });
    expect(stepOf(null).params['agent']).toEqual({});
  });

  /** Whatever a request may hold, the step can show: none is refused only after it was read. */
  it.each([
    ['markup', '<b>x</b>', '<script>', '<img>', '<i>'],
    [
      'the longest of each',
      'é'.repeat(100),
      'l'.repeat(512),
      'a'.repeat(128),
      '~'.repeat(128),
    ],
    ['spaces at both ends', '  x  ', 'x', 'x', ' x '],
    ['one character each', '発', '!', '~', ' '],
  ])('carries %s', (_what, purpose, location, action, sessionRef) => {
    const rights = { locations: [location], actions: [action] };
    const task = 't'.repeat(64);
    const read = parseAgentTaskRequest(
      JSON.stringify([
        { type, purpose, task, ...rights, session_ref: sessionRef },
      ])
    );
    if (!('asked' in read)) throw new Error(read.problem);

    const step = stepOf({
      ...LEAST,
      client: { registeredRights: { any: { actions: [action] } } },
      agentTask: read.asked,
    });

    expect(step.name).toBe(CONSENT_STEP);
    expect(step.params['agent']).toMatchObject({
      tree: {
        purpose,
        task,
        session_ref: sessionRef,
        rights: [{ adapters: ['any'], ...rights }],
      },
    });
  });

  it('carries the most of everything there can be', () => {
    const list = Array.from({ length: 32 }, (_, index) => `x${index}`);
    const registeredRights = Object.fromEntries(
      Array.from({ length: 16 }, (_, n) => [
        `${n}`.padStart(32, 'a'),
        { actions: list },
      ])
    );
    const step = stepOf({
      client: { registeredRights },
      agents: Array.from({ length: 16 }, (_, n) => ({
        clientId: `${n}`.padStart(256, 'c'),
        name: 'n'.repeat(300),
      })),
      agentTask: {
        details: Array.from({ length: 8 }, () => ({
          type,
          locations: list,
          actions: list,
        })),
      },
      bindingCode: 'WWWWWWWW',
      endsAt: END,
    });
    expect(step.name).toBe(CONSENT_STEP);
  });

  it.each<[string, Partial<TreeApproval>]>([
    [
      'words it cannot show',
      { agentTask: { details: [{ type, purpose: 'two\nlines' }] } },
    ],
    ['a right that no adapter holds', { agentTask: TASK, client: {} }],
  ])('is refused for %s, never shown in part', (_what, approval) => {
    expect(
      consentStep(['openid'], [], {
        clientAudience: [],
        agent: true,
        tree: treeCeiling({ ...LEAST, ...approval }),
        ssoMaxLifespan: null,
      })
    ).toBe('invalid_authorization_details');
  });
});

describe('showedCeiling', () => {
  const shown = stepOf(WHOLE);
  const showed = (approval: TreeApproval | null, step = shown) =>
    showedCeiling(step, approval === null ? undefined : treeCeiling(approval));

  it('holds for the same ceiling, whenever the grant would end by now', () => {
    expect(showed(WHOLE)).toBe(true);
    expect(showed({ ...WHOLE, endsAt: END + 60_000 })).toBe(true);
    expect(showed({ ...WHOLE, endsAt: null })).toBe(true);
    expect(showed(null, stepOf(null))).toBe(true);
  });

  it.each<[string, TreeApproval | null]>([
    ['the approval starts no tree by now', null],
    ['an agent was taken away', { ...WHOLE, agents: WHOLE.agents.slice(1) }],
    [
      'an agent was added',
      { ...WHOLE, agents: [...WHOLE.agents, { clientId: 'writer' }] },
    ],
    [
      'another adapter gives a right',
      { ...WHOLE, client: { registeredRights: { mirror: RIGHTS } } },
    ],
    [
      'the request asks for another action',
      {
        ...WHOLE,
        client: {
          registeredRights: { github: { actions: ['read', 'write'] } },
        },
        agentTask: {
          ...TASK,
          details: [
            { type, purpose: 'Release', ...RIGHTS, actions: ['read', 'write'] },
          ],
        },
      },
    ],
    [
      'the request says another session',
      { ...WHOLE, agentTask: { ...TASK, sessionRef: 's 2' } },
    ],
    ['the request has another code', { ...WHOLE, bindingCode: 'OTHER' }],
    ['the tree roots in an agent', { ...WHOLE, principal: BOT }],
  ])('does not when %s', (_what, now) => {
    expect(showed(now)).toBe(false);
  });

  it.each([
    ['another agent of the same names', { id: BOT.id.replace('1', '2') }],
    ['the agent under another handle', { handle: 'deploy-bot' }],
    ['the agent under another name', { name: 'Deploy bot' }],
  ])('does not when the request names %s by now (#1696)', (_what, now) => {
    const step = stepOf({ ...WHOLE, principal: BOT });
    expect(showed({ ...WHOLE, principal: BOT }, step)).toBe(true);
    expect(showed({ ...WHOLE, principal: { ...BOT, ...now } }, step)).toBe(
      false
    );
    expect(showed(WHOLE, step)).toBe(false);
  });

  it('does not when the agent may have a right of another adapter by now, and does when its ceiling changed elsewhere (#1705)', () => {
    const registeredRights = { github: RIGHTS, mirror: RIGHTS };
    const under = (
      rights: AgentRootCeiling['rights'],
      scopes = ['openid']
    ) => ({
      ...WHOLE,
      client: { registeredRights },
      principal: BOT,
      rootCeiling: { scopes, rights },
    });
    const step = stepOf(under({ github: RIGHTS, mirror: RIGHTS }));
    expect(showed(under({ github: RIGHTS }), step)).toBe(false);
    expect(
      showed(
        under({ mirror: RIGHTS, github: RIGHTS, ci: RIGHTS }, ['email']),
        step
      )
    ).toBe(true);
  });

  it('does not for a tree the step showed nothing of, or too little', () => {
    expect(showed(LEAST, stepOf(null))).toBe(false);
    const shallower = structuredClone(shown);
    (shallower.params['agent'] as { tree: { max_depth: number } }).tree = {
      ...treeCeiling(WHOLE),
      max_depth: 3,
    };
    expect(showed(WHOLE, shallower)).toBe(false);
  });
});

describe('shownEnd', () => {
  it('is the end the step showed, or none', () => {
    expect(shownEnd(stepOf(WHOLE))).toBe(END);
    expect(shownEnd(stepOf(LEAST))).toBeNull();
    expect(shownEnd(stepOf(null))).toBeNull();
  });
});
