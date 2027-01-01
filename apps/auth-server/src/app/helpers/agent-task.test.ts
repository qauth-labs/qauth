import { interactionStepView } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  AGENT_TASK_TYPE,
  type AgentTaskRequest,
  parseAgentTaskRequest,
} from '@qauth-labs/shared-validation';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { env } = vi.hoisted(() => ({ env: { AUTHORITY_TREE_ENABLED: true } }));
vi.mock('../../config/env', () => ({ env }));

import {
  agentTaskTree,
  grantedAgentTask,
  readAgentTask,
  showedAgentTask,
} from './agent-task';
import { CONSENT_STEP, consentStep } from './authorization-interaction';
import type { InteractionStep } from './interaction-record';

/** What an agent asks to do, from the request to its tokens (ADR-014 §5, #1695). */

const type: typeof AGENT_TASK_TYPE = AGENT_TASK_TYPE;
const RIGHTS = { locations: ['https://git.example.com/a'], actions: ['read'] };
const ASKED = JSON.stringify([
  { type, purpose: 'Release', ...RIGHTS, session_ref: 's 1' },
]);
const TASK: AgentTaskRequest = {
  details: [{ type, purpose: 'Release', ...RIGHTS }],
  sessionRef: 's 1',
};
const AGENT_TYPE = {
  isAgent: true,
  maxAgentMode: 'readonly',
  // What an operator registered it for (#1701).
  registeredRights: { github: RIGHTS },
};

beforeEach(() => {
  env.AUTHORITY_TREE_ENABLED = true;
});

describe('readAgentTask', () => {
  it('reads what an agent type asks for, and takes what an interaction holds of it as it is', () => {
    expect(readAgentTask({ authorization_details: ASKED }, AGENT_TYPE)).toEqual(
      { task: TASK }
    );
    expect(readAgentTask({ agent_task: TASK }, AGENT_TYPE)).toEqual({
      task: TASK,
    });
  });

  it.each([
    ['no parameter', {}],
    ['a parameter without a value', { authorization_details: '' }],
  ])('reads nothing from %s, whoever asks', (_what, parameters) => {
    for (const client of [AGENT_TYPE, {}])
      expect(readAgentTask(parameters, client)).toEqual({ task: null });
  });

  it.each([
    ['an ordinary client', {}],
    ['an agent client without a mode', { isAgent: true, maxAgentMode: null }],
    ['a mode on a client that is no agent', { maxAgentMode: 'exec' }],
  ])(
    'refuses %s, also once an interaction holds the request',
    (_what, client) => {
      for (const parameters of [
        { authorization_details: ASKED },
        { agent_task: TASK },
      ])
        expect(readAgentTask(parameters, client)).toEqual({
          refused: {
            reason: 'authorization_details_not_agent_type',
            problem:
              'authorization_details is taken only from an agent type of this server',
          },
        });
    }
  );

  it('says what is wrong with what an agent type asks for', () => {
    expect(
      readAgentTask({ authorization_details: '[{"type":"x"}]' }, AGENT_TYPE)
    ).toEqual({
      refused: {
        reason: 'authorization_details_invalid',
        problem: `authorization_details[0].type must be ${type}`,
      },
    });
  });

  describe('of an agent type an operator registered for less (#1701)', () => {
    const OUTSIDE = {
      reason: 'outside_registered_rights',
      // It says no more: the client learns no bound from it.
      problem:
        'authorization_details asks for more than this agent type is registered for',
    };
    const elsewhere = {
      locations: ['https://git.example.com/b'],
      actions: ['read'],
    };

    it.each([
      ['no right', {}],
      ['no right, in a row an older caller shaped', undefined],
      ['another action', { github: { ...RIGHTS, actions: ['write'] } }],
      ['another place', { github: elsewhere }],
      ['no place', { github: { ...RIGHTS, locations: [] } }],
      [
        'the action by one adapter and the place by another',
        { a: elsewhere, b: { ...RIGHTS, actions: ['write'] } },
      ],
    ])(
      'refuses a request of one with %s, also once an interaction holds it',
      (_what, registeredRights) => {
        for (const parameters of [
          { authorization_details: ASKED },
          { agent_task: TASK },
        ])
          expect(
            readAgentTask(parameters, { ...AGENT_TYPE, registeredRights })
          ).toEqual({ refused: { ...OUTSIDE, outsideRights: [RIGHTS] } });
      }
    );

    it('takes two objects of two adapters, and names the one that fits neither for the event', () => {
      const registeredRights = { a: RIGHTS, b: elsewhere };
      const ask = (...objects: object[]) =>
        readAgentTask(
          {
            authorization_details: JSON.stringify(
              objects.map((object) => ({ type, ...object }))
            ),
          },
          { ...AGENT_TYPE, registeredRights }
        );
      expect(ask(RIGHTS, elsewhere)).toEqual({
        task: {
          details: [
            { type, ...RIGHTS },
            { type, ...elsewhere },
          ],
        },
      });
      const both = {
        actions: ['read'],
        locations: [...RIGHTS.locations, ...elsewhere.locations],
      };
      expect(ask(RIGHTS, both)).toEqual({
        refused: { ...OUTSIDE, outsideRights: [both] },
      });
    });

    it('takes a request that asks for no right', () => {
      for (const task of [
        { details: [{ type, purpose: 'Look' }] },
        { sessionRef: 's 1' },
      ] satisfies AgentTaskRequest[])
        expect(
          readAgentTask(
            { agent_task: task },
            { ...AGENT_TYPE, registeredRights: {} }
          )
        ).toEqual({ task });
    });

    it('hides a value shaped like a secret from the event, which would be refused with it', () => {
      const jwt = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.c2ln';
      const reading = readAgentTask(
        {
          authorization_details: JSON.stringify([
            {
              type,
              actions: ['write', jwt],
              locations: ['https://user:word@git.example.com/a'],
            },
          ]),
        },
        AGENT_TYPE
      );
      expect(reading).toEqual({
        refused: {
          ...OUTSIDE,
          outsideRights: [{ actions: ['write', '***'], locations: ['***'] }],
        },
      });
    });

    it('fails on a stored value no realm file could have written, rather than reading a right into it', () => {
      expect(() =>
        readAgentTask(
          { agent_task: TASK },
          { ...AGENT_TYPE, registeredRights: { github: ['read'] } as never }
        )
      ).toThrow();
    });
  });

  it('ignores the parameter while the Authority Tree is off, whatever it holds and whoever sends it', () => {
    env.AUTHORITY_TREE_ENABLED = false;
    for (const client of [AGENT_TYPE, {}])
      for (const parameters of [
        { authorization_details: ASKED },
        { authorization_details: '[' },
        { authorization_details: ['a', { b: 1 }] },
        { agent_task: TASK },
      ])
        expect(readAgentTask(parameters, client)).toEqual({ task: null });
  });
});

describe('what the consent step shows of it', () => {
  const stepOf = (agentTask: AgentTaskRequest | null, agent = true) =>
    consentStep(['openid'], [], {
      clientAudience: [],
      agent,
      agentTask,
      ssoMaxLifespan: null,
    }) as InteractionStep;

  it('has every right, object by object, and the purpose, the task and the session once', () => {
    const other = { locations: ['https://ci.example.com'], actions: ['run'] };
    const words = { purpose: 'Release', task: 'pr-open' };
    expect(
      agentTaskTree({
        details: [
          { type, ...words, ...RIGHTS },
          { type, ...words, ...other },
        ],
        sessionRef: 's 1',
      })
    ).toEqual({ ...words, session_ref: 's 1', rights: [RIGHTS, other] });
  });

  it('has no right for an object that asks for none, and nothing for a request that asked for nothing', () => {
    expect(agentTaskTree({ details: [{ type, purpose: 'Look' }] })).toEqual({
      purpose: 'Look',
      rights: [],
    });
    expect(agentTaskTree({ sessionRef: 's' })).toEqual({
      session_ref: 's',
      rights: [],
    });
    expect(agentTaskTree(null)).toBeUndefined();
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
    const sent = [
      {
        type,
        purpose,
        task: 't'.repeat(64),
        locations: [location],
        actions: [action],
        session_ref: sessionRef,
      },
    ];
    const read = parseAgentTaskRequest(JSON.stringify(sent));
    if (!('asked' in read)) throw new Error(read.problem);

    const step = stepOf(read.asked);

    expect(step.name).toBe(CONSENT_STEP);
    expect(() => interactionStepView(step)).not.toThrow();
    expect(step.params['agent']).toEqual({
      tree: {
        purpose,
        task: 't'.repeat(64),
        session_ref: sessionRef,
        rights: [{ locations: [location], actions: [action] }],
      },
    });
  });

  it('carries eight objects of 32 entries each', () => {
    const list = Array.from({ length: 32 }, (_, index) => `x${index}`);
    const details = Array.from({ length: 8 }, () => ({
      type,
      locations: list,
      actions: list,
    }));
    expect(stepOf({ details })).toHaveProperty('name', CONSENT_STEP);
  });

  it('refuses a request it cannot show in full', () => {
    const agentTask = { details: [{ type, purpose: 'two\nlines' }] } as const;
    expect(stepOf({ details: [...agentTask.details] })).toBe(
      'invalid_authorization_details'
    );
  });

  it('is the same as the request only when nothing was added, left out or changed', () => {
    // As an interaction gives a step back.
    const stored = (task: AgentTaskRequest | null, agent = true) =>
      JSON.parse(JSON.stringify(stepOf(task, agent))) as InteractionStep;
    expect(showedAgentTask(stored(TASK), TASK)).toBe(true);
    expect(showedAgentTask(stored(null), null)).toBe(true);
    expect(showedAgentTask(stored(null, false), null)).toBe(true);

    for (const [shown, granted] of [
      [null, TASK],
      [TASK, null],
      [TASK, { ...TASK, sessionRef: 's 2' }],
      [TASK, { details: [{ ...TASK.details?.[0], type, purpose: 'Other' }] }],
      [
        TASK,
        {
          ...TASK,
          details: [
            { type, purpose: 'Release', ...RIGHTS, actions: ['read', 'write'] },
          ],
        },
      ],
    ] as const)
      expect(
        showedAgentTask(
          stored(shown as AgentTaskRequest | null),
          granted as AgentTaskRequest | null
        )
      ).toBe(false);
    // A step that did not name the client an agent showed none of it.
    expect(showedAgentTask(stored(TASK, false), TASK)).toBe(false);
  });
});

describe('grantedAgentTask', () => {
  it('gives the stored objects back with their members in one order', () => {
    const { locations, actions } = RIGHTS;
    expect(
      JSON.stringify(
        grantedAgentTask({
          authorizationDetails: [{ actions, type, purpose: 'p', locations }],
        })
      )
    ).toBe(JSON.stringify([{ type, purpose: 'p', locations, actions }]));
  });

  it.each([null, undefined])(
    'gives nothing for a grant that holds %s',
    (stored) => {
      expect(
        grantedAgentTask({ authorizationDetails: stored })
      ).toBeUndefined();
    }
  );

  it('throws on a stored value that is no grant', () => {
    expect(() =>
      grantedAgentTask({ authorizationDetails: [{ type: 'other' }] as never })
    ).toThrow();
  });
});
