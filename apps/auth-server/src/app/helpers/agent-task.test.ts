import {
  AGENT_TASK_TYPE,
  type AgentTaskRequest,
} from '@qauth-labs/shared-validation';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { env } = vi.hoisted(() => ({ env: { AUTHORITY_TREE_ENABLED: true } }));
vi.mock('../../config/env', () => ({ env }));

import {
  grantedAgentTask,
  readAgentTask,
  readAgentTaskPart,
} from './agent-task';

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

describe('readAgentTaskPart (#1710)', () => {
  const PARENT = '0b0e4b6e-6f0a-4c7e-9f0e-5f0d1c6c2a11';
  const ABOVE = '5d0c4b7e-1f2a-4c3b-9d8e-7f6a5b4c3d2e';
  const A = { locations: ['loc-1', 'loc-2'], actions: ['read', 'write'] };
  const B = { locations: ['loc-3'], actions: ['read'] };
  /** The agent that gets the token. */
  const client = {
    ...AGENT_TYPE,
    registeredRights: { git: { actions: ['read', 'write'] } },
  };
  /** The row of a token that holds A and B. */
  const parent = {
    jti: PARENT,
    authorizationDetails: [
      { type, purpose: 'Release', ...A },
      { type, purpose: 'Release', ...B },
    ],
  };
  /** What a child gets that `parent` named it for, unless `of` says otherwise. */
  const read = (
    objects: unknown,
    of: Partial<Parameters<typeof readAgentTaskPart>[2]> = {},
    asking: Parameters<typeof readAgentTaskPart>[1] = client
  ) =>
    readAgentTaskPart(JSON.stringify(objects), asking, {
      parent,
      narrow: false,
      asserted: true,
      ...of,
    });
  const EXCEEDS = {
    refused: {
      reason: 'authorization_details_exceed_subject_token',
      problem:
        'authorization_details asks for more than one object of the subject_token holds',
    },
  };

  it('gives a child what was asked, and says which token caused it, with the members in one order', () => {
    const rights = { locations: ['loc-1'], actions: ['write'] };
    expect(
      JSON.stringify(
        read([
          { ...rights, purpose: 'Review', type },
          { type, purpose: 'Review' },
        ])
      )
    ).toBe(
      JSON.stringify({
        details: [
          { type, purpose: 'Review', caused_by: PARENT, ...rights },
          { type, purpose: 'Review', caused_by: PARENT },
        ],
      })
    );
  });

  it('keeps on a narrower token of its own what the object it came from has', () => {
    const asked = [{ type, ...B }];
    const own = { asserted: false };
    expect(read(asked, { ...own, narrow: true })).toEqual({ details: asked });

    const caused = {
      ...parent,
      authorizationDetails: [{ type, ...B, caused_by: ABOVE }],
    };
    for (const [narrow, caused_by] of [
      [true, ABOVE],
      // A child's is its own parent, whatever that one has.
      [false, PARENT],
    ] as const)
      expect(
        read(asked, { narrow, asserted: !narrow, parent: caused })
      ).toEqual({
        details: [{ type, ...B, caused_by }],
      });
  });

  it('refuses what no one object of the parent holds, one good object beside it or not', () => {
    const more = { type, locations: ['loc-1'], actions: ['delete'] };
    for (const objects of [
      [more],
      [{ type, ...B }, more],
      [{ type, locations: ['loc-3'], actions: ['write'] }],
      [{ type, locations: ['loc-1', 'loc-3'], actions: ['read'] }],
    ])
      expect(read(objects)).toEqual(EXCEEDS);
  });

  it('takes no word of an agent on what it may do of the token of another', () => {
    expect(
      read([{ type, ...B }], { narrow: false, asserted: false })
    ).toMatchObject({
      refused: { reason: 'authorization_details_not_narrow' },
    });
  });

  it('refuses whatever is asked of a token that holds nothing, or is in no tree', () => {
    for (const nothing of [
      undefined,
      { ...parent, authorizationDetails: null },
    ])
      for (const object of [
        { type, ...B },
        { type, purpose: 'Look' },
      ])
        expect(read([object], { parent: nothing })).toEqual(EXCEEDS);
  });

  it('holds a child, and a narrower token too, to what its type is registered for now', () => {
    const fewer = {
      ...client,
      registeredRights: { git: { actions: ['read'] } },
    };
    const write = { locations: ['loc-1'], actions: ['write'] };
    for (const narrow of [false, true]) {
      expect(read([{ type, ...B }], { narrow }, fewer)).toHaveProperty(
        'details'
      );
      expect(
        read(
          [
            { type, ...B },
            { type, ...write },
          ],
          { narrow },
          fewer
        )
      ).toMatchObject({
        refused: {
          reason: 'outside_registered_rights',
          outsideRights: [write],
        },
      });
    }
  });

  it('refuses a client that is no agent type, and a value its type does not allow', () => {
    for (const change of [{ maxAgentMode: null }, { isAgent: false }])
      expect(
        read([{ type, ...B }], {}, { ...client, ...change })
      ).toMatchObject({
        refused: { reason: 'authorization_details_not_agent_type' },
      });
    for (const member of [
      { caused_by: PARENT },
      { session_ref: 's 1' },
      { type: 'other' },
    ])
      expect(read([{ type, ...B, ...member }])).toMatchObject({
        refused: { reason: 'authorization_details_invalid' },
      });
    expect(read([])).toMatchObject({
      refused: { reason: 'authorization_details_invalid' },
    });
  });

  it('throws on a row that holds what it does not know, and reads no right from it', () => {
    expect(() =>
      read([{ type, ...B }], {
        parent: { ...parent, authorizationDetails: [{ type: 'x' }] as never },
      })
    ).toThrow();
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
