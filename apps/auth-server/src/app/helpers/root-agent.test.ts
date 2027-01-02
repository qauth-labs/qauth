import { ForbiddenError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { env, assertVerifiedOwner } = vi.hoisted(() => ({
  env: { AUTHORITY_TREE_ENABLED: true },
  assertVerifiedOwner: vi.fn(async () => undefined),
}));
vi.mock('../../config/env', () => ({ env }));
vi.mock('./verified-owner', () => ({ assertVerifiedOwner }));

import {
  findRootAgent,
  lockRootAgent,
  readAgentName,
  type RootAgentRefusal,
} from './root-agent';
import type { EventTransaction } from './user-events';

/** The agent a tree roots in (ADR-014 §1 and §13, #1696). */

const AGENT_TYPE = { isAgent: true, maxAgentMode: 'readonly' };
const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const OWNER = '0199fa20-5e1a-7000-8000-000000000001';
const STRANGER = '0199fa20-5e1a-7000-8000-000000000002';
const ID = '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e';
const ELSEWHERE = '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6f';
const TX = {} as EventTransaction;
const BOT = {
  id: ID,
  realmId: REALM,
  handle: 'release-bot',
  displayName: 'Release bot',
  ownerUserId: OWNER,
  active: true,
  rootCeiling: { scopes: ['openid', 'read:notes'], rights: {} },
};
type Bot = typeof BOT;

const USE = { realmId: REALM, userId: OWNER, scopes: ['openid'] };

/** A server whose realm has `agent` alone, and the agent {@link ELSEWHERE} in another realm. */
function serverWith(agent: Partial<Bot> = {}) {
  const held = { ...BOT, ...agent };
  const agents = {
    findById: vi.fn(async (realmId: string, id: string) =>
      realmId === held.realmId && id === held.id ? held : undefined
    ),
    findByHandle: vi.fn(async (realmId: string, handle: string) =>
      realmId === held.realmId && handle === held.handle ? held : undefined
    ),
    isOfAnotherRealm: vi.fn(
      async (_realmId: string, id: string) => id === ELSEWHERE
    ),
    lockOwned: vi.fn(
      async (realmId: string, userId: string, id: string, _tx: unknown) =>
        realmId === held.realmId &&
        userId === held.ownerUserId &&
        id === held.id
          ? held
          : undefined
    ),
  };
  const server = { repositories: { agents } } as unknown as FastifyInstance;
  return { agents, server, request: { server } as FastifyRequest };
}

beforeEach(() => {
  env.AUTHORITY_TREE_ENABLED = true;
  assertVerifiedOwner.mockReset().mockResolvedValue(undefined);
});

describe('readAgentName', () => {
  const read = (
    agent_id: unknown,
    client: Parameters<typeof readAgentName>[1] = AGENT_TYPE
  ) => readAgentName({ agent_id }, client);

  it.each(['release-bot', 'a1', '0-', ID, ID.toUpperCase()])(
    'takes %s of an agent type',
    (sent) => {
      expect(read(sent)).toEqual({ name: sent });
    }
  );

  it.each([undefined, ''])('reads none from %j, whoever sends it', (sent) => {
    for (const client of [AGENT_TYPE, {}])
      expect(read(sent, client)).toEqual({ name: null });
  });

  it.each([
    ['too short for a handle', 'a'],
    ['too long for one', 'a'.repeat(64)],
    ['in capital letters', 'Release-Bot'],
    ['that starts with a hyphen', '-bot'],
    ['that ends in a line break', 'bot\n'],
    ['outside ASCII', 'bøt'],
    // No agent has such a handle, and it is not how an id is written.
    ['that is an id without its hyphens', ID.replaceAll('-', '')],
    ['given twice', ['release-bot', 'release-bot']],
    ['given once in a list', ['release-bot']],
    ['that is a number', 1234],
    ['that is an object', { handle: 'release-bot' }],
  ])('refuses a value %s, and repeats none of it', (_what, sent) => {
    expect(read(sent)).toEqual({
      refused: {
        reason: 'agent_id_malformed',
        problem:
          'agent_id must be given once, as the handle or the id of an agent',
      },
    });
  });

  it.each([
    ['an ordinary client', {}],
    ['an agent client without a mode', { isAgent: true, maxAgentMode: null }],
    ['a mode on a client that is no agent', { maxAgentMode: 'exec' }],
  ])('refuses %s, whatever it sends', (_what, client) => {
    for (const sent of ['release-bot', ID, 'not a handle'])
      expect(read(sent, client)).toEqual({
        refused: {
          reason: 'agent_id_not_agent_type',
          problem: 'agent_id is taken only from an agent type of this server',
        },
      });
  });

  it('ignores it while the Authority Tree is off', () => {
    env.AUTHORITY_TREE_ENABLED = false;
    for (const client of [AGENT_TYPE, {}])
      for (const sent of ['release-bot', 'not a handle', ['a1', 'a1']])
        expect(read(sent, client)).toEqual({ name: null });
  });
});

describe('findRootAgent', () => {
  it('finds none for a request that names none, and asks nothing', async () => {
    const { request, agents } = serverWith();
    expect(await findRootAgent(request, null, USE)).toEqual({ agent: null });
    for (const asked of Object.values(agents))
      expect(asked).not.toHaveBeenCalled();
    expect(assertVerifiedOwner).not.toHaveBeenCalled();
  });

  it.each(['release-bot', ID])(
    'finds the person’s active agent by %s, for scopes of its ceiling',
    async (name) => {
      const { request } = serverWith();
      for (const scopes of [[], ['openid'], ['read:notes', 'openid']])
        expect(await findRootAgent(request, name, { ...USE, scopes })).toEqual({
          agent: BOT,
        });
      expect(assertVerifiedOwner).toHaveBeenCalledWith(
        request,
        { realmId: REALM, userId: OWNER },
        'agent_root'
      );
    }
  );

  /** Why the agent `name` of a server is refused. */
  async function refusalOf(
    { request }: Pick<ReturnType<typeof serverWith>, 'request'>,
    name = 'release-bot',
    use: Partial<typeof USE> = {}
  ): Promise<RootAgentRefusal> {
    const { refused } = await findRootAgent(request, name, { ...USE, ...use });
    if (refused === undefined) throw new Error('not refused');
    return refused;
  }

  it('tells the client the same of every agent that is not one the person can root in, and the event which it was', async () => {
    const unverified = () =>
      assertVerifiedOwner.mockRejectedValueOnce(new ForbiddenError('no'));
    const refusals = [
      await refusalOf(serverWith(), 'another-bot'),
      await refusalOf(serverWith(), ID.replace('1', '2')),
      await refusalOf(serverWith(), ELSEWHERE),
      await refusalOf(serverWith(), ID, { userId: STRANGER }),
      await refusalOf(serverWith({ active: false })),
      (unverified(), await refusalOf(serverWith())),
    ];

    expect(refusals.map(({ reason }) => reason)).toEqual([
      'agent_unknown',
      'agent_unknown',
      'agent_of_another_realm',
      'agent_not_owned',
      'agent_inactive',
      'agent_owner_not_verified',
    ]);
    const answers = refusals.map(({ error, problem }) =>
      JSON.stringify({ error, problem })
    );
    expect(new Set(answers)).toEqual(
      new Set([
        JSON.stringify({
          error: 'invalid_request',
          problem:
            'agent_id names no agent that this person can give access to',
        }),
      ])
    );
  });

  it('does not ask whether a person who owns no such agent is verified', async () => {
    await refusalOf(serverWith(), ID, { userId: STRANGER });
    await refusalOf(serverWith({ active: false }));
    expect(assertVerifiedOwner).not.toHaveBeenCalled();
  });

  it('passes on what fails otherwise', async () => {
    const down = new Error('the database is gone');
    assertVerifiedOwner.mockRejectedValueOnce(down);
    await expect(findRootAgent(serverWith().request, ID, USE)).rejects.toBe(
      down
    );
  });

  it.each<[string, string[], string[]]>([
    ['a scope the ceiling does not hold', ['openid'], ['openid', 'email']],
    ['one that differs in case', ['read:notes'], ['Read:notes']],
    ['a ceiling without a scope', [], ['openid']],
    // What an agent gets that was created without a ceiling: no tree roots in it.
    ['a ceiling without a scope, when nothing is asked for', [], []],
  ])('refuses %s with invalid_scope', async (_what, allowed, scopes) => {
    const server = serverWith({
      rootCeiling: { scopes: allowed, rights: {} },
    });
    expect(await refusalOf(server, ID, { scopes })).toEqual({
      error: 'invalid_scope',
      reason: 'outside_root_ceiling',
      problem: 'the agent may not ask for every requested scope',
    });
  });
});

describe('lockRootAgent', () => {
  it('locks the agent in the transaction, and lets the tree root in it as it is now', async () => {
    const { server, agents } = serverWith();
    expect(await lockRootAgent(server, ID, USE, TX)).toBeUndefined();
    expect(agents.lockOwned.mock.calls).toEqual([[REALM, OWNER, ID, TX]]);
    expect(agents.lockOwned.mock.calls[0]?.[3]).toBe(TX);
  });

  it.each<[string, Partial<Bot>, string]>([
    ['inactive', { active: false }, 'agent_inactive'],
    ['another person’s', { ownerUserId: STRANGER }, 'agent_unknown'],
    [
      'of a lower ceiling',
      { rootCeiling: { scopes: ['read:notes'], rights: {} } },
      'outside_root_ceiling',
    ],
  ])('refuses one that is %s by now', async (_what, agent, reason) => {
    const { server } = serverWith(agent);
    expect(await lockRootAgent(server, ID, USE, TX)).toMatchObject({ reason });
  });
});
