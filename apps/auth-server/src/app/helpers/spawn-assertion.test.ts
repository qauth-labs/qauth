import {
  SPAWN_ASSERTION_REPLAY_SECONDS,
  type VerifiedSpawnAssertion,
} from '@qauth-labs/fastify-plugin-dpop';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { ENV } = vi.hoisted(() => ({ ENV: { AUTHORITY_TREE_ENABLED: true } }));
vi.mock('../../config/env', () => ({ env: ENV }));

import { type DpopTestKey, dpopTestKey } from '../../testing/admin-dpop';
import {
  spawnAssertion,
  type SpawnAssertionParts,
} from '../../testing/spawn-assertion';
import type { OAuthClientLike } from './client-auth';
import {
  checkSpawnAssertion,
  mayStart,
  SpawnAssertionRefusedError,
  type SpawnExchange,
  spendSpawnAssertion,
  typesOutsideTheLists,
} from './spawn-assertion';

/**
 * GATE 3d as far as the spawn assertion goes (ADR-014 §4, #1694). Every check of
 * the assertion itself is `spawn-assertion.test.ts` of `server-dpop`'s.
 */

const ISSUER = 'https://auth.example.com';
const REALM = 'realm-1';
const TOKEN = 'the.parents.token';

let parentKey: DpopTestKey;
let childKey: DpopTestKey;

beforeAll(async () => {
  parentKey = await dpopTestKey();
  childKey = await dpopTestKey();
});

beforeEach(() => {
  ENV.AUTHORITY_TREE_ENABLED = true;
});

const signed = (parts?: SpawnAssertionParts) =>
  spawnAssertion(
    {
      parent: { clientId: 'lead', token: TOKEN, key: parentKey },
      child: { clientId: 'reviewer', thumbprint: childKey.thumbprint },
      issuer: ISSUER,
      scope: 'read:notes',
    },
    parts
  );

describe('checkSpawnAssertion', () => {
  const server = (algorithms?: readonly string[]) =>
    ({ dpop: { algorithms } }) as unknown as FastifyInstance;

  const check = async (
    change: Partial<SpawnExchange> = {},
    fastify = server()
  ) =>
    checkSpawnAssertion(fastify, {
      assertion: await signed(),
      hasActorToken: false,
      hasAuthorizationDetails: false,
      issuer: ISSUER,
      subject: {
        token: TOKEN,
        clientId: 'lead',
        cnf: { jkt: parentKey.thumbprint },
      },
      clientId: 'reviewer',
      proofKey: childKey.thumbprint,
      ...change,
    });

  it('takes an assertion of the key the subject token is bound to, for the key of the request', async () => {
    expect(await check()).toMatchObject({
      thumbprint: parentKey.thumbprint,
      claims: { iss: 'lead', sub: 'reviewer' },
      scopes: ['read:notes'],
    });
  });

  it('refuses one beside an actor token or authorization_details, with an unbound subject token and under its own key, whatever it says', async () => {
    const broken = { assertion: 'a.b.c' };
    for (const [change, reason] of [
      [{ hasActorToken: true }, 'spawn_assertion_with_actor_token'],
      [
        { hasAuthorizationDetails: true },
        'spawn_assertion_with_authorization_details',
      ],
      [
        { subject: { token: TOKEN, clientId: 'lead' } },
        'spawn_assertion_subject_token_unbound',
      ],
      [{ proofKey: undefined }, 'spawn_assertion_subject_token_unbound'],
      [{ proofKey: parentKey.thumbprint }, 'spawn_assertion_under_own_key'],
    ] as const)
      for (const assertion of [{}, broken])
        await expect(check({ ...change, ...assertion })).rejects.toMatchObject({
          name: 'SpawnAssertionRefusedError',
          reason,
        });
  });

  it.each([
    ['a parameter given twice', ['a.b.c', 'a.b.c'], 'malformed'],
    ['no JWT', 'x', 'malformed'],
    ['another type', { header: { typ: 'JWT' } }, 'typ'],
    [
      'a claim it does not know',
      { claims: { may_act: { sub: 'tester' } } },
      'claims_not_allowed',
    ],
  ])(
    'refuses %s with one description, and its own reason',
    async (_what, given, reason) => {
      const assertion =
        typeof given === 'string' || Array.isArray(given)
          ? given
          : await signed(given);
      await expect(check({ assertion })).rejects.toMatchObject({
        reason: `spawn_assertion_${reason}`,
        message: 'spawn_assertion is not accepted',
      });
    }
  );

  it('takes the algorithms a proof may use on this server alone', async () => {
    await expect(check({}, server(['EdDSA']))).rejects.toMatchObject({
      reason: 'spawn_assertion_alg',
    });
  });
});

const agentType = (
  clientId: string,
  spawnAllowlist?: string[],
  change: Partial<OAuthClientLike> = {}
) =>
  ({
    clientId,
    isAgent: true,
    maxAgentMode: 'exec',
    spawnAllowlist,
    ...change,
  }) as OAuthClientLike;

describe('mayStart', () => {
  const ask = (
    parent: OAuthClientLike | undefined,
    child: OAuthClientLike,
    parentId = parent?.clientId
  ) => {
    const findByClientId = vi.fn(async () => parent);
    const fastify = {
      repositories: { oauthClients: { findByClientId } },
    } as unknown as FastifyInstance;
    return mayStart(fastify, REALM, parentId, child);
  };

  it('takes an agent type that the list of the parent names, and no other', async () => {
    const lead = agentType('lead', ['reviewer']);
    expect(await ask(lead, agentType('reviewer'))).toBe(true);
    expect(await ask(lead, agentType('tester'))).toBe(false);
  });

  it('lets a type start its own only when its list names itself', async () => {
    for (const [list, allowed] of [
      [['lead'], true],
      [['reviewer'], false],
      [[], false],
      [undefined, false],
    ] as const) {
      const lead = agentType('lead', list && [...list]);
      expect(await ask(lead, lead), String(list)).toBe(allowed);
    }
  });

  it('takes no list of a client that is no agent type now, and no child that is none', async () => {
    const none = { maxAgentMode: null };
    const reviewer = agentType('reviewer');
    expect(await ask(agentType('lead', ['reviewer'], none), reviewer)).toBe(
      false
    );
    expect(
      await ask(
        agentType('lead', ['reviewer']),
        agentType('reviewer', [], none)
      )
    ).toBe(false);
  });

  it('takes no child of a client that is gone, or of a token that names none', async () => {
    expect(await ask(undefined, agentType('reviewer'), 'lead')).toBe(false);
    expect(await ask(undefined, agentType('reviewer'))).toBe(false);
  });
});

describe('typesOutsideTheLists (#1700, #1787)', () => {
  const AUDIENCE = ['https://api.example.com', 'lead', 'reviewer', 'tester'];
  const TYPES = ['lead', 'reviewer', 'tester'];

  /** Ask it of `child`, started by `parent`, in a realm whose agent types are `types`. */
  const ask = (
    child: OAuthClientLike,
    {
      parent = agentType('lead', TYPES),
      types = TYPES,
    }: { parent?: OAuthClientLike; types?: readonly string[] } = {}
  ) => {
    const agentTypesAmong = vi.fn(
      async (_realmId: string, clientIds: readonly string[]) =>
        types
          .filter((type) => clientIds.includes(type))
          .map((clientId) => ({ clientId, name: clientId }))
    );
    const findByClientId = vi.fn(async (_realmId: string, clientId: string) =>
      clientId === parent.clientId ? parent : undefined
    );
    const fastify = {
      repositories: { oauthClients: { agentTypesAmong, findByClientId } },
    } as unknown as FastifyInstance;
    return typesOutsideTheLists(
      fastify,
      REALM,
      parent.clientId,
      child,
      AUDIENCE
    );
  };

  it('names the agent types of the audience that the list leaves out, and never the type itself', async () => {
    expect(await ask(agentType('reviewer', ['tester']))).toEqual(['lead']);
    expect(await ask(agentType('reviewer', []))).toEqual(['lead', 'tester']);
    expect(await ask(agentType('reviewer'))).toEqual(['lead', 'tester']);
  });

  it('names one that the list of the parent leaves out, and never the type itself', async () => {
    const child = agentType('reviewer', ['lead', 'tester']);
    expect(await ask(child)).toEqual([]);
    for (const [list, outside] of [
      [['reviewer', 'lead'], ['tester']],
      [['reviewer'], ['lead', 'tester']],
      [[], ['lead', 'tester']],
    ] as const)
      expect(
        await ask(child, { parent: agentType('lead', [...list]) })
      ).toEqual(outside);
  });

  it('asks the list of the child alone when its parent is no agent type, or is of its own', async () => {
    const child = agentType('reviewer', ['tester']);
    for (const parent of [
      agentType('app', [], { isAgent: false, maxAgentMode: null }),
      agentType('aide', [], { maxAgentMode: null }),
      child,
    ])
      expect(await ask(child, { parent })).toEqual(['lead']);
  });

  it('takes a value that is no agent type now for a resource', async () => {
    expect(
      await ask(agentType('reviewer'), { types: ['reviewer', 'tester'] })
    ).toEqual(['tester']);
  });

  it('names none for a client that is no agent type, and while the tree is off', async () => {
    expect(
      await ask(agentType('reviewer', [], { maxAgentMode: null }))
    ).toEqual([]);
    ENV.AUTHORITY_TREE_ENABLED = false;
    expect(await ask(agentType('reviewer'))).toEqual([]);
  });
});

describe('spendSpawnAssertion', () => {
  const verified = (jti: string, thumbprint = 'k'.repeat(43)) =>
    ({
      thumbprint,
      claims: { jti, sub: 'reviewer' },
    }) as unknown as VerifiedSpawnAssertion;

  function server() {
    const stored = new Map<string, unknown[]>();
    const set = vi.fn(async (key: string, ...rest: unknown[]) => {
      if (stored.has(key)) return null;
      stored.set(key, rest);
      return 'OK';
    });
    return {
      set,
      stored,
      fastify: { redis: { set } } as unknown as FastifyInstance,
    };
  }

  it('takes an assertion once, and remembers it for as long as it could be taken', async () => {
    const { fastify, stored } = server();

    await spendSpawnAssertion(fastify, verified('one'));
    await expect(
      spendSpawnAssertion(fastify, verified('one'))
    ).rejects.toMatchObject({ reason: 'spawn_assertion_replayed' });

    expect([...stored.values()]).toEqual([
      ['1', 'EX', SPAWN_ASSERTION_REPLAY_SECONDS, 'NX'],
    ]);
  });

  it('keeps the ids of one key from those of another, and no id in the store', async () => {
    const { fastify, stored } = server();

    await spendSpawnAssertion(fastify, verified('one'));
    await spendSpawnAssertion(fastify, verified('two'));
    await spendSpawnAssertion(fastify, verified('one', 'o'.repeat(43)));

    expect(stored.size).toBe(3);
    expect(defined([...stored.keys()][0])).toMatch(
      /^spawn-assertion:jti:[0-9a-f]{64}:[0-9a-f]{64}$/
    );
  });

  it('is a 503 and no refusal while the store does not answer', async () => {
    const { fastify, set } = server();
    set.mockRejectedValue(new Error('Connection is closed.'));

    const error = await spendSpawnAssertion(fastify, verified('one')).catch(
      (failure: unknown) => failure
    );

    expect(error).toBeInstanceOf(TemporarilyUnavailableError);
    expect(error).not.toBeInstanceOf(SpawnAssertionRefusedError);
    expect(error).toMatchObject({
      retryAfterSeconds: 5,
      details: { reason: 'spawn_assertion_replay_store_unavailable' },
    });
  });
});
