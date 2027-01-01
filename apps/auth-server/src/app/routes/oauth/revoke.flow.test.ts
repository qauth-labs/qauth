import formbody from '@fastify/formbody';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { decodeJwt, UnsecuredJWT } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { ENV } = vi.hoisted(() => ({
  ENV: {
    AUTHORITY_TREE_ENABLED: true,
    INTROSPECT_RATE_LIMIT: 60,
    INTROSPECT_RATE_WINDOW: 60,
    FIRST_PARTY_BACKEND_PEERS: [],
  },
}));
vi.mock('../../../config/env', () => ({ env: ENV }));
vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});
vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));

import { clientSecretsStub } from '../../../testing/client-secrets';
import { httpAnswer } from '../../../testing/http-answer';
import { type LedgerRow, memoryLedger } from '../../../testing/memory-ledger';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { emitUserEvent } from '../../helpers/user-events';
import errorHandler from '../../plugins/error-handler';
import revokeRoute from './revoke';

/**
 * The walks of `authority-tree.revocation` (#1702, #1711) on the real revocation
 * route, with its ledger and its denylist held in memory: what one token ends, what a
 * second request and another client get, and what a store that fails leaves
 * behind. `authority-tree-revocation.integration.test.ts` makes the same requests
 * to a booted server, where the walk is the database's and the locks are real.
 */

const { id, walk } = flowWalks('authority-tree/revocation');

const REALM = testRealm({ id: 'realm-1' });
const USER = '0199f9a0-11aa-7b22-8c33-4d44e55f6601';
const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
/** The refresh token of the tree, which `lead` holds. */
const GRANT = 'the-refresh-token';

let app: FastifyInstance;
let store: ReturnType<typeof memoryLedger>;
/** The refresh token of the tree: whether its family is live. */
let grantIsLive: boolean;
/** The denylist: the key of each token on it. */
let denylist: Set<string>;
/** Whether the cache takes writes. */
let cacheIsUp: boolean;

function write(key: string): string {
  if (!cacheIsUp) throw new Error('READONLY');
  denylist.add(key);
  return 'OK';
}

beforeEach(async () => {
  vi.clearAllMocks();
  ENV.AUTHORITY_TREE_ENABLED = true;
  store = memoryLedger();
  grantIsLive = true;
  denylist = new Set();
  cacheIsUp = true;
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.decorate('repositories', {
    agentTokenLedger: store.ledger,
    oauthClientSecrets: clientSecretsStub(),
    oauthClients: {
      findByClientId: vi.fn(async (_realmId: string, clientId: string) => ({
        id: `row-${clientId}`,
        clientId,
        clientSecretHash: 'hash',
        enabled: true,
        audience: null,
      })),
    },
    refreshTokens: {
      findByTokenHashIncludingRevoked: vi.fn(
        async (_realmId: string, hash: string) =>
          hash === GRANT
            ? {
                id: 'refresh-1',
                userId: USER,
                oauthClientId: 'row-lead',
                familyId: 'family-1',
                treeId: TREE,
              }
            : undefined
      ),
      // With what the database does as the revocation commits.
      revokeFamily: vi.fn(
        async (_familyId: string, reason: 'client_revocation', tx: never) => {
          if (!grantIsLive) return 0;
          grantIsLive = false;
          await store.ledger.endTree(
            { realmId: REALM.id, treeId: TREE, endedBy: 'system', reason },
            tx
          );
          return 1;
        }
      ),
      findLogoutOnlySessionLeftBy: vi.fn(async () => undefined),
      lockForRevocation: vi.fn(async () => undefined),
    },
    users: { findById: vi.fn(async () => ({ id: USER, enabled: true })) },
  } as never);
  app.decorate('db', {
    // What a transaction that fails wrote is gone.
    transaction: async (work: (tx: object) => Promise<unknown>) => {
      const before = store.rows.map((row) => ({ ...row }));
      const grantWasLive = grantIsLive;
      try {
        return await work({});
      } catch (error) {
        store.rows.splice(0, store.rows.length, ...before);
        grantIsLive = grantWasLive;
        throw error;
      }
    },
  } as never);
  app.decorate('passwordHasher', {
    verifyPassword: vi.fn(async () => true),
  } as never);
  app.decorate('redis', {
    setex: vi.fn(async (key: string) => write(key)),
    pipeline: () => {
      const keys: string[] = [];
      return {
        setex: (key: string) => keys.push(key),
        exec: async () =>
          keys.map((key) => {
            try {
              return [null, write(key)];
            } catch (error) {
              return [error, undefined];
            }
          }),
      };
    },
  } as never);
  app.decorate('jwtUtils', {
    hashRefreshToken: (token: string) => token,
    verifyOwnAccessToken: vi.fn(async (_realm: unknown, token: string) => {
      const { client_id, tree_id, ...claims } = decodeJwt(token);
      return { ...claims, clientId: client_id, treeId: tree_id };
    }),
  } as never);
  supplyRequestRealm(app, REALM);
  await app.register(errorHandler);
  await app.register(formbody);
  await app.register(revokeRoute);
});

afterEach(async () => {
  await app.close();
});

/** A token as the route reads one: its claims, and no signature. */
function signed(claims: Record<string, unknown> = {}): {
  readonly token: string;
  readonly jti: string;
} {
  const now = Math.floor(Date.now() / 1000);
  const jti = crypto.randomUUID();
  const token = new UnsecuredJWT({
    sub: USER,
    client_id: 'lead',
    tree_id: TREE,
    jti,
    iat: now,
    exp: now + 600,
    ...claims,
  }).encode();
  return { token, jti };
}

interface Minted {
  readonly token: string;
  readonly row: LedgerRow;
}

/** A token of the tree, in the node of `joins` or in a new one under `parent`. */
async function mint(
  kind: LedgerRow['kind'],
  { joins, parent }: { joins?: Minted; parent?: Minted } = {}
): Promise<Minted> {
  const { token, jti } = signed();
  const row = await store.ledger.insert({
    jti,
    treeId: TREE,
    nodeId: joins?.row.nodeId ?? crypto.randomUUID(),
    realmId: REALM.id,
    userId: USER,
    kind,
    clientId: 'lead',
    parentJti: parent?.row.jti,
    parentNodeId: parent?.row.nodeId ?? joins?.row.parentNodeId,
    scope: [],
    aud: [],
    depth: 0,
    issuedAt: Date.now(),
    expiresAt: Date.now() + 600_000,
  });
  return { token, row };
}

/** A root that was refreshed, two children, one renewed, and a grandchild under it. */
async function tree() {
  const root = await mint('root');
  const refreshed = await mint('refresh', { joins: root });
  const child = await mint('spawn', { parent: root });
  const renewed = await mint('spawn', { joins: child, parent: refreshed });
  const grandchild = await mint('spawn', { parent: renewed });
  const sibling = await mint('spawn', { parent: refreshed });
  return { root, refreshed, child, renewed, grandchild, sibling };
}

/** What the endpoint answers `client`, which revokes `token`. */
const revoke = async (
  token: string,
  { client = 'lead', hint = 'access_token' } = {}
) =>
  httpAnswer(
    await app.inject({
      method: 'POST',
      url: '/revoke',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        token,
        token_type_hint: hint,
        client_id: client,
        client_secret: 'secret',
      }).toString(),
    })
  );

/** What it answers the client that revokes the tree's refresh token. */
const revokeGrant = () => revoke(GRANT, { hint: 'refresh_token' });

const jtis = (tokens: readonly Minted[]) =>
  tokens.map(({ row }) => row.jti).sort();
/** The tokens the ledger has revoked. */
const ended = () =>
  store.rows
    .filter(({ revokedAt }) => revokedAt !== null)
    .map(({ jti }) => jti)
    .sort();
/** The tokens on the denylist. */
const denied = () => [...denylist].map((key) => key.split(':')[1]).sort();
/** Whom each recorded revocation names. */
const named = () =>
  vi.mocked(emitUserEvent).mock.calls.map(([, , , options]) => options?.userId);

const ENDED = ['REVOKE_TOKEN', 'DONE', 'DONE', 'DONE'];

describe(`${id}: a token of a tree`, () => {
  it('ends its node with everything below it, whichever token of the node it is', async () => {
    await walk({ events: ENDED, ends: 'revoked.node' }, async () => {
      const { child, renewed, grandchild } = await tree();
      const answer = await revoke(child.token);

      expect(ended()).toEqual(jtis([child, renewed, grandchild]));
      expect(denied()).toEqual(ended());
      expect(named()).toEqual([USER]);
      return answer;
    });
  });

  it("ends the whole tree when it is of the root's node, a refreshed one too", async () => {
    await walk(
      { given: { token: 'ofRoot' }, events: ENDED, ends: 'revoked.tree' },
      async () => {
        const { refreshed } = await tree();
        const answer = await revoke(refreshed.token);

        expect(ended()).toEqual(store.rows.map(({ jti }) => jti).sort());
        expect(denied()).toEqual(ended());
        return answer;
      }
    );
  });

  it('is answered the same a second time, and the denylist is written again', async () => {
    await walk(
      {
        given: { endedBefore: true },
        events: ENDED,
        ends: 'revoked.before',
      },
      async () => {
        const { child } = await tree();
        await revoke(child.token);
        const first = ended();
        denylist.clear();
        const answer = await revoke(child.token);

        expect(ended()).toEqual(first);
        expect(denied()).toEqual(first);
        expect(named()).toEqual([USER, null]);
        return answer;
      }
    );
  });

  it('has ended although the denylist cannot be written, and a retry writes it', async () => {
    let token = '';
    await walk(
      {
        events: ['REVOKE_TOKEN', 'DONE', 'DONE', 'FAIL.unavailable'],
        ends: 'temporarily_unavailable.token_denylist',
      },
      async () => {
        const { child, renewed, grandchild } = await tree();
        token = child.token;
        cacheIsUp = false;
        const answer = await revoke(token);

        expect(ended()).toEqual(jtis([child, renewed, grandchild]));
        expect(denied()).toEqual([]);
        return answer;
      }
    );
    cacheIsUp = true;
    expect((await revoke(token)).status).toBe(200);
    expect(denied()).toEqual(ended());
  });
});

describe(`${id}: the refresh token of a tree`, () => {
  it.each([true, false])(
    'ends the whole tree, which grew from it, with the tree on: %s',
    async (treeOn) => {
      await walk(
        {
          given: { token: 'ofGrant', treeOn },
          events: ['REVOKE_TOKEN', 'DONE', 'DONE'],
          ends: 'revoked.tree',
        },
        async () => {
          ENV.AUTHORITY_TREE_ENABLED = treeOn;
          const tokens = Object.values(await tree());
          const answer = await revokeGrant();

          expect(ended()).toEqual(jtis(tokens));
          expect(denied()).toEqual(ended());
          expect(named()).toEqual([USER]);
          return answer;
        }
      );
    }
  );

  it('is answered the same a second time, and the denylist is written again', async () => {
    await walk(
      {
        given: { token: 'ofGrant', endedBefore: true },
        events: ['REVOKE_TOKEN', 'DONE', 'DONE'],
        ends: 'revoked.before',
      },
      async () => {
        await tree();
        await revokeGrant();
        const first = ended();
        denylist.clear();
        const answer = await revokeGrant();

        expect(ended()).toEqual(first);
        expect(denied()).toEqual(first);
        expect(named()).toEqual([USER, null]);
        return answer;
      }
    );
  });

  it('has ended although the denylist cannot be written', async () => {
    await walk(
      {
        given: { token: 'ofGrant' },
        events: ['REVOKE_TOKEN', 'DONE', 'FAIL.unavailable'],
        ends: 'temporarily_unavailable.token_denylist',
      },
      async () => {
        await tree();
        cacheIsUp = false;
        const answer = await revokeGrant();

        expect(grantIsLive).toBe(false);
        expect(denied()).toEqual([]);
        return answer;
      }
    );
  });

  it('stays, with its tree, when the revocation fails', async () => {
    await walk(
      {
        given: { token: 'ofGrant' },
        events: ['REVOKE_TOKEN', 'FAIL.server'],
        ends: 'server_error.ledger',
      },
      async () => {
        await tree();
        vi.mocked(emitUserEvent).mockRejectedValueOnce(new Error('store down'));
        const answer = await revokeGrant();

        expect(grantIsLive).toBe(true);
        expect(ended()).toEqual([]);
        expect(denied()).toEqual([]);
        return answer;
      }
    );
  });
});

describe(`${id}: a token that is revoked by itself`, () => {
  it.each([
    ['in no tree', true, { token: 'outsideTree' }, { tree_id: undefined }],
    ['of a tree while the tree is off', false, { treeOn: false }, {}],
  ])('is one %s', async (_, treeOn, given, claims) => {
    await walk(
      { given, events: ['REVOKE_TOKEN', 'DONE'], ends: 'revoked.token' },
      async () => {
        ENV.AUTHORITY_TREE_ENABLED = treeOn;
        await tree();
        const { token, jti } = signed(claims);
        const answer = await revoke(token);

        expect(denied()).toEqual([jti]);
        expect(ended()).toEqual([]);
        return answer;
      }
    );
  });

  it('is one the ledger does not know', async () => {
    await walk(
      {
        given: { token: 'notInLedger' },
        events: ['REVOKE_TOKEN', 'DONE', 'DONE'],
        ends: 'revoked.token',
      },
      async () => {
        const { token, jti } = signed();
        const answer = await revoke(token);
        expect(denied()).toEqual([jti]);
        return answer;
      }
    );
  });

  it('is not revoked while the denylist cannot be written', async () => {
    await walk(
      {
        given: { token: 'outsideTree' },
        events: ['REVOKE_TOKEN', 'FAIL.server'],
        ends: 'server_error.token_denylist',
      },
      async () => {
        cacheIsUp = false;
        const answer = await revoke(signed({ tree_id: undefined }).token);
        expect(named()).toEqual([]);
        return answer;
      }
    );
  });
});

describe(`${id}: what ends nothing`, () => {
  it('answers the same for a token of another client', async () => {
    await walk(
      {
        given: { token: 'ofAnotherClient' },
        events: ['REVOKE_TOKEN'],
        ends: 'nothing_revoked.another_client',
      },
      async () => {
        const { child } = await tree();
        const answer = await revoke(child.token, { client: 'reviewer' });
        expect(ended()).toEqual([]);
        expect(denied()).toEqual([]);
        expect(named()).toEqual([null]);
        return answer;
      }
    );
  });

  it.each([
    [
      'cannot be read',
      ['REVOKE_TOKEN', 'FAIL.server'],
      () =>
        vi
          .spyOn(store.ledger, 'findByJti')
          .mockRejectedValue(new Error('gone')),
    ],
    [
      'takes the end and not its event',
      ['REVOKE_TOKEN', 'DONE', 'FAIL.server'],
      () =>
        vi.mocked(emitUserEvent).mockRejectedValueOnce(new Error('store down')),
    ],
  ])('fails when the ledger %s', async (_, events, breakIt) => {
    await walk({ events, ends: 'server_error.ledger' }, async () => {
      const { child } = await tree();
      breakIt();
      const answer = await revoke(child.token);
      expect(ended()).toEqual([]);
      expect(denied()).toEqual([]);
      return answer;
    });
  });
});
