import { randomUUID } from 'node:crypto';

import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  AIDE,
  API,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  ends,
  expectRefusal,
  ownerCall,
  post,
  refreshForm,
  setAudience,
  standing,
  tokensOf,
  TREE_SETTINGS,
  type TreeWorld,
} from '../testing/authority-trees';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  askSsf,
  newPollReceiver,
  newPollStream,
  runTransmitter,
} from '../testing/ssf-receiver';

/**
 * WHO IS TOLD THAT AN AUTHORITY TREE OR A NODE OF ONE ENDED (ADR-014 §6, #1736), end
 * to end against a real Postgres and Redis: the trees are of real tokens, each ends as
 * a request or the database ends it, and a receiver of shared signals polls its
 * stream for the CAEP `session-revoked` of it.
 *
 * Every test waits until nothing is left to tell, to fan out or to sign, and then
 * looks at all the SETs its receivers have: one too many is as wrong as one missing.
 *
 * Which ends are left to tell of and which tokens a node had is in the database
 * library's `agent-tree-announcements.integration.test.ts`, and what the SET of each
 * event holds in `libs/server/ssf`. That a SET verifies with the transmitter's keys is
 * in `ssf-poll.integration.test.ts`, and the roles apart, each on its own database
 * user, in `database-users.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CAEP = 'https://schemas.openid.net/secevent/caep/event-type/';
const SESSION_REVOKED = `${CAEP}session-revoked`;
const CREDENTIAL_CHANGE = `${CAEP}credential-change`;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [
    ...Object.keys(TREE_SETTINGS),
    'AUTHORITY_TREE_ENABLED',
    'SSF_TRANSMITTER_ENABLED',
  ])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

const boot = (): Promise<BootedAuthServer> =>
  bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: 'true',
    SSF_TRANSMITTER_ENABLED: 'true',
  });

/** What a receiver reads in a SET about a session or a token that was revoked. */
interface Told {
  readonly subject: unknown;
  readonly by: unknown;
  readonly why: unknown;
}

describe('session-revoked for what ends in an Authority Tree (#1736, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let key: DpopTestKey;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot();
    app = server.app;
    key = await dpopTestKey();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    await runTransmitter(app);
  });

  /** A receiver the person's tokens may reach, whose stream asks for `events` about `userId`. */
  async function receiver({
    events = [SESSION_REVOKED],
    userId = world.userId,
  }: {
    readonly events?: readonly string[];
    readonly userId?: string;
  } = {}): Promise<() => Promise<Told[]>> {
    const { realm } = world;
    const who = await newPollReceiver(app, realm.id);
    await app.repositories.oauthConsents.upsertGrant(realm.id, userId, who.id, [
      'openid',
    ]);
    const streamId = await newPollStream(app, who, undefined, events);
    const added = await askSsf(app, who, 'POST', '/ssf/subjects/add', {
      stream_id: streamId,
      subject: { format: 'iss_sub', iss: realm.issuer, sub: userId },
    });
    expect(added.statusCode, added.body).toBe(200);
    // The first fan-out of a realm with a stream starts at the newest event, so nothing
    // may end before it.
    await vi.waitFor(
      async () => {
        const { rowCount } = await app.dbPool.query(
          `SELECT 1 FROM event_delivery_positions
            WHERE realm_id = $1 AND destination_kind = 'ssf'`,
          [realm.id]
        );
        expect(rowCount).toBe(1);
      },
      { timeout: 10_000, interval: 50 }
    );
    return async () => {
      const answer = await askSsf(app, who, 'POST', `/ssf/poll/${streamId}`, {
        returnImmediately: true,
      });
      expect(answer.statusCode, answer.body).toBe(200);
      return Object.values(answer.json<{ sets: Record<string, string> }>().sets)
        .map((set) => decodeJwtClaims(set))
        .map((claims): Told => {
          const about = defined(
            (claims['events'] as Record<string, Record<string, unknown>>)[
              SESSION_REVOKED
            ]
          );
          expect(about['event_timestamp']).toBe(claims['iat']);
          return {
            subject: claims['sub_id'],
            by: about['initiating_entity'],
            why: (about['reason_admin'] as { en?: string } | undefined)?.en,
          };
        });
    };
  }

  /** Resolves once every end was told of, and every event of it has become its SETs. */
  async function settled(): Promise<void> {
    await vi.waitFor(
      async () => {
        const { rows } = await app.dbPool.query(
          `SELECT (SELECT count(*) FROM agent_tree_ends WHERE announced_at IS NULL)::int AS untold,
                  (SELECT count(*) FROM events e
                    WHERE NOT EXISTS (
                      SELECT 1 FROM event_delivery_positions p
                       WHERE p.realm_id = e.realm_id AND p.destination_kind = 'ssf'
                         AND (p.xid, p.seq) >= (e.xid, e.seq)))::int AS unread,
                  (SELECT count(*) FROM event_deliveries
                    WHERE destination_kind = 'ssf' AND status = 'pending')::int AS pending`
        );
        expect(rows).toEqual([{ untold: 0, unread: 0, pending: 0 }]);
      },
      { timeout: 20_000, interval: 100 }
    );
  }

  const treeIdOf = ({ claims }: BuiltToken) => String(claims['tree_id']);

  /** The subject of a whole tree: the person, and the tree as their session. */
  const treeSubject = (root: BuiltToken) => ({
    format: 'complex',
    user: { format: 'iss_sub', iss: world.realm.issuer, sub: world.userId },
    session: { format: 'opaque', id: treeIdOf(root) },
  });

  /** The subject of a node: one of its tokens. */
  const nodeSubject = ({ claims }: BuiltToken) => ({
    format: 'jwt_id',
    iss: world.realm.issuer,
    jti: claims['jti'],
  });

  const revoke = async (token: BuiltToken) => {
    const response = await post(
      app,
      token.client,
      { token: token.access_token },
      { url: '/oauth/revoke' }
    );
    expect(response.statusCode, response.body).toBe(200);
  };

  /** {@link ownerCall}, answered with success. */
  async function asOwner(
    method: 'POST' | 'DELETE',
    path: string,
    payload?: Record<string, unknown>
  ): Promise<void> {
    const response = await (
      await ownerCall(app, world, method, path, { payload })
    )();
    expect(response.statusCode, response.body).toBeLessThan(300);
  }

  /** What `agent_tree_end` is called with by whoever ends a tree by hand or for an admin. */
  const endTree = (
    { repositories, db }: Pick<FastifyInstance, 'db' | 'repositories'>,
    root: BuiltToken,
    endedBy: `admin:${string}` | 'system',
    afterwards: () => void = () => undefined
  ) =>
    db.transaction(async (tx) => {
      await repositories.refreshTokens.lockForRevocation(world.userId, tx);
      const marked = await repositories.agentTokenLedger.endTree(
        {
          realmId: world.realm.id,
          treeId: treeIdOf(root),
          endedBy,
          reason: 'admin_signed_out',
        },
        tx
      );
      afterwards();
      return marked;
    });

  /** How many ends nobody was told of yet. */
  async function untold(): Promise<number> {
    const { rows } = await app.dbPool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM agent_tree_ends WHERE announced_at IS NULL'
    );
    return defined(rows[0]).count;
  }

  it.each<
    [string, string, string, (root: BuiltToken) => Promise<unknown>, string]
  >([
    [
      'its owner ends it',
      'user',
      'The person whose session it is ended it.',
      (root) => asOwner('POST', `/agent-sessions/${treeIdOf(root)}/revoke`),
      'request',
    ],
    [
      'an admin ends it',
      'admin',
      'An admin signed the account out everywhere.',
      (root) => endTree(app, root, `admin:${randomUUID()}`),
      'job',
    ],
    [
      'its refresh token is used a second time',
      'system',
      'A refresh token was used a second time.',
      async (root) => {
        await tokensOf(app, AGENT, refreshForm(root));
        expectRefusal(
          await post(app, AGENT, refreshForm(root)),
          400,
          'invalid_grant'
        );
      },
      'job',
    ],
  ])(
    'sends one about the tree when %s, by the %s',
    async (_, by, why, end, teller) => {
      const told = await receiver();
      const { root } = await buildTree(app, world, {
        root: {},
        child: { from: 'root' },
      });

      await end(root);

      // A request tells of its own end before it answers.
      if (teller === 'request') expect(await untold()).toBe(0);
      await settled();
      expect(await told()).toEqual([{ subject: treeSubject(root), by, why }]);
    }
  );

  it('sends one about the token of a node that ends with three below it', async () => {
    const told = await receiver();
    const tree = await buildTree(app, world, {
      root: {},
      node: { from: 'root' },
      one: { from: 'node' },
      two: { from: 'node' },
      below: { from: 'one' },
    });

    await revoke(tree.node);
    expect(await untold()).toBe(0);

    expect((await standing(app, tree)).active).toEqual(['root']);
    await settled();
    expect(await told()).toEqual([
      {
        subject: nodeSubject(tree.node),
        by: 'system',
        why: 'The client of a token of the agent revoked it.',
      },
    ]);
  });

  it('sends one about each of the two tokens of a renewed node, and none about the one it narrowed', async () => {
    const told = await receiver();
    const tree = await buildTree(app, world, {
      root: {},
      child: { from: 'root', key },
      renewed: { from: 'root', key },
      narrowed: { from: 'child', key },
    });

    await asOwner(
      'POST',
      `/agent-tokens/${String(tree.narrowed.claims['jti'])}/revoke`
    );

    await settled();
    const sets = await told();
    expect(sets.map(({ by }) => by)).toEqual(['user', 'user']);
    expect(sets.map(({ subject }) => subject)).toEqual(
      expect.arrayContaining([
        nodeSubject(tree.child),
        nodeSubject(tree.renewed),
      ])
    );
  });

  it('sends none for what has ended before', async () => {
    const told = await receiver();
    const { root, child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });
    await revoke(root);
    await settled();
    expect(await told()).toHaveLength(1);

    await revoke(root);
    await revoke(child);
    await asOwner('POST', `/agent-sessions/${treeIdOf(root)}/revoke`);

    await settled();
    expect(await told()).toHaveLength(1);
  });

  it('sends none for an end that is rolled back', async () => {
    const told = await receiver();
    const tree = await buildTree(app, world, { root: {} });

    await expect(
      endTree(app, tree.root, 'system', () => {
        throw new Error('rolled back');
      })
    ).rejects.toThrow('rolled back');

    await settled();
    expect(await told()).toEqual([]);
    expect(await ends(app)).toEqual([]);
    expect((await standing(app, tree)).active).toEqual(['root']);
  });

  it('sends exactly one, with the time of the end, for an end that no process told of before it stopped', async () => {
    const before = await receiver();
    const { root } = await buildTree(app, world, { root: {} });
    await settled();
    expect(await before()).toEqual([]);
    await defined(server).close();
    server = undefined;

    // A process that stops right after its commit.
    const stopped = Fastify();
    await stopped.register(databasePlugin, {
      config: {
        connectionString: defined(infra).postgres.connectionString,
      },
    });
    await stopped.ready();
    expect(await endTree(stopped, root, 'system')).toBe(1);
    await stopped.close();

    server = await boot();
    app = server.app;
    await settled();

    // The receiver's own token is older than the restart, and still good.
    const sets = await before();
    expect(sets).toEqual([
      {
        subject: treeSubject(root),
        by: 'system',
        why: 'An admin signed the account out everywhere.',
      },
    ]);
    const { rows } = await app.dbPool.query(
      `SELECT e.time = t.ended_at AS at_its_end, t.announced_at > t.ended_at AS told_later
         FROM events e, agent_tree_ends t
        WHERE e.type = 'urn:qauth:event:agent.tree_revoked:v1-rc.0'`
    );
    expect(rows).toEqual([{ at_its_end: true, told_later: true }]);
  }, 240_000);

  it('says that the person did it when they withdraw the consent of the agent, though the database ends the tree', async () => {
    const told = await receiver();
    const { root } = await buildTree(app, world, { root: {} });
    const { rows } = await app.dbPool.query<{ id: string }>(
      `SELECT c.id FROM oauth_consents c JOIN oauth_clients o ON o.id = c.oauth_client_id
        WHERE c.user_id = $1 AND o.client_id = $2`,
      [world.userId, AGENT.id]
    );

    await asOwner('DELETE', `/consents/${defined(rows[0]).id}`);
    expect(await untold()).toBe(0);

    expect(await ends(app)).toMatchObject([
      { ended_by: 'system', reason: 'consent_revoked' },
    ]);
    await settled();
    expect(await told()).toEqual([
      {
        subject: treeSubject(root),
        by: 'user',
        why: 'The consent the session started from was withdrawn.',
      },
    ]);
  });

  it('sends one about each tree and each node that a deleted agent type had', async () => {
    const told = await receiver();
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    const own = await buildTree(app, world, { root: { client: AIDE } });
    const other = await buildTree(app, world, {
      root: {},
      aide: { from: 'root', client: AIDE },
    });
    const aide = defined(
      await app.repositories.oauthClients.findByClientId(
        world.realm.id,
        AIDE.id
      )
    );

    await app.repositories.oauthClients.delete(world.realm.id, aide.id);

    await settled();
    const sets = await told();
    expect(sets).toHaveLength(2);
    expect(sets).toEqual(
      expect.arrayContaining(
        [treeSubject(own.root), nodeSubject(other.aide)].map((subject) => ({
          subject,
          by: 'system',
          why: 'The client was deleted.',
        }))
      )
    );
  });

  it('sends nothing to a stream that did not ask for it, nor to one with another person', async () => {
    const { id: otherUserId } = await app.repositories.users.create(
      { realmId: world.realm.id },
      testPrimaryCredential()
    );
    const asked = await receiver();
    const otherEvents = await receiver({ events: [CREDENTIAL_CHANGE] });
    const otherPerson = await receiver({ userId: otherUserId });
    const { root, child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });

    await revoke(child);
    await revoke(root);

    await settled();
    expect(await asked()).toHaveLength(2);
    expect(await otherEvents()).toEqual([]);
    expect(await otherPerson()).toEqual([]);
  });

  it('sends the sign-out of the person as before, about the person alone, and the tree goes on', async () => {
    const told = await receiver();
    const tree = await buildTree(app, world, { root: {} });

    await asOwner('POST', '/sessions/end-all');

    await settled();
    expect(await told()).toEqual([
      {
        subject: {
          format: 'iss_sub',
          iss: world.realm.issuer,
          sub: world.userId,
        },
        by: 'user',
        why: undefined,
      },
    ]);
    expect((await standing(app, tree)).active).toEqual(['root']);
  });
});
