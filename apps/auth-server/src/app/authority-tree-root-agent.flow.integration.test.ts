import { createHash, randomUUID } from 'node:crypto';

import { INTERACTION_API_PREFIX } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  allowApproval,
  answerApproval,
  API,
  APP,
  approve,
  askApproval,
  type AskedApproval,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  detailsForm,
  exchangeForm,
  expectRefusal,
  ledgerKinds,
  post,
  recordedReason,
  refreshForm,
  registerAgentType,
  type Tokens,
  tokensOf,
  TREE_SETTINGS,
  type TreeClient,
  type TreeWorld,
} from '../testing/authority-trees';
import { clientAssertionKey } from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  browserOf,
  CookieJar,
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { flowBrowser } from '../testing/flow-browser';
import { httpAnswer } from '../testing/http-answer';
import { rgbaPng } from '../testing/png-fixtures';

/**
 * A TREE THAT ROOTS IN AN AGENT THE PERSON OWNS (`agent_id`, ADR-014 §1 and §13,
 * #1696), end to end against a real Postgres and Redis: the agent a request names
 * is the one the consent step shows, every row of the tree in the ledger has, and
 * introspection returns for each of its tokens. An agent the person may not root a
 * tree in is refused with one answer, whatever the cause, and one that changed
 * while the person read or before the code was redeemed gives no token. The rights
 * of its root ceiling bound the request beside what the agent type is registered
 * for (#1705). With `AUTHORITY_TREE_ENABLED` off the parameter changes nothing.
 *
 * It walks the graph `authority-tree.root-agent`: every state and every transition
 * of it is reached here, on the real server.
 *
 * How the page draws the step is in the ceremony app's `consent-screen.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const { walk } = flowWalks('authority-tree/root-agent');
/** The events that lead to the first token of a tree. */
const REDEEMED = ['ASK', 'ALLOW', 'REDEEM'];

const CONSENT = 'urn:qauth:ia:consent:v1-rc.0';
const ORIGIN = 'https://auth.example.com';
const OTHER_HOST = 'beta.example.com';
const SCOPES = ['openid', 'read:notes'];
const CEILING = { scopes: SCOPES, rights: {} };
/** All a client is told of an agent that is none the person can give access to. */
const NOT_THEIRS =
  'agent_id names no agent that this person can give access to';
const OVER_CEILING = 'the agent may not ask for every requested scope';
const OVER_RIGHTS =
  'authorization_details asks for more than the agent may ask for';
const WIDGETS = 'https://git.example.com/acme/widgets';
const GEARS = 'https://git.example.com/acme/gears';
const RIGHTS = { locations: [WIDGETS], actions: ['contents:read'] };
const CARDS = {
  locations: ['https://board.example.com/acme'],
  actions: ['cards:read'],
};
type Rights = typeof RIGHTS;
/** What an agent type asks to do, one object for each of `rights`. */
const detailsOf = (...rights: Rights[]) =>
  rights.map((right) => ({ type: AGENT_TASK_TYPE, ...right }));
/** A root ceiling with every scope a request here asks for, and `rights`. */
const ceilingWith = (rights: Readonly<Record<string, Rights>>) => ({
  scopes: SCOPES,
  rights,
});

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** The agent type that roots a tree. It may start itself and the reviewer. */
let lead: TreeClient;
let reviewer: TreeClient;
/** The DPoP key of each node (#1691). */
let key: DpopTestKey;
let childKey: DpopTestKey;
let grandchildKey: DpopTestKey;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  [key, childKey, grandchildKey] = await Promise.all([
    dpopTestKey(),
    dpopTestKey(),
    dpopTestKey(),
  ]);
  const assertionKey = await clientAssertionKey();
  const typeOf = (id: string): TreeClient => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    assertionKey,
    scopes: SCOPES,
  });
  reviewer = typeOf('reviewer');
  lead = {
    ...typeOf('lead'),
    registeredRights: {
      git: {
        locations: [WIDGETS, GEARS],
        actions: ['contents:read', 'contents:write'],
      },
      board: CARDS,
      // The same right as one of `git`, which another platform may give too.
      mirror: RIGHTS,
    },
    spawnAllowlist: ['lead', 'reviewer'],
  };
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [...Object.keys(TREE_SETTINGS), 'AUTHORITY_TREE_ENABLED'])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

describe.each([true, false])(
  'with AUTHORITY_TREE_ENABLED=%s (#1696, real containers)',
  (on) => {
    let server: BootedAuthServer | undefined;
    let app: FastifyInstance;
    let world: TreeWorld;

    beforeAll(async () => {
      if (infra === undefined) return;
      server = await bootAuthServer({
        ...baseEnvironment(infra, jwt),
        ...TREE_SETTINGS,
        AUTHORITY_TREE_ENABLED: String(on),
      });
      app = server.app;
    }, 240_000);

    afterAll(async () => {
      await server?.close();
    });

    beforeEach(async () => {
      await resetE2eState(app);
      world = await createTreeWorld(app);
      for (const type of [lead, reviewer])
        await registerAgentType(app, world, type, [lead.id, reviewer.id, API]);
    });

    type NewAgent = Parameters<
      FastifyInstance['repositories']['agents']['create']
    >[1];
    type Agent = Exclude<
      Awaited<ReturnType<FastifyInstance['repositories']['agents']['create']>>,
      string
    >;

    /** An agent, of the person who approves unless it says otherwise. */
    async function createAgent(
      agent: Partial<NewAgent> = {},
      realmId = world.realm.id
    ): Promise<Agent> {
      const made = await app.repositories.agents.create(realmId, {
        handle: 'release-bot',
        displayName: 'Release bot',
        rootCeiling: CEILING,
        ownerUserId: world.userId,
        ...agent,
      });
      if (typeof made === 'string') throw new Error(made);
      return made;
    }

    /** What its owner changes on an agent nobody has changed yet. */
    async function change(
      { id, version }: Agent,
      changes: Parameters<
        FastifyInstance['repositories']['agents']['update']
      >[2]
    ): Promise<void> {
      expect(
        await app.repositories.agents.update(
          world.realm.id,
          id,
          changes,
          version
        )
      ).toMatchObject({ id });
    }

    const ask = (
      parameters?: Parameters<typeof askApproval>[3],
      client = lead
    ) => askApproval(app, world, client, parameters);

    /** What the consent step of `asked` shows. */
    async function shownOn(
      asked: AskedApproval
    ): Promise<Readonly<Record<string, unknown>>> {
      const { step, params } = await readInteractionStep(
        app,
        asked.interaction().interactionId
      );
      expect(step).toBe(CONSENT);
      return defined(params[CONSENT]);
    }

    /** The agent the consent step of `asked` names; `undefined` when it names none. */
    const namedOn = async (asked: AskedApproval): Promise<unknown> =>
      (
        (await shownOn(asked))['agent'] as {
          readonly tree: { readonly principal?: unknown };
        }
      ).tree.principal;

    /** The rights the consent step of `asked` shows. */
    const rightsOn = async (asked: AskedApproval): Promise<unknown> =>
      (
        (await shownOn(asked))['agent'] as {
          readonly tree: { readonly rights: unknown };
        }
      ).tree.rights;

    /** The introspection of an active token, by its own client. */
    async function introspected(
      client: TreeClient,
      { access_token: token }: Tokens
    ): Promise<Record<string, unknown>> {
      const response = await post(
        app,
        client,
        { token },
        { url: '/oauth/introspect' }
      );
      expect(response.statusCode, response.body).toBe(200);
      const answer = response.json<Record<string, unknown>>();
      expect(answer).toMatchObject({ active: true });
      return answer;
    }

    /** The `agent_id` of every row of a table. */
    async function agentsIn(
      table: 'authorization_codes' | 'refresh_tokens' | 'agent_token_ledger'
    ): Promise<(string | null)[]> {
      const { rows } = await app.dbPool.query<{ agent_id: string | null }>(
        `SELECT agent_id FROM ${table}`
      );
      return rows.map(({ agent_id }) => agent_id);
    }

    /** The data of every event of `type`, oldest first. */
    async function recorded(
      type: string
    ): Promise<Readonly<Record<string, unknown>>[]> {
      const { rows } = await app.dbPool.query<{
        data: Record<string, unknown>;
      }>('SELECT data FROM events WHERE type = $1 ORDER BY seq', [
        `urn:qauth:event:${type}:v1-rc.0`,
      ]);
      return rows.map(({ data }) => data);
    }

    /** The keys of every interaction Redis holds. */
    const interactions = async () =>
      (await app.redis.keys('*'))
        .filter((name) => name.includes('interaction'))
        .sort();

    /** Holds a URL to an error at the redirect URI of `client`, which has nothing else. */
    function expectErrorAt(
      location: unknown,
      error: string,
      error_description: string,
      client = lead
    ): void {
      const told = new URL(String(location));
      expect(told.href.split('?')[0]).toBe(client.redirectUri);
      expect(Object.fromEntries(told.searchParams)).toEqual({
        error,
        error_description,
        state: 'tree-state',
        iss: world.realm.issuer,
      });
    }

    if (!on) {
      it('answers a request with the parameter as one without it, whatever it holds and whoever sends it', async () => {
        await createAgent();
        for (const client of [lead, APP])
          for (const agent_id of [
            'release-bot',
            'No Agent',
            ['release-bot', 'release-bot'],
          ])
            await walk(
              {
                given: { treeOn: false },
                events: ['ASK'],
                ends: 'requestGoesOn',
              },
              async () =>
                expect(
                  (await shownOn(await ask({ agent_id }, client)))['agent']
                ).toEqual(client === APP ? undefined : {})
            );

        const tokens = await approve(app, world, lead, {
          key,
          asks: { agent_id: 'release-bot' },
        });
        expect(await introspected(lead, tokens)).not.toHaveProperty(
          'qauth_delegation'
        );
        expect(await agentsIn('authorization_codes')).toEqual([null]);
        expect(await agentsIn('refresh_tokens')).toEqual([null]);
        expect(await agentsIn('agent_token_ledger')).toEqual([]);
      });

      it('has no address for the picture of an agent', async () => {
        const { statusCode } = await app.inject(
          `/interaction/v1-rc.0/agent/${randomUUID()}/avatar/${'ab'.repeat(32)}`
        );
        expect(statusCode).toBe(404);
      });
      return;
    }

    describe('an agent of the person’s own', () => {
      it.each(['handle', 'id'] as const)(
        'is the agent of every token of the tree, named by its %s: on the ledger’s rows and in introspection, and in no token',
        async (by) => {
          const bot = await createAgent();
          const tree = await buildTree(app, world, {
            root: { client: lead, key, asks: { agent_id: bot[by] } },
            refreshed: { from: 'root', by: 'refresh', key },
            narrowed: { from: 'refreshed', key },
            child: { from: 'refreshed', key: childKey },
            grandchild: { from: 'child', client: reviewer, key: grandchildKey },
          });

          expect(tree.grandchild.row).toMatchObject({
            kind: 'spawn',
            depth: 2,
          });
          for (const [name, token] of Object.entries<BuiltToken>(tree)) {
            expect(token.row?.agentId, name).toBe(bot.id);
            const answer = await introspected(token.client, token);
            expect(answer['qauth_delegation'], name).toMatchObject({
              node_id: token.row?.nodeId,
              agent: { id: bot.id, handle: 'release-bot' },
            });
            // The token is its client's, and says nothing of the agent.
            for (const said of [bot.id, bot.handle])
              expect(JSON.stringify(token.claims), name).not.toContain(said);
          }
          expect(tree.root.claims['act']).toMatchObject({ sub: lead.id });
          expect(await agentsIn('authorization_codes')).toEqual([bot.id]);
          expect(await agentsIn('refresh_tokens')).toEqual([bot.id, bot.id]);
        }
      );

      it('is named on the consent step before the code of its tree is made', async () => {
        const bot = await createAgent();
        const asked = await ask({ agent_id: bot.handle });
        await walk({ events: ['ASK'], ends: 'showingAgent' }, async () => {
          expect(await namedOn(asked)).toEqual({
            id: bot.id,
            handle: 'release-bot',
            name: 'Release bot',
          });
          return httpAnswer(
            await browserOf(app)(new CookieJar(), {
              method: 'GET',
              url: `${INTERACTION_API_PREFIX}/${asked.interaction().interactionId}`,
            })
          );
        });

        const form = await allowApproval(app, lead, asked);
        await walk({ events: REDEEMED, ends: 'tree_rooted' }, async () => {
          const response = await post(app, lead, form, { key });
          expect(await agentsIn('agent_token_ledger')).toEqual([bot.id]);
          return httpAnswer(response);
        });
      });

      it('shows its picture from the realm’s own origin, also while its profile is private', async () => {
        const bot = await createAgent({ profileVisibility: 'private' });
        const image = rgbaPng(4, 3);
        const sha256 = createHash('sha256').update(image).digest('hex');
        await app.repositories.agentAvatars.put(
          world.realm.id,
          bot.id,
          { width: 4, height: 3, image, sha256 },
          null
        );

        const { avatar } = (await namedOn(
          await ask({ agent_id: bot.handle })
        )) as { avatar: { url: string } };
        expect(avatar).toEqual({
          url: `/interaction/v1-rc.0/agent/${bot.id}/avatar/${sha256}`,
          width: 4,
          height: 3,
        });
        const shown = await app.inject(avatar.url);
        expect(shown.statusCode).toBe(200);
        expect(shown.headers['content-type']).toBe('image/png');
        expect(shown.rawPayload.equals(image)).toBe(true);

        // Another digest and another agent are as one nobody has.
        for (const url of [
          avatar.url.replace(sha256, 'ab'.repeat(32)),
          avatar.url.replace(bot.id, randomUUID()),
        ])
          expect((await app.inject(url)).statusCode).toBe(404);
      });

      it('is asked about again though the person allowed the client and had it remembered, for this agent or another', async () => {
        await createAgent();
        const other = await createAgent({
          handle: 'docs-bot',
          displayName: 'Docs bot',
        });
        await approve(app, world, lead, {
          key,
          remember: true,
          asks: { agent_id: 'release-bot' },
        });

        for (const [agent_id, name] of [
          [other.handle, 'Docs bot'],
          ['release-bot', 'Release bot'],
        ] as const)
          // Without the `prompt` that asks for the step by itself.
          expect(
            await namedOn(await ask({ agent_id, prompt: [] }))
          ).toMatchObject({ name });
      });
    });

    describe('a request that names no agent', () => {
      it('has the consent step, the tokens and the introspection it had', async () => {
        // One of the person's that the request could have named.
        await createAgent();

        const shown = await shownOn(await ask());
        const scope = (name: string, text?: string) => ({
          scope: name,
          ...(text === undefined ? {} : { text }),
          sensitive: false,
          dangerous: false,
        });
        expect(shown).toEqual({
          scopes: [
            scope('openid', 'Verify your identity'),
            scope('read:notes'),
          ],
          resources: [],
          audience: [lead.id, reviewer.id, API],
          agent: {
            tree: {
              agents: [lead, reviewer].map(({ id }) => ({
                client_id: id,
                name: id,
              })),
              max_depth: 4,
              continues: false,
              rights: [],
            },
          },
          remember_default: true,
        });

        const { root } = await buildTree(app, world, {
          root: { client: lead, key },
        });
        expect(Object.keys(root.claims).sort()).toEqual(
          [
            'iss',
            'sub',
            'client_id',
            'jti',
            'token_use',
            'client_name',
            'scope',
            'act',
            'cnf',
            'auth_time',
            'amr',
            'tree_id',
            'aud',
            'iat',
            'exp',
          ].sort()
        );
        const answer = await introspected(lead, root);
        expect(Object.keys(answer)).toEqual([
          'active',
          'sub',
          'client_id',
          'exp',
          'iat',
          'iss',
          'aud',
          'scope',
          'token_type',
          'cnf',
          'jti',
          'tree_id',
          'token_use',
          'act',
          'qauth_delegation',
        ]);
        expect(answer['qauth_delegation']).toEqual({
          node_id: root.row?.nodeId,
          depth: 0,
          revoked: false,
          chain: [],
        });
        for (const table of [
          'authorization_codes',
          'refresh_tokens',
          'agent_token_ledger',
        ] as const)
          expect(await agentsIn(table), table).toEqual([null]);
      });
    });

    describe('an agent the person may root no tree in', () => {
      /** An agent of each kind, and how a request names it. */
      const KINDS = {
        unknown: async () => 'nobody-bot',
        unknownId: async () => randomUUID(),
        ofAnotherRealm: async () => {
          const { realm } = await app.repositories.realms.createWithPrimaryHost(
            { name: 'beta', issuer: `https://${OTHER_HOST}`, enabled: true },
            OTHER_HOST
          );
          const ownerUserId = await registerPasswordAccount(
            app,
            'owner@beta.example.test',
            undefined,
            { host: OTHER_HOST }
          );
          return (await createAgent({ ownerUserId }, realm.id)).id;
        },
        notOwned: async () => {
          const ownerUserId = await registerPasswordAccount(
            app,
            'neighbour@example.test'
          );
          const handle = 'neighbour-bot';
          return (await createAgent({ handle, ownerUserId })).handle;
        },
        inactive: async () => {
          const bot = await createAgent({ handle: 'retired-bot' });
          await change(bot, { active: false });
          return bot.handle;
        },
      } as const;

      it('is refused after the sign-in with one answer, whichever it is, and the events tell them apart', async () => {
        const before = await interactions();
        const answers: unknown[] = [];
        for (const [kind, agent, exit] of [
          ['unknown', 'unknown', 'agent_unknown'],
          ['unknownId', 'unknown', 'agent_unknown'],
          ['ofAnotherRealm', 'ofAnotherRealm', 'agent_of_another_realm'],
          ['notOwned', 'notOwned', 'agent_not_owned'],
          ['inactive', 'inactive', 'agent_inactive'],
        ] as const) {
          const { response } = await ask({ agent_id: await KINDS[kind]() });
          await walk(
            {
              given: { agent },
              events: ['ASK'],
              ends: `invalid_request.${exit}`,
            },
            () => httpAnswer(response)
          );
          const { location } = response.headers;
          expectErrorAt(location, 'invalid_request', NOT_THEIRS);
          answers.push([response.statusCode, location, response.body]);
        }

        // To the byte.
        expect(new Set(answers.map((one) => JSON.stringify(one))).size).toBe(1);
        expect(
          (await recorded('authorization.failed')).map(({ error, reason }) => [
            error,
            reason,
          ])
        ).toEqual([
          ['invalid_request', 'agent_unknown'],
          ['invalid_request', 'agent_unknown'],
          ['invalid_request', 'agent_of_another_realm'],
          ['invalid_request', 'agent_not_owned'],
          ['invalid_request', 'agent_inactive'],
        ]);
        expect(await interactions()).toEqual(before);
      });

      it('is their own too, while their account is not verified', async () => {
        const bot = await createAgent();
        await app.dbPool.query(
          `UPDATE user_credentials
              SET credential_data = credential_data || '{"email_verified": false}'
            WHERE user_id = $1`,
          [world.userId]
        );

        const before = await interactions();
        const { response } = await ask({ agent_id: bot.handle });
        await walk(
          {
            given: { ownerVerified: false },
            events: ['ASK'],
            ends: 'invalid_request.agent_owner_not_verified',
          },
          () => httpAnswer(response)
        );

        expectErrorAt(response.headers.location, 'invalid_request', NOT_THEIRS);
        expect(await recordedReason(app, 'authorization.failed')).toBe(
          'agent_owner_not_verified'
        );
        expect(await recorded('user.agent_ownership_refused')).toEqual([
          expect.objectContaining({ action: 'agent_root' }),
        ]);
        expect(await interactions()).toEqual(before);
      });

      it.each([
        ['one scope of two', { scopes: ['openid'], rights: {} }, SCOPES],
        ['no scope at all', undefined, ['openid']],
      ])(
        'asks for more than its root ceiling, which has %s: invalid_scope, and no interaction starts',
        async (_what, rootCeiling, scopes) => {
          const bot = await createAgent({ rootCeiling });
          const before = await interactions();

          const { response } = await ask({
            agent_id: bot.handle,
            scope: scopes.join(' '),
          });
          await walk(
            {
              given: { scopes: 'outside' },
              events: ['ASK'],
              ends: 'invalid_scope.outside_root_ceiling',
            },
            () => httpAnswer(response)
          );

          expectErrorAt(
            response.headers.location,
            'invalid_scope',
            OVER_CEILING
          );
          expect(await recordedReason(app, 'authorization.failed')).toBe(
            'outside_root_ceiling'
          );
          expect(await interactions()).toEqual(before);
        }
      );
    });

    describe('an agent_id the endpoint does not take', () => {
      it.each([
        ['an agent client without a mode', () => AGENT],
        ['a client that is no agent', () => APP],
      ])('is refused from %s, before anyone signs in', async (_who, of) => {
        const client = of();
        await createAgent();
        const before = await interactions();

        const { response } = await ask({ agent_id: 'release-bot' }, client);
        await walk(
          {
            given: { asker: 'otherClient' },
            events: ['ASK'],
            ends: 'invalid_request.agent_id_not_agent_type',
          },
          () => httpAnswer(response)
        );

        expectErrorAt(
          response.headers.location,
          'invalid_request',
          'agent_id is taken only from an agent type of this server',
          client
        );
        expect(await recordedReason(app, 'authorization.failed')).toBe(
          'agent_id_not_agent_type'
        );
        expect(await interactions()).toEqual(before);
      });

      it.each<[string, string | string[]]>([
        ['in capital letters', 'Release-Bot'],
        ['of one letter', 'r'],
        ['twice', ['release-bot', 'release-bot']],
      ])('is refused %s', async (_how, agent_id) => {
        await createAgent();
        const before = await interactions();

        const { response } = await ask({ agent_id });
        await walk(
          {
            given: { parameter: 'malformed' },
            events: ['ASK'],
            ends: 'invalid_request.agent_id_malformed',
          },
          () => httpAnswer(response)
        );

        expectErrorAt(
          response.headers.location,
          'invalid_request',
          'agent_id must be given once, as the handle or the id of an agent'
        );
        expect(await recordedReason(app, 'authorization.failed')).toBe(
          'agent_id_malformed'
        );
        expect(await interactions()).toEqual(before);
      });
    });

    describe('the rights of its root ceiling (#1705)', () => {
      it('let the person see a request within them and within the type’s, and its tokens carry exactly what was asked', async () => {
        const bot = await createAgent({
          rootCeiling: ceilingWith({
            git: { ...RIGHTS, locations: [WIDGETS, GEARS] },
            board: CARDS,
          }),
        });
        const details = detailsOf(RIGHTS, CARDS);
        const asks = { agent_id: bot.handle };
        const asked = await ask({ ...asks, ...detailsForm(details) });
        expect(await namedOn(asked)).toMatchObject({ id: bot.id });
        // The type has the first for `mirror` too, and the ceiling has not.
        expect(await rightsOn(asked)).toEqual([
          { adapters: ['git'], ...RIGHTS },
          { adapters: ['board'], ...CARDS },
        ]);

        const { root } = await buildTree(app, world, {
          root: { client: lead, key, details, asks },
        });
        expect(root.authorization_details).toEqual(details);
        expect(root.claims['authorization_details']).toEqual(details);
        expect(root.row).toMatchObject({
          agentId: bot.id,
          authorizationDetails: details,
        });
      });

      const gears = { ...RIGHTS, locations: [WIDGETS, GEARS] };
      const write = { ...RIGHTS, actions: ['contents:read', 'contents:write'] };
      it.each<[string, Record<string, Rights>, Rights[], Rights[]]>([
        ['a place outside them', { git: RIGHTS }, [gears], [gears]],
        ['an action outside them', { git: RIGHTS }, [write], [write]],
        [
          'a right of an adapter they do not name, beside one within them',
          { git: RIGHTS },
          [RIGHTS, CARDS],
          [CARDS],
        ],
        [
          'a right of an adapter they name with empty lists',
          { board: { locations: [], actions: [] } },
          [CARDS],
          [CARDS],
        ],
        [
          'a right they hold for another adapter than the type does',
          { elsewhere: RIGHTS },
          [RIGHTS],
          [RIGHTS],
        ],
        ['any right, where they are none', {}, [RIGHTS], [RIGHTS]],
      ])(
        'refuse %s after the sign-in, though the type is registered for it, and no interaction starts',
        async (_what, rights, objects, outsideRights) => {
          const bot = await createAgent({ rootCeiling: ceilingWith(rights) });
          const before = await interactions();

          const { response } = await ask({
            agent_id: bot.handle,
            ...detailsForm(detailsOf(...objects)),
          });
          await walk(
            {
              given: { rights: 'outside' },
              events: ['ASK'],
              ends: 'invalid_authorization_details.outside_root_ceiling',
            },
            () => httpAnswer(response)
          );

          expectErrorAt(
            response.headers.location,
            'invalid_authorization_details',
            OVER_RIGHTS
          );
          expect(await recorded('authorization.failed')).toEqual([
            {
              error: 'invalid_authorization_details',
              reason: 'outside_root_ceiling',
              outsideRights,
            },
          ]);
          expect(await interactions()).toEqual(before);
        }
      );

      it('do not widen what the agent type is registered for', async () => {
        const remove = { ...RIGHTS, actions: ['contents:delete'] };
        const bot = await createAgent({
          rootCeiling: ceilingWith({ git: remove }),
        });
        const before = await interactions();

        const { response } = await ask({
          agent_id: bot.handle,
          ...detailsForm(detailsOf(remove)),
        });

        expectErrorAt(
          response.headers.location,
          'invalid_authorization_details',
          'authorization_details asks for more than this agent type is registered for'
        );
        expect(await recorded('authorization.failed')).toEqual([
          {
            error: 'invalid_authorization_details',
            reason: 'outside_registered_rights',
            outsideRights: [remove],
          },
        ]);
        expect(await interactions()).toEqual(before);
      });

      it('bound no request that names no agent', async () => {
        await createAgent({ rootCeiling: ceilingWith({}) });
        const details = detailsOf(write, RIGHTS, CARDS);
        const asked = await ask(detailsForm(details));
        expect(await rightsOn(asked)).toEqual([
          { adapters: ['git'], ...write },
          { adapters: ['git', 'mirror'], ...RIGHTS },
          { adapters: ['board'], ...CARDS },
        ]);
        const { root } = await buildTree(app, world, {
          root: { client: lead, key, details },
        });
        expect(root.claims['authorization_details']).toEqual(details);
        expect(root.row).toMatchObject({ agentId: null });
      });

      it('leave a live tree what it has, whether they are lowered or raised', async () => {
        const bot = await createAgent({
          rootCeiling: ceilingWith({ git: RIGHTS }),
        });
        const details = detailsOf(RIGHTS);
        const { root } = await buildTree(app, world, {
          root: {
            client: lead,
            key,
            details,
            asks: { agent_id: bot.handle },
          },
        });

        let held: Tokens = root;
        for (const [n, rootCeiling] of [
          ceilingWith({}),
          ceilingWith({ git: { ...write, locations: [WIDGETS, GEARS] } }),
        ].entries()) {
          await change({ ...bot, version: bot.version + n }, { rootCeiling });
          held = await tokensOf(app, lead, refreshForm(held), { key });
          expect(
            decodeJwtClaims(held.access_token)['authorization_details']
          ).toEqual(details);
          // And what it passes on is still a part of its own.
          const narrowed = await tokensOf(
            app,
            lead,
            { ...exchangeForm(held), ...detailsForm(details) },
            { key }
          );
          expect(narrowed.authorization_details).toEqual(details);
        }
        expectRefusal(
          await post(
            app,
            lead,
            { ...exchangeForm(held), ...detailsForm(detailsOf(write)) },
            { key }
          ),
          400,
          'invalid_authorization_details'
        );
      });
    });

    describe('an agent that changes on the way', () => {
      const LOWERED = { rootCeiling: { scopes: ['openid'], rights: {} } };

      it.each([
        [
          'is deactivated',
          'deactivated',
          { active: false },
          'invalid_request.deactivated_since',
          NOT_THEIRS,
          'agent_inactive',
        ],
        [
          'may ask for less',
          'lowered',
          LOWERED,
          'invalid_scope.lowered_since',
          OVER_CEILING,
          'outside_root_ceiling',
        ],
      ] as const)(
        'gives no code when it %s while the person reads',
        async (_what, since, changes, exit, problem, reason) => {
          const bot = await createAgent();
          const asked = await ask({ agent_id: bot.handle });
          expect(await namedOn(asked)).toMatchObject({ id: bot.id });
          await change(bot, changes);

          await walk(
            { given: { since }, events: ['ASK', 'ALLOW'], ends: exit },
            async () => {
              const response = await answerApproval(app, asked);
              expectErrorAt(
                response.json<{ location: string }>().location,
                defined(exit.split('.')[0]),
                problem
              );
              return httpAnswer(response);
            }
          );

          expect(await recordedReason(app, 'consent.denied')).toBe(reason);
          expect(await agentsIn('authorization_codes')).toEqual([]);
        }
      );

      it('gives no code when a right the request asks for left its ceiling while the person reads (#1705)', async () => {
        const bot = await createAgent({
          rootCeiling: ceilingWith({ git: RIGHTS }),
        });
        const asked = await ask({
          agent_id: bot.handle,
          ...detailsForm(detailsOf(RIGHTS)),
        });
        expect(await namedOn(asked)).toMatchObject({ id: bot.id });
        await change(bot, { rootCeiling: CEILING });

        await walk(
          {
            given: { since: 'rightTaken' },
            events: ['ASK', 'ALLOW'],
            ends: 'invalid_authorization_details.right_taken_since',
          },
          async () => {
            const response = await answerApproval(app, asked);
            expectErrorAt(
              response.json<{ location: string }>().location,
              'invalid_authorization_details',
              OVER_RIGHTS
            );
            return httpAnswer(response);
          }
        );

        expect(await recorded('consent.denied')).toEqual([
          {
            error: 'invalid_authorization_details',
            reason: 'outside_root_ceiling',
            outsideRights: [RIGHTS],
          },
        ]);
        expect(await agentsIn('authorization_codes')).toEqual([]);
      });

      it.each<[string, (bot: Agent, other: Agent) => Promise<void>, string]>([
        [
          'it has another name',
          (bot) => change(bot, { displayName: 'Deploy bot' }),
          'Deploy bot',
        ],
        [
          'its handle is another agent’s',
          async (bot, other) => {
            await change(bot, { handle: 'former-bot' });
            await change(other, { handle: 'release-bot' });
          },
          'Docs bot',
        ],
      ])(
        'gives no code and asks again when %s by the time the person allows it',
        async (_what, meanwhile, name) => {
          const bot = await createAgent();
          const other = await createAgent({
            handle: 'docs-bot',
            displayName: 'Docs bot',
          });
          const browser = flowBrowser(app, ORIGIN);
          const asked = await ask({ agent_id: 'release-bot' });
          const { jar, interactionId: id } = asked.interaction();

          await walk(
            {
              given: { since: 'renamed' },
              events: ['ASK', 'ALLOW'],
              ends: 'asked_again',
            },
            async () => {
              const response = await browser.answer(
                { jar, id, response: asked.response },
                { decision: 'allow', remember: 'true' },
                { meanwhile: () => meanwhile(bot, other) }
              );
              const next = await browser.expectAt(jar, response, 'consent');
              expect(next.id).not.toBe(id);
              const { params } = await browser.stepOf(next);
              expect(defined(params)[CONSENT]).toMatchObject({
                agent: { tree: { principal: { name } } },
              });
              return httpAnswer(response);
            }
          );
          expect(await agentsIn('authorization_codes')).toEqual([]);
        }
      );

      it('gives no code and asks again when its ceiling holds a right for other adapters by the time the person allows it (#1705)', async () => {
        const bot = await createAgent({
          rootCeiling: ceilingWith({ git: RIGHTS, mirror: RIGHTS }),
        });
        const browser = flowBrowser(app, ORIGIN);
        const asked = await ask({
          agent_id: bot.handle,
          ...detailsForm(detailsOf(RIGHTS)),
        });
        expect(await rightsOn(asked)).toEqual([
          { adapters: ['git', 'mirror'], ...RIGHTS },
        ]);
        const { jar, interactionId: id } = asked.interaction();

        const response = await browser.answer(
          { jar, id, response: asked.response },
          { decision: 'allow', remember: 'true' },
          {
            meanwhile: () =>
              change(bot, { rootCeiling: ceilingWith({ mirror: RIGHTS }) }),
          }
        );

        const next = await browser.expectAt(jar, response, 'consent');
        expect(next.id).not.toBe(id);
        const { params } = await browser.stepOf(next);
        expect(defined(params)[CONSENT]).toMatchObject({
          agent: {
            tree: { rights: [{ adapters: ['mirror'], ...RIGHTS }] },
          },
        });
        expect(await agentsIn('authorization_codes')).toEqual([]);
      });

      it('gives no code when it is deactivated during the answer, which waits for the row of the agent', async () => {
        const bot = await createAgent();
        const asked = await ask({ agent_id: bot.handle });
        await deactivateWhile(bot, async (waiting) => {
          const answer = answerApproval(app, asked);
          await waiting();
          return async () =>
            expectErrorAt(
              (await answer).json<{ location: string }>().location,
              'invalid_request',
              NOT_THEIRS
            );
        });
        expect(await recordedReason(app, 'consent.denied')).toBe(
          'agent_inactive'
        );
        expect(await agentsIn('authorization_codes')).toEqual([]);
      });

      /**
       * Deactivate the agent in a transaction that commits once what `start` starts
       * waits for it. The first check of that reads the agent as it still is.
       */
      async function deactivateWhile(
        bot: Agent,
        start: (waiting: () => Promise<void>) => Promise<() => Promise<void>>
      ): Promise<void> {
        const holder = await app.dbPool.connect();
        try {
          await holder.query('BEGIN');
          await holder.query('UPDATE agents SET active = false WHERE id = $1', [
            bot.id,
          ]);
          const settle = await start(() =>
            expect
              .poll(
                async () => {
                  const { rows } = await app.dbPool.query<{ waiting: number }>(
                    `SELECT count(*)::int AS waiting FROM pg_stat_activity
                      WHERE datname = current_database() AND wait_event_type = 'Lock'`
                  );
                  return rows[0]?.waiting;
                },
                { timeout: 10_000, interval: 10 }
              )
              .toBe(1)
          );
          await holder.query('COMMIT');
          await settle();
        } finally {
          // Closed, not handed back: after a failure its transaction is open.
          holder.release(true);
        }
      }

      /** Holds that the code of `form` is spent, and that no token came of it. */
      async function expectSpent(
        form: Readonly<Record<string, string>>
      ): Promise<void> {
        expect(await ledgerKinds(app)).toEqual([]);
        expect(await agentsIn('refresh_tokens')).toEqual([]);
        expectRefusal(
          await post(app, lead, form, { key }),
          400,
          'invalid_grant'
        );
      }

      it.each([
        [
          'is deactivated',
          'deactivated',
          { active: false },
          'invalid_grant.agent_inactive',
          'agent_inactive',
        ],
        [
          'may ask for less',
          'lowered',
          LOWERED,
          'invalid_scope.lowered_later',
          'outside_root_ceiling',
        ],
      ] as const)(
        'gives no token when it %s between the answer and the exchange, and the code is spent',
        async (_what, later, changes, exit, reason) => {
          const bot = await createAgent();
          const form = await allowApproval(
            app,
            lead,
            await ask({ agent_id: bot.handle })
          );
          await change(bot, changes);

          await walk(
            { given: { later }, events: REDEEMED, ends: exit },
            async () => {
              const response = await post(app, lead, form, { key });
              expectRefusal(response, 400, defined(exit.split('.')[0]));
              return httpAnswer(response);
            }
          );

          expect(await recordedReason(app)).toBe(reason);
          // Also once the agent is as it was.
          await change(
            { ...bot, version: bot.version + 1 },
            { active: true, rootCeiling: CEILING }
          );
          await expectSpent(form);
        }
      );

      it.each<[string, string, (bot: Agent) => Promise<unknown>, string]>([
        [
          'its ceiling',
          'rightTaken',
          (bot) => change(bot, { rootCeiling: CEILING }),
          'outside_root_ceiling',
        ],
        [
          'what its agent type is registered for',
          'registrationTaken',
          () =>
            app.dbPool.query(
              `UPDATE oauth_clients SET registered_rights = '{}' WHERE client_id = $1`,
              [lead.id]
            ),
          'outside_registered_rights',
        ],
      ])(
        'gives no token when a right the person allowed left %s between the answer and the exchange, and the code is spent (#1705)',
        async (_what, later, meanwhile, reason) => {
          const bot = await createAgent({
            rootCeiling: ceilingWith({ git: RIGHTS }),
          });
          const form = await allowApproval(
            app,
            lead,
            await ask({
              agent_id: bot.handle,
              ...detailsForm(detailsOf(RIGHTS)),
            })
          );
          await meanwhile(bot);

          await walk(
            {
              given: { later },
              events: REDEEMED,
              ends:
                later === 'rightTaken'
                  ? 'invalid_authorization_details.right_taken_later'
                  : 'invalid_authorization_details.registration_taken_later',
            },
            async () => {
              const response = await post(app, lead, form, { key });
              expectRefusal(response, 400, 'invalid_authorization_details');
              return httpAnswer(response);
            }
          );

          expect((await recorded('token.request_failed')).at(-1)).toEqual({
            grantType: 'authorization_code',
            error: 'invalid_authorization_details',
            reason,
            outsideRights: [RIGHTS],
          });
          await expectSpent(form);
        }
      );

      it('gives no token when it is deactivated during the exchange, which waits for the row of the agent', async () => {
        const bot = await createAgent();
        const form = await allowApproval(
          app,
          lead,
          await ask({ agent_id: bot.handle })
        );

        await deactivateWhile(bot, async (waiting) => {
          const exchange = post(app, lead, form, { key });
          await waiting();
          return async () =>
            expectRefusal(await exchange, 400, 'invalid_grant');
        });

        expect(await recordedReason(app)).toBe('agent_inactive');
        await expectSpent(form);
      });
    });

    it('says nothing of the agent in an ID token', async () => {
      const bot = await createAgent();
      const tokens = await approve(app, world, lead, {
        key,
        asks: { agent_id: bot.id },
      });
      const claims = JSON.stringify(decodeJwtClaims(defined(tokens.id_token)));
      for (const said of [bot.id, bot.handle])
        expect(claims).not.toContain(said);
    });
  }
);
