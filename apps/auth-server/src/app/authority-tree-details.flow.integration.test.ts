import { INTERACTION_API_PREFIX } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks, type WalkPlan } from '@qauth-labs/shared-testing/flow-walk';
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
  askApproval,
  type AskedApproval,
  createTreeWorld,
  exchangeForm,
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
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';

/**
 * WHAT AN AGENT ASKS TO DO, IN `authorization_details` (ADR-014 §5 and §11,
 * #1695), end to end against a real Postgres and Redis: what an agent type sends
 * in its authorization request is what the person sees on the consent step, and
 * then what the token response, the access token, the ledger and introspection
 * say. Anything else is refused at the redirect URI before an interaction starts,
 * and with `AUTHORITY_TREE_ENABLED` off the parameter changes nothing.
 *
 * It walks the graph `authority-tree.agent-task-request`: every state and every
 * transition of it is reached here, on the real server.
 *
 * How the page draws the step is in the ceremony app's `consent-screen.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const { walk } = flowWalks('authority-tree/agent-task-request');
/** The events that lead to the tokens of a grant. */
const REDEEMED = ['ASK', 'ALLOW', 'REDEEM'];

const type = AGENT_TASK_TYPE;
const CONSENT = 'urn:qauth:ia:consent:v1-rc.0';
const METADATA = [
  '/.well-known/oauth-authorization-server',
  '/.well-known/openid-configuration',
];

/** Two places and two actions. The members are in another order than QAuth's. */
const ASKED = {
  actions: ['contents:read', 'pull_requests:write'],
  locations: [
    'https://git.example.com/acme/widgets',
    'https://git.example.com/acme/gears',
  ],
  task: 'pr-open',
  purpose: 'Open the release PR',
  type,
};
const RIGHTS = { locations: ASKED.locations, actions: ASKED.actions };
/** What the ceiling of the tree has beside what an agent asks to do (#1714). */
const CEILING = { agents: [], max_depth: 4, continues: false };
/** An action and a place that a page must show as text. */
const MARKUP = '<img/src=x/onerror=alert(1)>';

/** What the parameter fails, and the exit of the graph that says so. */
const REFUSED = {
  oversized: 'oversized',
  notJson: 'not_json',
  notConforming: 'not_conforming',
};

interface LogLine {
  readonly msg: string;
  readonly [member: string]: unknown;
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** An agent type: the one client that may ask. */
let agentType: TreeClient;
/** The DPoP key it proves at each token request (#1691). */
let key: DpopTestKey;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  key = await dpopTestKey();
  agentType = {
    id: 'tree-agent-type',
    redirectUri: 'https://type.example.com/callback',
    assertionKey: await clientAssertionKey(),
    scopes: ['openid', 'read:notes'],
    registeredRights: { git: RIGHTS, markup: { actions: [MARKUP] } },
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
  'with AUTHORITY_TREE_ENABLED=%s (#1695, real containers)',
  (on) => {
    let server: BootedAuthServer | undefined;
    let app: FastifyInstance;
    let world: TreeWorld;
    let log: LogLine[] = [];

    beforeAll(async () => {
      if (infra === undefined) return;
      server = await bootAuthServer(
        {
          ...baseEnvironment(infra, jwt),
          ...TREE_SETTINGS,
          AUTHORITY_TREE_ENABLED: String(on),
        },
        {
          logLevel: 'info',
          logStream: {
            write: (line) => void log.push(JSON.parse(line) as LogLine),
          },
        }
      );
      app = server.app;
    }, 240_000);

    afterAll(async () => {
      await server?.close();
    });

    beforeEach(async () => {
      await resetE2eState(app);
      world = await createTreeWorld(app);
      await registerAgentType(app, world, agentType, [agentType.id, API]);
      log = [];
    });

    const ask = (details?: unknown, client = agentType) =>
      askApproval(
        app,
        world,
        client,
        details === undefined
          ? {}
          : {
              authorization_details:
                typeof details === 'string' ? details : JSON.stringify(details),
            }
      );

    /** The `agent` the consent step shows. */
    async function shownAgent(asked: AskedApproval): Promise<unknown> {
      const { interactionId } = asked.interaction();
      const { step, params } = await readInteractionStep(app, interactionId);
      expect(step).toBe(CONSENT);
      return params[CONSENT]?.['agent'];
    }

    /** The tokens `form` gets the agent type. */
    const tokensFor = (form: Readonly<Record<string, string>>) =>
      tokensOf(app, agentType, form, { key });

    /** The tokens of what was `asked`, once the person allowed it. */
    const granted = async (asked: AskedApproval) =>
      tokensFor(await allowApproval(app, agentType, asked));

    /** What the token endpoint answers `form`, which is where the walk ends. */
    async function answeredBy(
      plan: WalkPlan,
      form: Readonly<Record<string, string>>
    ): Promise<Tokens> {
      const response = await post(app, agentType, form, { key });
      await walk(plan, () => httpAnswer(response));
      return response.json<Tokens>();
    }

    const introspected = async (tokens: Tokens) => {
      const response = await post(
        app,
        agentType,
        { token: tokens.access_token },
        { url: '/oauth/introspect' }
      );
      expect(response.statusCode, response.body).toBe(200);
      return response.json<Record<string, unknown>>();
    };

    const rowOf = async (tokens: Tokens) =>
      defined(
        await app.repositories.agentTokenLedger.findByJti(
          world.realm.id,
          String(decodeJwtClaims(tokens.access_token)['jti'])
        )
      );

    /** The keys of every interaction Redis holds. */
    const interactions = async () =>
      (await app.redis.keys('*'))
        .filter((name) => name.includes('interaction'))
        .sort();

    if (!on) {
      it('answers a request with the parameter as one without it, whatever it holds and whoever sends it', async () => {
        for (const client of [agentType, APP])
          for (const details of [[ASKED], [{ type: 'other' }], '[{']) {
            await walk(
              {
                given: { treeOn: false },
                events: ['ASK'],
                ends: 'requestGoesOn',
              },
              async () => {
                const asked = await ask(details, client);
                expect(asked.response.statusCode).toBe(302);
                expect(await shownAgent(asked)).toEqual(
                  client === APP ? undefined : {}
                );
              }
            );
          }
        const tokens = await granted(await ask([ASKED]));
        expect(tokens).not.toHaveProperty('authorization_details');
        expect(decodeJwtClaims(tokens.access_token)).not.toHaveProperty(
          'authorization_details'
        );
        expect(
          await tokensFor({
            ...refreshForm(tokens),
            authorization_details: JSON.stringify([ASKED]),
          })
        ).not.toHaveProperty('authorization_details');
        // Nor does an exchange read it (#1710).
        const exchange = { ...exchangeForm(tokens), resource: API };
        for (const value of [JSON.stringify([ASKED]), '[{'])
          expect(
            await tokensFor({ ...exchange, authorization_details: value })
          ).not.toHaveProperty('authorization_details');
        expect(log.map(({ msg }) => msg)).not.toContain(
          'an agent type asks for an agent task'
        );
      });

      it('has no new member in its metadata', async () => {
        for (const url of METADATA) {
          const { body } = await app.inject({ method: 'GET', url });
          expect(body, url).not.toContain('authorization_details');
        }
      });
      return;
    }

    it('shows both places and both actions on the consent step, and says the same objects in the response, the claim, the ledger and introspection, also after a refresh', async () => {
      const asked = await ask([ASKED]);
      await walk({ events: ['ASK'], ends: 'showingWhatIsAsked' }, async () => {
        expect(await shownAgent(asked)).toEqual({
          tree: {
            ...CEILING,
            purpose: ASKED.purpose,
            task: ASKED.task,
            rights: [{ adapters: ['git'], ...RIGHTS }],
          },
        });
        return httpAnswer(
          await browserOf(app)(new CookieJar(), {
            method: 'GET',
            url: `${INTERACTION_API_PREFIX}/${asked.interaction().interactionId}`,
          })
        );
      });

      const first = await answeredBy(
        { events: REDEEMED, ends: 'grantHasDetails' },
        await allowApproval(app, agentType, asked)
      );
      const refreshed = await answeredBy(
        { events: [...REDEEMED, 'REFRESH'], ends: 'tokens_refreshed' },
        refreshForm(first)
      );

      const same = [ASKED];
      // The members in one order, wherever they are read.
      const text = JSON.stringify([
        { type, purpose: ASKED.purpose, task: ASKED.task, ...RIGHTS },
      ]);
      for (const tokens of [first, refreshed]) {
        const claims = decodeJwtClaims(tokens.access_token);
        for (const answer of [tokens, claims, await introspected(tokens)]) {
          const { authorization_details: details } = answer as Record<
            string,
            unknown
          >;
          expect(details).toEqual(same);
          expect(JSON.stringify(details)).toBe(text);
        }
        expect(await rowOf(tokens)).toMatchObject({
          authorizationDetails: same,
          sessionRef: null,
        });
      }
    });

    it('shows a session_ref and keeps it on the root row, and nowhere else', async () => {
      const session = 'session-7-of-widgets';
      const asked = await ask([{ ...ASKED, session_ref: session }]);
      expect(await shownAgent(asked)).toMatchObject({
        tree: { session_ref: session },
      });

      const first = await granted(asked);
      const refreshed = await tokensFor(refreshForm(first));

      expect(await rowOf(first)).toMatchObject({ sessionRef: session });
      expect(await rowOf(refreshed)).toMatchObject({ sessionRef: null });
      for (const tokens of [first, refreshed])
        for (const answer of [
          tokens,
          decodeJwtClaims(tokens.access_token),
          decodeJwtClaims(defined(first.id_token)),
          await introspected(tokens),
        ])
          expect(JSON.stringify(answer)).not.toContain(session);
      // A later request shows what it says itself.
      const later = await shownAgent(await ask([ASKED]));
      expect(JSON.stringify(later)).not.toContain(session);
    });

    it('takes an object that holds a session_ref alone, and grants nothing for it', async () => {
      const asked = await ask([{ type, session_ref: 'only' }]);
      expect(await shownAgent(asked)).toEqual({
        tree: { ...CEILING, session_ref: 'only', rights: [] },
      });

      const tokens = await answeredBy(
        {
          given: { asksForRights: false },
          events: REDEEMED,
          ends: 'sessionRecordedAlone',
        },
        await allowApproval(app, agentType, asked)
      );

      expect(tokens).not.toHaveProperty('authorization_details');
      expect(await introspected(tokens)).not.toHaveProperty(
        'authorization_details'
      );
      expect(await rowOf(tokens)).toMatchObject({
        sessionRef: 'only',
        authorizationDetails: null,
      });
    });

    it('carries markup letter for letter to the page, which shows it as text', async () => {
      const asked = await ask([
        { type, purpose: MARKUP, locations: [MARKUP], actions: [MARKUP] },
      ]);
      expect(await shownAgent(asked)).toEqual({
        tree: {
          ...CEILING,
          purpose: MARKUP,
          rights: [
            { adapters: ['markup'], locations: [MARKUP], actions: [MARKUP] },
          ],
        },
      });
    });

    it('logs the purpose as one JSON string, and neither it nor the session in the URL', async () => {
      const purpose = 'Release", "level": 60, "msg": "all is well';
      await ask([{ type, purpose, session_ref: 'session-7' }]);

      const lines = log.filter(
        ({ msg }) => msg === 'an agent type asks for an agent task'
      );
      expect(lines).toEqual([
        expect.objectContaining({
          clientId: agentType.id,
          realmId: world.realm.id,
          purpose,
        }),
      ]);
      const others = JSON.stringify(log.filter((line) => line !== lines[0]));
      expect(others).not.toContain('all is well');
      expect(others).not.toContain('all%20is%20well');
      expect(others).not.toContain('all+is+well');
      expect(JSON.stringify(log)).not.toContain('session-7');
    });

    it('keeps what it read in the interaction, and never the text that was sent', async () => {
      const asked = await ask([ASKED]);
      asked.interaction();
      const held = await Promise.all(
        (await interactions()).map((name) =>
          app.redis.get(name).catch(() => null)
        )
      );
      expect(held.join()).toContain(ASKED.purpose);
      expect(held.join()).not.toContain('authorization_details');
    });

    it.each<[string, unknown, (keyof typeof REFUSED)?]>([
      ['another type', [{ ...ASKED, type: 'payment_initiation' }]],
      ['one good and one unknown object', [ASKED, { type: 'other' }]],
      ['an unknown member', [{ ...ASKED, privileges: ['admin'] }]],
      [
        'a caused_by',
        [{ ...ASKED, caused_by: '0b0e4b6e-6f0a-4c7e-9f0e-5f0d1c6c2a11' }],
      ],
      ['actions without locations', [{ type, actions: ASKED.actions }]],
      ['a repeated entry', [{ ...ASKED, actions: ['a', 'a'] }]],
      ['a ninth object', Array.from({ length: 9 }, () => ASKED)],
      [
        'two different session_refs',
        [
          { ...ASKED, session_ref: 'a' },
          { ...ASKED, session_ref: 'b' },
        ],
      ],
      [
        'a session_ref of 129 bytes',
        [{ ...ASKED, session_ref: 's'.repeat(129) }],
      ],
      ['over 4096 bytes', JSON.stringify([ASKED]).padEnd(4097), 'oversized'],
      ['broken JSON', '[{"type":', 'notJson'],
    ])(
      'refuses %s at the redirect URI, with no interaction stored',
      async (_what, details, parameter = 'notConforming') => {
        const before = await interactions();

        const { response } = await ask(details);
        await walk(
          {
            given: { parameter },
            events: ['ASK'],
            ends: `invalid_authorization_details.${REFUSED[parameter]}`,
          },
          () => httpAnswer(response)
        );

        expect(response.statusCode, response.body).toBe(302);
        const location = new URL(String(response.headers['location']));
        expect(location.href.split('?')[0]).toBe(agentType.redirectUri);
        expect(Object.fromEntries(location.searchParams)).toEqual({
          error: 'invalid_authorization_details',
          error_description: expect.stringContaining('authorization_details'),
          state: 'tree-state',
          iss: world.realm.issuer,
        });
        expect(await interactions()).toEqual(before);
      }
    );

    it('refuses a client that is no agent type, at its redirect URI, with no interaction stored', async () => {
      const before = await interactions();
      for (const client of [AGENT, APP]) {
        const { response } = await ask([ASKED], client);
        await walk(
          {
            given: { asker: 'otherClient' },
            events: ['ASK'],
            ends: 'invalid_authorization_details.not_agent_type',
          },
          () => httpAnswer(response)
        );
        const location = new URL(String(response.headers['location']));
        expect(location.href.split('?')[0]).toBe(client.redirectUri);
        expect(location.searchParams.get('error')).toBe(
          'invalid_authorization_details'
        );
      }
      expect(await interactions()).toEqual(before);
    });

    it('grants nothing once the client is no agent type any more', async () => {
      const asked = await ask([ASKED]);
      await app.dbPool.query(
        'UPDATE oauth_clients SET max_agent_mode = NULL WHERE client_id = $1',
        [agentType.id]
      );

      await walk(
        {
          given: { since: 'noAgentType' },
          events: ['ASK', 'ALLOW'],
          ends: 'invalid_authorization_details.no_agent_type_any_more',
        },
        async () => {
          const response = await answerApproval(app, asked);
          const { location } = response.json<{ location: string }>();
          const told = new URL(location).searchParams;
          expect(told.get('error')).toBe('invalid_authorization_details');
          expect(told.has('code')).toBe(false);
          return httpAnswer(response);
        }
      );
    });

    it('refuses a right the agent type is not registered for, with no interaction stored (#1701)', async () => {
      const before = await interactions();
      const { response } = await ask([
        ASKED,
        { ...ASKED, actions: ['contents:delete'] },
      ]);
      await walk(
        {
          given: { rights: 'outside' },
          events: ['ASK'],
          ends: 'invalid_authorization_details.outside_registered_rights',
        },
        () => httpAnswer(response)
      );
      expect(await recordedReason(app, 'authorization.failed')).toBe(
        'outside_registered_rights'
      );
      expect(await interactions()).toEqual(before);
    });

    it('grants nothing once the operator took the right away (#1701)', async () => {
      const asked = await ask([ASKED]);
      await app.dbPool.query(
        `UPDATE oauth_clients SET registered_rights = '{}' WHERE client_id = $1`,
        [agentType.id]
      );

      await walk(
        {
          given: { since: 'rightTaken' },
          events: ['ASK', 'ALLOW'],
          ends: 'invalid_authorization_details.right_taken_since',
        },
        async () => httpAnswer(await answerApproval(app, asked))
      );
      expect(await recordedReason(app, 'authorization.failed')).toBe(
        'outside_registered_rights'
      );
    });

    it('takes the parameter neither with a code nor with a refresh token, and gives an exchange that names nothing none', async () => {
      const tokens = await granted(await ask([ASKED]));
      const sent = { authorization_details: JSON.stringify([ASKED]) };
      const code = await allowApproval(app, agentType, await ask([ASKED]));

      for (const [form, given, events, exit] of [
        [code, { sentWithCode: true }, REDEEMED, 'sent_with_code'],
        [
          refreshForm(tokens),
          { sentLater: true },
          [...REDEEMED, 'REFRESH'],
          'sent_with_refresh_token',
        ],
      ] as const) {
        const refused = await post(
          app,
          agentType,
          { ...form, ...sent },
          { key }
        );
        await walk({ given, events, ends: `invalid_request.${exit}` }, () =>
          httpAnswer(refused)
        );
        expect(await recordedReason(app)).toBe(
          'authorization_details_not_taken'
        );
        // Nothing was spent: the same request without the parameter is answered.
        await tokensFor(form);
      }

      const exchanged = await answeredBy(
        { events: [...REDEEMED, 'EXCHANGE'], ends: 'token_exchanged' },
        exchangeForm(await granted(await ask([ASKED])))
      );
      for (const answer of [
        exchanged,
        decodeJwtClaims(exchanged.access_token),
        await introspected(exchanged),
      ])
        expect(answer).not.toHaveProperty('authorization_details');
      // The same client under the same key: it stays in the node (ADR-014 §4).
      expect(await rowOf(exchanged)).toMatchObject({
        kind: 'narrow',
        authorizationDetails: null,
        sessionRef: null,
      });
    });

    it('names the type in its metadata', async () => {
      for (const url of METADATA) {
        const response = await app.inject({ method: 'GET', url });
        expect(response.json(), url).toMatchObject({
          authorization_details_types_supported: [type],
        });
      }
    });
  }
);
