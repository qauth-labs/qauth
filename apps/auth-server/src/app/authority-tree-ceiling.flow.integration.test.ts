import { INTERACTION_API_PREFIX } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
} from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  allowApproval,
  API,
  APP,
  askApproval,
  type AskedApproval,
  createTreeWorld,
  OWNER_EMAIL,
  recordedReason,
  registerAgentType,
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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  readInteractionStep,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { flowBrowser } from '../testing/flow-browser';
import { httpAnswer } from '../testing/http-answer';

/**
 * ALL AN AGENT'S TREE MAY DO, ON ITS CONSENT STEP (ADR-014 §1 and §11, #1714), end
 * to end against a real Postgres and Redis: what the person is shown of a root is
 * what its token may do, a ceiling the step cannot show whole starts no
 * interaction, and one that changed while the person read gives no code. With
 * `AUTHORITY_TREE_ENABLED` off the step of an agent is what it was.
 *
 * It walks the graph `authority-tree.root-ceiling`: every state and every
 * transition of it is reached here, on the real server.
 *
 * How the page draws the step is in the ceremony app's `consent-screen.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const { walk } = flowWalks('authority-tree/root-ceiling');

const CONSENT = 'urn:qauth:ia:consent:v1-rc.0';
const ORIGIN = 'https://auth.example.com';
const BINDING_CODE = 'K7PX29QD';
const NOTES = 'https://notes.example.com/mcp';
const HOUR = 3600;

const RIGHTS = {
  locations: [
    'https://git.example.com/acme/widgets',
    'https://git.example.com/acme/gears',
  ],
  actions: ['contents:read', 'pull_requests:write'],
};
/** Two places and two actions, in the agent's words. */
const DETAILS = [
  { type: AGENT_TASK_TYPE, purpose: 'Open the release PR', ...RIGHTS },
];

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** The agent type that roots a tree, and the two it may start. */
let lead: TreeClient;
let others: readonly TreeClient[];
/** The DPoP key each token request proves (#1691). */
let key: DpopTestKey;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  key = await dpopTestKey();
  const assertionKey = await clientAssertionKey();
  const typeOf = (id: string): TreeClient => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    assertionKey,
    scopes: ['openid', 'read:notes'],
  });
  others = [typeOf('reviewer'), typeOf('tester')];
  lead = {
    ...typeOf('lead'),
    registeredRights: { github: RIGHTS },
    spawnAllowlist: others.map(({ id }) => id),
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
  'with AUTHORITY_TREE_ENABLED=%s (#1714, real containers)',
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
      for (const type of [lead, ...others])
        await registerAgentType(app, world, type, [API]);
    });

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

    /** What an operator changes on a client while the person reads. */
    const change = (set: string, clientId = lead.id) =>
      app.dbPool.query(`UPDATE oauth_clients SET ${set} WHERE client_id = $1`, [
        clientId,
      ]);

    /** Set the realm's `sso_max_lifespan`, which the next request reads. */
    async function setRealmLimit(seconds: number | null): Promise<void> {
      await app.dbPool.query(
        'UPDATE realms SET sso_max_lifespan = $1 WHERE name = $2',
        [seconds, E2E_REALM_NAME]
      );
      app.realmHostCache.clear();
    }

    /** The keys of every interaction Redis holds. */
    const interactions = async () =>
      (await app.redis.keys('*'))
        .filter((name) => name.includes('interaction'))
        .sort();
    const codes = async () =>
      (await app.dbPool.query('SELECT 1 FROM authorization_codes')).rowCount;

    if (!on) {
      it('shows an agent’s consent step as it was, whatever an operator gave the type and its request holds', async () => {
        const scope = (name: string, text?: string) => ({
          scope: name,
          ...(text === undefined ? {} : { text }),
          sensitive: false,
          dangerous: false,
        });
        for (const qauth_binding_code of [BINDING_CODE, 'no code', ['A', 'B']])
          await walk(
            {
              given: { treeOn: false },
              events: ['ASK'],
              ends: 'requestGoesOn',
            },
            async () => {
              const shown = await shownOn(
                await ask({
                  qauth_binding_code,
                  authorization_details: JSON.stringify(DETAILS),
                  resource: NOTES,
                })
              );
              expect(JSON.stringify(shown)).toBe(
                JSON.stringify({
                  scopes: [
                    scope('openid', 'Verify your identity'),
                    scope('read:notes'),
                  ],
                  resources: [NOTES],
                  agent: {},
                  remember_default: true,
                })
              );
            }
          );
      });
      return;
    }

    it('shows both agents, both places and both actions, and the token may do that and no more', async () => {
      const asked = await ask({
        qauth_binding_code: BINDING_CODE,
        authorization_details: JSON.stringify(DETAILS),
        resource: [NOTES, API],
      });
      await walk({ events: ['ASK'], ends: 'showingCeiling' }, async () =>
        httpAnswer(
          await browserOf(app)(new CookieJar(), {
            method: 'GET',
            url: `${INTERACTION_API_PREFIX}/${asked.interaction().interactionId}`,
          })
        )
      );

      const shown = await shownOn(asked);
      expect(shown).toMatchObject({
        resources: [NOTES, API],
        audience: ['lead', 'reviewer', 'tester'],
      });
      expect(shown['agent']).toEqual({
        tree: {
          agents: [
            { client_id: 'reviewer', name: 'reviewer' },
            { client_id: 'tester', name: 'tester' },
          ],
          max_depth: 4,
          continues: false,
          binding_code: BINDING_CODE,
          purpose: 'Open the release PR',
          rights: [{ adapters: ['github'], ...RIGHTS }],
        },
      });

      await walk(
        { events: ['ASK', 'ALLOW'], ends: 'code_issued' },
        async () => {
          const browser = flowBrowser(app, ORIGIN);
          const { jar, interactionId } = (
            await ask({ qauth_binding_code: BINDING_CODE })
          ).interaction();
          return httpAnswer(
            await browser.answer(
              { jar, id: interactionId, response: asked.response },
              { decision: 'allow' }
            )
          );
        }
      );
      const tokens = await tokensOf(
        app,
        lead,
        await allowApproval(app, lead, asked),
        { key }
      );
      const claims = decodeJwtClaims(tokens.access_token);
      expect(claims['aud']).toEqual([
        ...(shown['resources'] as string[]),
        ...(shown['audience'] as string[]),
      ]);
      expect(claims['authorization_details']).toEqual(DETAILS);
      // The code is the person's to compare, and nobody else's.
      const { rows } = await app.dbPool.query(
        'SELECT c::text AS row FROM authorization_codes c'
      );
      expect(JSON.stringify([tokens, claims, rows])).not.toContain(
        BINDING_CODE
      );
    });

    it('says when the grant ends where the realm sets a limit, and its refresh family ends then', async () => {
      await setRealmLimit(HOUR);
      onTestFinished(() => setRealmLimit(null));
      const limited = {
        ...world,
        jar: await signInWithPassword(app, OWNER_EMAIL),
      };

      const asked = await askApproval(app, limited, lead);
      const { tree } = (await shownOn(asked))['agent'] as {
        tree: { ends_at: string };
      };
      const end = Date.parse(tree.ends_at);
      expect(end).toBeGreaterThan(Date.now());
      expect(end).toBeLessThanOrEqual(Date.now() + HOUR * 1000);

      await tokensOf(app, lead, await allowApproval(app, lead, asked), { key });
      const { rows } = await app.dbPool.query<{ ends: string }>(
        'SELECT family_session_expires_at AS ends FROM refresh_tokens'
      );
      expect(rows.map(({ ends }) => Number(ends))).toEqual([end]);
    });

    it.each([
      ['a client that is no agent type', APP, BINDING_CODE, 'notAgentType'],
      ['small letters', undefined, 'k7px29qd', 'malformed'],
      ['a ninth character', undefined, `${BINDING_CODE}A`, 'malformed'],
      ['two codes', undefined, [BINDING_CODE, BINDING_CODE], 'malformed'],
    ] as const)(
      'refuses a binding code of %s with invalid_request, and starts no interaction',
      async (_what, client, qauth_binding_code, cause) => {
        const before = await interactions();
        const asking = client ?? lead;
        const { response } = await ask({ qauth_binding_code }, asking);
        const reason =
          cause === 'malformed'
            ? 'binding_code_malformed'
            : 'binding_code_not_agent_type';
        await walk(
          {
            given:
              cause === 'malformed'
                ? { bindingCode: 'malformed' }
                : { asker: 'otherClient' },
            events: ['ASK'],
            ends: `invalid_request.${reason}`,
          },
          () => httpAnswer(response)
        );

        const told = new URL(String(response.headers['location']));
        expect(told.href.split('?')[0]).toBe(asking.redirectUri);
        expect(Object.fromEntries(told.searchParams)).toEqual({
          error: 'invalid_request',
          error_description: expect.stringMatching(/^qauth_binding_code /),
          state: 'tree-state',
          iss: world.realm.issuer,
        });
        expect(await recordedReason(app, 'authorization.failed')).toBe(reason);
        expect(await interactions()).toEqual(before);
      }
    );

    it('refuses a ceiling over the step’s limits at the redirect URI, signed in or not, and starts no interaction', async () => {
      // 18 values of its own, the type itself and the two it may start.
      const audience = Array.from(
        { length: 18 },
        (_, n) => `https://api${n}.example.com/`
      );
      await change(`audience = '${JSON.stringify(audience)}'`);
      const before = await interactions();
      for (const jar of [world.jar, new CookieJar()]) {
        const { response } = await askApproval(
          app,
          { ...world, jar: withCookie(jar) },
          lead,
          { qauth_binding_code: BINDING_CODE }
        );
        await walk(
          {
            given: { ceiling: 'tooLarge' },
            events: ['ASK'],
            ends: 'invalid_target.ceiling_not_shown',
          },
          () => httpAnswer(response)
        );
        const told = new URL(String(response.headers['location']));
        expect(told.href.split('?')[0]).toBe(lead.redirectUri);
        expect(Object.fromEntries(told.searchParams)).toMatchObject({
          error: 'invalid_target',
          state: 'tree-state',
        });
        expect(await recordedReason(app, 'authorization.failed')).toBe(
          'consent_step_unshowable'
        );
      }
      expect(await interactions()).toEqual(before);

      // One value fewer is shown whole.
      await change(`audience = '${JSON.stringify(audience.slice(1))}'`);
      expect((await shownOn(await ask()))['audience']).toHaveLength(20);
    });

    it.each([
      [
        'an agent type was taken off its list',
        `spawn_allowlist = '["tester"]'`,
        {
          agent: {
            tree: { agents: [{ client_id: 'tester', name: 'tester' }] },
          },
        },
      ],
      [
        'an agent type was put on its list',
        `spawn_allowlist = '["reviewer", "tester", "lead"]'`,
        {
          agent: {
            tree: {
              agents: ['reviewer', 'tester', 'lead'].map((name) => ({
                client_id: name,
                name,
              })),
            },
          },
        },
      ],
      [
        'another system gives its rights',
        `registered_rights = '${JSON.stringify({ mirror: RIGHTS })}'`,
        { agent: { tree: { rights: [{ adapters: ['mirror'], ...RIGHTS }] } } },
      ],
      [
        'its tokens work at another place',
        `audience = '${JSON.stringify([API, NOTES])}'`,
        { audience: [API, NOTES, 'lead', 'reviewer', 'tester'] },
      ],
    ])(
      'gives no code and asks again when %s while the person reads',
      async (_what, set, now) => {
        const browser = flowBrowser(app, ORIGIN);
        const asked = await ask({
          qauth_binding_code: BINDING_CODE,
          authorization_details: JSON.stringify(DETAILS),
        });
        const { jar, interactionId } = asked.interaction();
        const at = { jar, id: interactionId, response: asked.response };

        await walk(
          {
            given: { since: 'ceilingChanged' },
            events: ['ASK', 'ALLOW'],
            ends: 'asked_again',
          },
          async () => {
            const response = await browser.answer(
              at,
              { decision: 'allow', remember: 'true' },
              { meanwhile: () => change(set) }
            );
            const next = await browser.expectAt(jar, response, 'consent');
            expect(next.id).not.toBe(interactionId);
            const { params } = await browser.stepOf(next);
            const shown = defined(params)[CONSENT];
            expect(shown).toMatchObject(now);
            expect(shown).toMatchObject({
              agent: { tree: { binding_code: BINDING_CODE } },
            });
            return httpAnswer(response);
          }
        );
        expect(await codes()).toBe(0);
      }
    );
  }
);

/** `jar` with a cookie at least, as `askApproval` sends one: a browser nobody is signed in in. */
function withCookie(jar: CookieJar): CookieJar {
  if (jar.header() === undefined) jar.absorb('visited=1');
  return jar;
}
