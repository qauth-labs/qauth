import { createHash, randomUUID } from 'node:crypto';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';

import { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signInInBrowser } from '../testing/browser-sign-in';
import {
  CIMD_DOCUMENT_REDIRECT_URI,
  type CimdDocumentServer,
  createCimdDocumentCertificates,
  startCimdDocumentServer,
} from '../testing/cimd-document-server';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import {
  type AtPage,
  type FlowBrowser,
  flowBrowser,
} from '../testing/flow-browser';
import { before, failOnce, failTransactionWith } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { leavePageTarget } from '../testing/leave-page';
import { REDIS_KEYS } from './constants/redis-keys';

/**
 * The walks of `core.consent` (graphs/flows/core/consent, #629) on the real server, with Postgres and
 * Redis: how the consent step starts, what it shows, and what each answer comes to. A request cannot bring
 * everything about: a store that fails, a sign-out or a change by an operator at one moment is done where
 * it would happen. The page itself is replayed in a browser (binding.yaml).
 */

const { id: flowId, walk } = flowWalks('core/consent');

const ORIGIN = 'https://auth.example.com';
const REDIRECT_URI = 'https://client.example.com/callback';
const STATE = 'consent-walk';
/** An IPv6 address that is not loopback, which only a client registered before #593 holds. */
const UNDESCRIBABLE = 'https://[2001:db8::1]/callback';
const RESERVED = 'urn:qauth:aud:developer:v1-rc.1';
const INTERACTION_INDEX = 'interaction-expiry';
const MINUTE = 60_000;
/** A client's own sign-in policy, which a password does not meet. */
const PASSKEYS_ONLY = `sign_in_policy = '${JSON.stringify({
  methods: ['passkey'],
  mfa: null,
  passkeyFirst: null,
  stepUp: { freshSignInSeconds: null },
})}'`;

type Given = Readonly<Record<string, string | boolean>>;
type Query = Readonly<Record<string, string | readonly string[]>>;
type NewClient = Partial<
  Parameters<FastifyInstance['repositories']['oauthClients']['create']>[0]
>;
type Fault = () => { readonly failed: () => boolean };

const AT_STEP: WalkEvent[] = ['START', 'DONE', 'READ'];
/** The answer, and the end of the interaction. */
const ANSWERED: WalkEvent[] = [...AT_STEP, 'ANSWER', 'DONE'];
const AT_FINISH: Given = { entry: 'finish' };
const ALLOW = { decision: 'allow' };
const REMEMBER = { decision: 'allow', remember: 'true' };
const DENY = { decision: 'deny' };

interface Client {
  readonly rowId: string;
  readonly clientId: string;
}
interface Person {
  readonly email: string;
  readonly userId: string;
  readonly jar: CookieJar;
}

// outside replay: what the server answers an app's request and each answer of the step; the ceremony app's pages come
// with a stub of it
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  /** The same deployment with DPoP off, as a rollout has it for a while. */
  let other: BootedAuthServer | undefined;
  let environment: Record<string, string> = {};
  let documents: CimdDocumentServer | undefined;
  let app: FastifyInstance;
  let browser: FlowBrowser;
  let realmId: string;
  let somebody: Person;
  const trusted = getCACertificates('default');

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    const certificates = createCimdDocumentCertificates('localhost');
    setDefaultCACertificates([...trusted, certificates.ca]);
    documents = await startCimdDocumentServer({
      address: '127.0.0.1',
      port: 0,
      certificates,
    });
    infra = await startE2eInfrastructure();
    environment = {
      ...baseEnvironment(infra, await generateJwtPem()),
      AUTHORIZE_RATE_LIMIT: '10000',
      CIMD_ENABLED: 'true',
      CONFIG_DIGEST_ROLLOUT: 'true',
    };
    const options = { egressClientFactory: createTestEgressClient };
    server = await bootAuthServer(
      { ...environment, DPOP_ENABLED: 'true' },
      options
    );
    other = await bootAuthServer(
      { ...environment, DPOP_ENABLED: 'false' },
      options
    );
    app = server.app;
    browser = flowBrowser(app, ORIGIN);
    await withoutProfileFields(app);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    somebody = await newPerson();
  }, 240_000);

  afterAll(async () => {
    setDefaultCACertificates(trusted);
    await other?.close();
    await server?.close();
    await infra?.teardown();
    await documents?.close();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  // --- The client, and the person ------------------------------------------------------------------

  async function newClient(settings: NewClient = {}): Promise<Client> {
    const { id, clientId } = await app.repositories.oauthClients.create({
      realmId,
      clientId: `consent-walk-${randomUUID()}`,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Consent walks app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
      ...settings,
    });
    return { rowId: id, clientId };
  }
  /** What an operator changes on the client while the step is shown. */
  const change = ({ rowId }: Client, set: string) =>
    app.dbPool.query(`UPDATE oauth_clients SET ${set} WHERE id = $1`, [rowId]);

  /** An account whose browser is signed in to it. */
  async function newPerson(): Promise<Person> {
    const email = `consent-walk-${randomUUID()}@example.test`;
    const userId = await registerPasswordAccount(app, email);
    const jar = new CookieJar();
    await signInInBrowser(app, jar, email);
    return { email, userId, jar };
  }

  /** The person signs out everywhere, such as from another tab. */
  async function signOut({ userId }: Person): Promise<void> {
    const { rows } = await app.dbPool.query<{ id: string }>(
      'SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL',
      [userId]
    );
    const actor = { type: 'user', id: userId } as const;
    for (const { id: sid } of rows) {
      await app.sessionService.revoke({
        realmId,
        sid,
        userId,
        reason: 'sign_out',
        actor,
      });
    }
  }

  const newResource = () => `https://${randomUUID()}.example.com/mcp`;
  const largeResources = (count: number, length: number) =>
    Array.from(
      { length: count },
      (_, n) => `https://api.example/${n}/${'a'.repeat(length)}`
    );
  async function registerResource(
    resource: string,
    {
      status,
      algorithm,
    }: { status?: 'pending'; algorithm?: 'RS256' | 'ML-DSA-65' }
  ): Promise<void> {
    await app.repositories.protectedResources.create(realmId, resource, {
      scopes: [],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: algorithm ?? null,
      ...(status === undefined ? {} : { status }),
    });
  }

  /** What the person allowed the client before. */
  const grantOf = (person: Person, client: Client) =>
    app.repositories.oauthConsents.findActive(
      realmId,
      person.userId,
      client.rowId
    );

  // --- The request, and the step -------------------------------------------------------------------

  /** Asks for authorization, in a form for more than an address line holds. */
  async function authorize(
    clientId: string,
    query: Query = {},
    jar = browser.copyOf(somebody.jar),
    at: FastifyInstance = app
  ): Promise<{ jar: CookieJar; response: LightMyRequestResponse }> {
    const asked: Query = {
      response_type: 'code',
      client_id: clientId,
      redirect_uri: REDIRECT_URI,
      scope: 'openid email',
      state: STATE,
      code_challenge: pkcePair().challenge,
      code_challenge_method: 'S256',
      ...query,
    };
    const cookie = jar.header();
    const response = await at.inject({
      method: 'POST',
      url: '/oauth/authorize',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...(cookie === undefined ? {} : { cookie }),
      },
      payload: new URLSearchParams(
        Object.entries(asked).flatMap(([name, value]) =>
          [value].flat().map((one) => [name, one] as [string, string])
        )
      ).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return { jar, response };
  }

  /** The consent step, for a browser that is signed in. */
  async function ask(
    { clientId }: Pick<Client, 'clientId'>,
    query?: Query,
    { jar }: Pick<Person, 'jar'> = somebody,
    at?: FastifyInstance
  ): Promise<AtPage> {
    const asked = await authorize(clientId, query, browser.copyOf(jar), at);
    return browser.expectAt(asked.jar, asked.response, 'consent');
  }

  /** Signs in for the request. The answer is that of the finish, where the consent starts. */
  async function signInFor(
    { clientId }: Client,
    query?: Query,
    meanwhile?: () => unknown
  ): Promise<{ jar: CookieJar; response: LightMyRequestResponse }> {
    const { jar, response } = await authorize(clientId, query, new CookieJar());
    const at = await browser.expectAt(jar, response, 'identifier');
    await browser.answer(at, { login_hint: somebody.email });
    return {
      jar,
      response: await browser.answer(
        at,
        { password: E2E_PASSWORD },
        { meanwhile }
      ),
    };
  }

  /** Changes what the interaction holds, which no request can. */
  async function rewrite(
    { id }: AtPage,
    edit: (record: InteractionJson) => void
  ): Promise<void> {
    const key = REDIS_KEYS.INTERACTION(
      realmId,
      createHash('sha256').update(id).digest('hex')
    );
    const record = JSON.parse(
      (await app.redis.get(key)) ?? ''
    ) as InteractionJson;
    edit(record);
    await app.redis.set(key, JSON.stringify(record), 'KEEPTTL');
  }
  interface InteractionJson {
    request: { resource?: string[] };
    step: { params: { resources: string[] } };
  }

  // --- What is answered ----------------------------------------------------------------------------

  /** One walk, whose `run` answers with a response of the server. */
  const ends = (
    given: Given,
    state: string,
    run: () => Promise<LightMyRequestResponse>,
    events: readonly WalkEvent[] = ['START']
  ) =>
    walk({ given, events, ends: state }, async () => httpAnswer(await run()));

  /** The parameters the browser takes to the client. */
  function toldClient(target: string): Record<string, string> {
    const url = new URL(target);
    expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
    const said = Object.fromEntries(url.searchParams);
    expect(said).toMatchObject({ state: STATE, iss: ORIGIN });
    return said;
  }

  /** The client is told the error its state is named after, with these words. */
  function expectTold(
    response: LightMyRequestResponse,
    state: string,
    words: string
  ) {
    expect(toldClient(leavePageTarget(response))).toMatchObject({
      error: state.split('.')[0],
      error_description: words,
    });
    return response;
  }

  /** The person is shown the error, and nothing went to the client. */
  function expectShown(page: LightMyRequestResponse, words: string) {
    expect(page.statusCode, page.body).toBe(400);
    expect(page.body).toContain('Sign-in not completed');
    expect(page.body.replaceAll('&#39;', "'")).toContain(words);
  }

  /** Allows once `meanwhile` has happened, which `given` names. */
  const allows = (
    given: Given,
    state: string,
    at: () => Promise<{ at: AtPage; meanwhile?: () => unknown }>,
    check: (response: LightMyRequestResponse) => unknown = () => undefined,
    events: readonly WalkEvent[] = ANSWERED
  ) =>
    ends(
      { answer: 'allow', ...given },
      state,
      async () => {
        const { at: page, meanwhile } = await at();
        const response = await browser.answer(page, ALLOW, { meanwhile });
        await check(response);
        return response;
      },
      events
    );

  describe('the start', () => {
    const UNSHOWABLE = [
      [
        'unshowableScopes',
        'invalid_scope.consent_not_shown',
        'the requested scopes cannot be shown for consent',
        { scopes: ['openid', 'notes<read'] },
        { scope: 'openid notes<read' },
      ],
      [
        'unshowableResources',
        'invalid_target.consent_not_shown',
        'the requested resources cannot be shown for consent',
        {},
        // The endpoint reads a scheme in any case, and the step only one in lower case.
        { resource: 'HTTPS://api.example/notes' },
      ],
      [
        'unshowableAudience',
        'invalid_target.audience_not_shown',
        "the client's audience cannot be shown for consent",
        { audience: ['https://api.example/<notes>'] },
        {},
      ],
    ] as const;
    const settingsOf = (settings: object) => settings as NewClient;

    it('sends a signed-in browser to the step, and one that just signed in', async () => {
      await ends(
        {},
        'atConsentCeremony',
        async () => (await ask(await newClient())).response
      );
      await ends(AT_FINISH, 'atConsentCeremony', async () => {
        const { jar, response } = await signInFor(await newClient());
        await browser.expectAt(jar, response, 'consent');
        return response;
      });
    });

    it('is refused for a request the step cannot show', async () => {
      for (const [startGate, state, words, settings, query] of UNSHOWABLE) {
        await ends({ startGate }, `${state}_shown`, async () => {
          const { response } = await authorize(
            (await newClient(settingsOf(settings))).clientId,
            query
          );
          expectShown(response, words);
          return response;
        });
        await ends(
          { ...AT_FINISH, startGate },
          `${state}_at_finish`,
          async () => {
            const { response } = await signInFor(
              await newClient(settingsOf(settings)),
              query
            );
            return expectTold(response, state, words);
          }
        );
        await ends(
          { ...AT_FINISH, startGate, provisioning: 'selfService' },
          `${state}_at_finish_shown`,
          async () => {
            const client = await newClient({
              ...settingsOf(settings),
              provisionedByOperator: false,
            });
            const { response } = await signInFor(client, query);
            const { pathname } = new URL(String(response.headers['location']));
            expectShown(
              await app.inject({ method: 'GET', url: pathname }),
              words
            );
            return response;
          }
        );
      }
    });

    it('is refused for a redirect URI it cannot describe', async () => {
      const startGate = 'undescribableRedirect';
      const query = { redirect_uri: UNDESCRIBABLE };
      const client = () => newClient({ redirectUris: [UNDESCRIBABLE] });
      await ends(
        { startGate },
        'invalid_request.redirect_uri_not_shown',
        async () => {
          return (await authorize((await client()).clientId, query)).response;
        }
      );
      await ends(
        { ...AT_FINISH, startGate },
        'invalid_request.redirect_uri_not_shown_at_finish',
        async () => (await signInFor(await client(), query)).response
      );
    });

    it('is refused for a request too large to hold', async () => {
      const FAILS: WalkEvent[] = ['START', 'FAIL.tooLarge'];
      await ends(
        {},
        'invalid_request.authorization_too_large',
        async () => {
          // More than an interaction keeps of a request: 16 KiB.
          const resource = largeResources(9, 1_950);
          return (await authorize((await newClient()).clientId, { resource }))
            .response;
        },
        FAILS
      );
      await ends(
        AT_FINISH,
        'invalid_request.authorization_too_large_at_finish',
        async () => {
          // The request alone is within that. The consent step names each resource and scope again.
          const scopes = Array.from(
            { length: 60 },
            (_, n) => `${n}-${'n'.repeat(20)}:read`
          );
          const query = {
            resource: largeResources(7, 1_850),
            scope: scopes.join(' '),
          };
          return (await signInFor(await newClient({ scopes }), query)).response;
        },
        FAILS
      );
    });

    it('fails while the interaction store does', async () => {
      const FAILS: WalkEvent[] = ['START', 'FAIL.server'];
      const fault = () =>
        failTransactionWith(app.redis, 'zadd', INTERACTION_INDEX);
      await ends(
        {},
        'server_error.interaction_store',
        async () => {
          const { clientId } = await newClient();
          const { failed } = fault();
          const { response } = await authorize(clientId);
          expect(failed()).toBe(true);
          return response;
        },
        FAILS
      );
      await ends(
        AT_FINISH,
        'server_error.interaction_store_at_finish',
        async () => {
          let failed = () => false;
          const { response } = await signInFor(await newClient(), {}, () => {
            ({ failed } = fault());
          });
          expect(failed()).toBe(true);
          return response;
        },
        FAILS
      );
    });
  });

  const AGENT: NewClient = {
    isAgent: true,
    maxAgentMode: 'exec',
    scopes: ['openid', 'email', 'agent:exec'],
  };
  const AN_AGENT: Given = { clientIsAgent: true };

  it('shows the step, and who is signed in', async () => {
    for (const [given, settings, shown] of [
      [{}, {}, 'showingStep'],
      [AN_AGENT, AGENT, 'showingStepForAgent'],
    ] as const) {
      const at = await ask(await newClient(settings));
      const step = () => browser.stepAnswer(at);
      await walk({ given, events: AT_STEP, ends: shown }, step);
      await ends(
        given,
        'showingPersonal',
        async () => {
          const personal = await browser.personalOf(at);
          expect(personal.body).toContain(somebody.email);
          return personal;
        },
        [...AT_STEP, 'READ_PERSONAL']
      );
      await walk(
        { given, events: [...AT_STEP, 'READ_PERSONAL', 'READ'], ends: shown },
        step
      );
    }
  });

  describe('the answer', () => {
    const DONE_TWICE: WalkEvent[] = [...ANSWERED, 'DONE'];
    const code = expect.stringMatching(/^[\w-]{43}$/);

    it('gives the client a code, and is remembered when the person asked for that', async () => {
      for (const [given, settings, answer, remembered, events] of [
        [{ answer: 'allowRemember' }, {}, REMEMBER, true, DONE_TWICE],
        [{ answer: 'allow' }, {}, ALLOW, false, DONE_TWICE],
        [{ answer: 'allow', ...AN_AGENT }, AGENT, ALLOW, false, DONE_TWICE],
      ] as const) {
        await ends(
          given,
          'code_issued',
          async () => {
            const client = await newClient(settings);
            const response = await browser.answer(await ask(client), answer);
            expect(toldClient(leavePageTarget(response))).toMatchObject({
              code,
            });
            expect((await grantOf(somebody, client)) !== undefined).toBe(
              remembered
            );
            return response;
          },
          events
        );
      }
      await ends(
        { answer: 'allowRemember' },
        'code_issued',
        async () => {
          const at = await ask(await newClient());
          await browser.personalOf(at);
          return browser.answer(at, REMEMBER);
        },
        [...AT_STEP, 'READ_PERSONAL', 'ANSWER']
      );
    });

    it('tells the client the person denied it', async () => {
      const state = 'access_denied.user_denied';
      await ends(
        { answer: 'deny' },
        state,
        async () => {
          const response = await browser.answer(
            await ask(await newClient()),
            DENY
          );
          return expectTold(
            response,
            state,
            'User denied the authorization request.'
          );
        },
        ANSWERED
      );
    });

    it('is refused outside the grammar, and when it comes too late', async () => {
      await ends(
        { answer: 'malformed' },
        'invalid_answer.grammar',
        async () =>
          browser.answer(
            await ask(await newClient()),
            { ...ALLOW, scope: 'admin' },
            { json: true }
          ),
        [...AT_STEP, 'ANSWER']
      );
      const LATE = [...AT_STEP, 'ANSWER'];
      await allows(
        {},
        'interaction_expired.finished_late',
        async () => ({
          at: await ask(await newClient()),
          // The sweep claims an interaction by taking it off this list.
          meanwhile: () => app.redis.del(INTERACTION_INDEX),
        }),
        undefined,
        [...LATE, 'FAIL.expired']
      );
      await allows(
        {},
        'interaction_expired.session_ended',
        async () => {
          const person = await newPerson();
          const at = await ask(await newClient(), {}, person);
          return { at, meanwhile: () => signOut(person) };
        },
        undefined,
        [...LATE, 'FAIL.sessionEnded']
      );
    });
  });

  describe('a request that no longer passes', () => {
    it('is refused with nothing sent to the client when the client changed', async () => {
      for (const [recheck, state, set] of [
        [
          'clientGone',
          'invalid_request.client_changed',
          `redirect_uris = '["https://moved.example/"]'`,
        ],
        [
          'clientUnusable',
          'unauthorized_client.client_changed',
          'enabled = false',
        ],
      ] as const) {
        await allows({ recheck }, state, async () => {
          const client = await newClient();
          return {
            at: await ask(client),
            meanwhile: () => change(client, set),
          };
        });
      }
      const query = {
        redirect_uri: CIMD_DOCUMENT_REDIRECT_URI,
        scope: 'openid',
      };
      for (const [recheck, state, kind] of [
        [
          'documentRefused',
          'invalid_request.client_document_refused',
          'not-found',
        ],
        [
          'documentUnavailable',
          'service_unavailable.client_document',
          'unavailable',
        ],
      ] as const) {
        await allows(
          { recheck, provisioning: 'selfService' },
          state,
          async () => {
            const { port } = defined(documents);
            const clientId = `https://localhost:${port}/then/${kind}/${randomUUID()}.json`;
            return {
              at: await ask({ clientId }, query),
              // While the server keeps a copy, a document that cannot be fetched is served from it.
              meanwhile: async () =>
                app.redis.del(...(await app.redis.keys('cimd:*:*'))),
            };
          }
        );
      }
    });

    it('is refused for a DPoP key, now that DPoP is on', async () => {
      const state = 'invalid_request.dpop_jkt_unreadable';
      await allows(
        { recheck: 'dpopRefused' },
        state,
        async () => {
          const query = { dpop_jkt: 'not-a-thumbprint' };
          return {
            at: await ask(
              await newClient(),
              query,
              somebody,
              defined(other).app
            ),
          };
        },
        (response) =>
          expectTold(
            response,
            state,
            'dpop_jkt must be the base64url SHA-256 JWK thumbprint of a DPoP key'
          )
      );
    });

    it('is refused for a resource registered since', async () => {
      for (const [recheck, state, words, registered] of [
        [
          'resourceWithheld',
          'invalid_target.resource_not_approved',
          'the requested resource is registered in this realm but not approved',
          [{ status: 'pending' }],
        ],
        [
          'resourceUnlisted',
          'invalid_target.resource_not_listed',
          'requested resource is outside the client audience allowlist',
          [{ algorithm: 'RS256' }],
        ],
        [
          'resourcesConflicting',
          'invalid_target.algorithm_conflict',
          'the requested audiences take access tokens signed with different algorithms: request a token for each',
          [{ algorithm: 'RS256' }, { algorithm: 'ML-DSA-65' }],
        ],
      ] as const) {
        await allows(
          { recheck },
          state,
          async () => {
            const resource = registered.map(newResource);
            const audience = registered.length > 1 ? resource : null;
            return {
              at: await ask(await newClient({ audience }), { resource }),
              meanwhile: () =>
                Promise.all(
                  registered.map((how, n) =>
                    registerResource(defined(resource[n]), how)
                  )
                ),
            };
          },
          (response) => expectTold(response, state, words)
        );
      }
    });
  });

  describe('an allowed answer the server does not follow', () => {
    it('tells the client what is no longer allowed', async () => {
      const refusals: readonly (readonly [
        allowGate: string,
        given: Given,
        state: string,
        words: string,
        settings: NewClient,
        query: Query,
        set: string,
      ])[] = [
        [
          'overAgentCap',
          AN_AGENT,
          'invalid_scope.agent_scope_mode_exceeded',
          'requested scope exceeds the agent scope mode for this client',
          AGENT,
          { scope: 'openid agent:exec' },
          `max_agent_mode = 'readonly'`,
        ],
        [
          'unlistedAudience',
          {},
          'invalid_target.unlisted_reserved_audience',
          'a QAuth API audience is issued only to a client that lists it',
          { audience: [RESERVED] },
          { resource: RESERVED },
          'audience = NULL',
        ],
        [
          'scopesNarrowed',
          {},
          'invalid_scope.consent_scope_mismatch',
          'a scope the consent step showed is no longer allowed for the client',
          {},
          {},
          `scopes = '["openid"]'`,
        ],
      ];
      for (const [
        allowGate,
        given,
        state,
        words,
        settings,
        query,
        set,
      ] of refusals) {
        await allows(
          { ...given, allowGate },
          state,
          async () => {
            const client = await newClient(settings);
            return {
              at: await ask(client, query),
              meanwhile: () => change(client, set),
            };
          },
          (response) => expectTold(response, state, words)
        );
      }
      const state = 'invalid_target.consent_resource_mismatch';
      await allows(
        { allowGate: 'resourcesDiffer' },
        state,
        async () => {
          const at = await ask(await newClient(), { resource: newResource() });
          return {
            at,
            meanwhile: () =>
              rewrite(at, ({ step }) => {
                step.params.resources = [newResource()];
              }),
          };
        },
        (response) =>
          expectTold(
            response,
            state,
            'the consent step showed other resources than the request names'
          )
      );
    });

    it('asks again when the client became an agent, or is none any more', async () => {
      for (const [given, settings, isAgent] of [
        [{}, {}, true],
        [AN_AGENT, AGENT, false],
      ] as const) {
        let next: AtPage | undefined;
        await allows(
          { ...given, allowGate: 'agentChanged' },
          'atConsentCeremony',
          async () => {
            const client = await newClient(settings);
            const at = await ask(client);
            return {
              at,
              meanwhile: () => change(client, `is_agent = ${isAgent}`),
            };
          },
          async (response) => {
            next = await browser.expectAt(new CookieJar(), response, 'consent');
          }
        );
        const { params } = await browser.stepOf(defined(next));
        expect(JSON.stringify(params).includes('"agent"')).toBe(isAgent);
      }
    });

    // The Authority Tree is off on the servers above: an agent may start others only where it is on.
    it('asks again when an operator let the agent start another agent type', async () => {
      const on = await bootAuthServer({
        ...environment,
        DPOP_ENABLED: 'true',
        AUTHORITY_TREE_ENABLED: 'true',
      });
      try {
        const there = flowBrowser(on.app, ORIGIN);
        const [lead, reviewer, tester] = [
          await newClient(AGENT),
          await newClient(AGENT),
          await newClient(AGENT),
        ];
        const starts = (...types: Client[]) =>
          change(
            lead,
            `spawn_allowlist = '${JSON.stringify(types.map(({ clientId }) => clientId))}'`
          );
        const shownAt = async (at: AtPage) =>
          JSON.stringify((await there.stepOf(at)).params);
        await starts(reviewer);

        await ends(
          { ...AN_AGENT, answer: 'allow', allowGate: 'typeAdded' },
          'atConsentCeremony',
          async () => {
            const asked = await authorize(
              lead.clientId,
              {},
              there.copyOf(somebody.jar),
              on.app
            );
            const at = await there.expectAt(
              asked.jar,
              asked.response,
              'consent'
            );
            expect(await shownAt(at)).toContain(
              `"audience":["${lead.clientId}","${reviewer.clientId}"]`
            );
            const response = await there.answer(at, ALLOW, {
              meanwhile: () => starts(reviewer, tester),
            });
            const next = await there.expectAt(
              new CookieJar(),
              response,
              'consent'
            );
            expect(await shownAt(next)).toContain(`"${tester.clientId}"]`);
            return response;
          },
          ANSWERED
        );
      } finally {
        await on.close();
        delete process.env['AUTHORITY_TREE_ENABLED'];
      }
    });

    /** The request goes on at a sign-in. */
    const atSignIn = async (response: LightMyRequestResponse) => {
      await browser.expectAt(new CookieJar(), response, 'identifier');
    };
    const later = (minutes: number) => () =>
      vi.useFakeTimers({
        toFake: ['Date'],
        now: Date.now() + minutes * MINUTE,
      });

    it('asks for a fresh sign-in', async () => {
      const FRESH = 'sign_in_continues.fresh_login';
      const asksAfresh = (
        allowGate: string,
        at: () => Promise<{ at: AtPage; meanwhile: () => unknown }>
      ) => allows({ allowGate }, FRESH, at, atSignIn);
      await asksAfresh('maxAgeExceeded', async () => ({
        at: await ask(await newClient(), { max_age: '60' }, await newPerson()),
        meanwhile: later(2),
      }));
      vi.useRealTimers();
      await asksAfresh('dangerousScope', async () => {
        const scopes = ['openid', 'write:notes'];
        const person = await newPerson();
        const at = await ask(
          await newClient({ scopes }),
          { scope: scopes.join(' ') },
          person
        );
        return { at, meanwhile: later(3) };
      });
      vi.useRealTimers();
      await asksAfresh('clientPolicyUnmet', async () => {
        const client = await newClient();
        const at = await ask(client);
        return { at, meanwhile: () => change(client, PASSKEYS_ONLY) };
      });
    });

    it('asks for a sign-in when the session may not be used, or ended', async () => {
      const overtaken = (
        given: Given,
        state: string,
        change: (person: Person) => unknown,
        events?: readonly WalkEvent[]
      ) =>
        allows(
          given,
          `sign_in_continues.${state}`,
          async () => {
            const person = await newPerson();
            const at = await ask(await newClient(), {}, person);
            return { at, meanwhile: () => change(person) };
          },
          atSignIn,
          events
        );
      await overtaken(
        { allowGate: 'accountDisabled' },
        'account_disabled',
        ({ userId }) =>
          app.dbPool.query('UPDATE users SET enabled = false WHERE id = $1', [
            userId,
          ])
      );
      await overtaken(
        { allowGate: 'passwordReset' },
        'password_reset',
        ({ userId }) =>
          app.sessionEpochs.publish({ realmId, userId, advancedAt: Date.now() })
      );
      await overtaken(
        {},
        'session_ended',
        (person) =>
          before(app.repositories.sessions, 'recordClient', () =>
            signOut(person)
          ),
        [...ANSWERED, 'FAIL.sessionEnded']
      );
    });
  });

  describe('a store that fails at the answer', () => {
    const fails = (
      given: Given,
      state: string,
      outcome: readonly WalkEvent[],
      fault: Fault,
      {
        answer = ALLOW,
        meanwhile,
      }: { answer?: typeof ALLOW; meanwhile?: (client: Client) => unknown } = {}
    ) =>
      ends(
        { answer: 'allow', ...given },
        `server_error.${state}`,
        async () => {
          const client = await newClient();
          let failed = () => false;
          const response = await browser.answer(await ask(client), answer, {
            meanwhile: async () => {
              await meanwhile?.(client);
              ({ failed } = fault());
            },
          });
          expect(failed(), 'the store failed').toBe(true);
          expect(await grantOf(somebody, client)).toBeUndefined();
          return response;
        },
        [...AT_STEP, 'ANSWER', ...outcome]
      );
    const { FINISHED, FAILS } = {
      FINISHED: 'DONE',
      FAILS: 'FAIL.server',
    } as const;

    it('answers an error, and leaves no code and no grant', async () => {
      const mint = 'store_at_finish';
      await fails({}, 'interaction_store_at_finish', [FAILS], () =>
        failTransactionWith(app.redis, 'zrem', INTERACTION_INDEX)
      );
      await fails({}, mint, [FINISHED, FAILS], () =>
        failOnce(app.repositories.authorizationCodes, 'create')
      );
      await fails(
        { answer: 'allowRemember' },
        mint,
        [FINISHED, FINISHED, FAILS],
        () => failOnce(app.repositories.oauthConsents, 'upsertGrant'),
        { answer: REMEMBER }
      );
      const events: Fault = () =>
        failOnce(app.repositories.events, 'emit', {
          when: (...args) =>
            JSON.stringify(args[1]).includes('consent.granted'),
        });
      await fails({}, mint, [FINISHED, FINISHED, FAILS], events);
      await fails(
        { answer: 'allowRemember' },
        mint,
        [FINISHED, FINISHED, FINISHED, FAILS],
        events,
        { answer: REMEMBER }
      );
    });

    it('cannot go on to a sign-in it cannot keep', async () => {
      await fails(
        { allowGate: 'clientPolicyUnmet' },
        'interaction_store_at_finish',
        [FINISHED, FAILS],
        () => failTransactionWith(app.redis, 'zadd', INTERACTION_INDEX),
        { meanwhile: (client) => change(client, PASSKEYS_ONLY) }
      );
      await allows(
        { allowGate: 'clientPolicyUnmet' },
        'invalid_request.authorization_too_large_at_finish',
        async () => {
          const client = await newClient();
          const at = await ask(client);
          return {
            at,
            // The endpoint refuses such a request, so only the record can hold one.
            meanwhile: async () => {
              await change(client, PASSKEYS_ONLY);
              await rewrite(at, ({ request, step }) => {
                request.resource = largeResources(9, 1_950);
                step.params.resources = request.resource;
              });
            },
          };
        },
        undefined,
        [...ANSWERED, 'FAIL.tooLarge']
      );
    });
  });
});
