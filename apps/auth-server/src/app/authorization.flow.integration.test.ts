import { randomUUID } from 'node:crypto';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';

import { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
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
import { before, failOnce, failTransactionWith } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { leavePageTarget } from '../testing/leave-page';
import { SESSION_COOKIE } from '../testing/session-cookie-value';

/**
 * The walks of `core.authorization` (graphs/flows/core/authorization, #565) on the real server, with
 * Postgres and Redis: what `/oauth/authorize` answers, and what the request comes to once its
 * interaction finishes. A request cannot bring everything about: a store that fails, a sign-out or a
 * change by an operator at one moment is done where it would happen. The four pages of the realm's error
 * page are replayed in a browser (binding.yaml); here is the redirect that leads to them.
 */

const { id: flowId, walk } = flowWalks('core/authorization');

const ORIGIN = 'https://auth.example.com';
const REDIRECT_URI = 'https://client.example.com/callback';
const STATE = 'authorization-walk';
const ERROR_PAGE = '/ui/error';
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
const CONSENT = stepUrn('consent');
const REGISTRATION_PASSWORD = 'Quiet-Lantern-Orbit-Meadow-73';
const NOT_A_THUMBPRINT = 'not-a-thumbprint';
const UNSHOWABLE_SCOPE = 'notes<read';
const INTERACTION_INDEX = 'interaction-expiry';
const RATE_LIMIT = 600;
const FROM_THE_PAGE = {
  origin: ORIGIN,
  'sec-fetch-site': 'same-origin',
  'content-type': 'application/x-www-form-urlencoded',
};

/** What an error redirect says, by the name of the state it ends in. */
const DESCRIPTIONS: Readonly<Record<string, string>> = {
  malformed_dpop_jkt:
    'dpop_jkt must be the base64url SHA-256 JWK thumbprint of a DPoP key',
  resource_not_approved:
    'the requested resource is registered in this realm but not approved',
  resource_not_listed:
    'requested resource is outside the client audience allowlist',
  algorithm_conflict:
    'the requested audiences take access tokens signed with different algorithms: request a token for each',
  create_without_openid: 'prompt=create requires the openid scope',
  registration_not_offered: 'prompt=create is not supported',
  registration_not_allowed: 'the client may not register accounts',
  create_with_max_age: 'prompt=create cannot be combined with max_age',
  no_session: 'authentication is required but prompt=none was requested',
  session_ended: 'authentication is required but prompt=none was requested',
  hint_not_signed_in:
    'prompt=none was requested and the account the hint names cannot be used without the end-user',
  hinted_account:
    'prompt=none was requested and the account the hint names cannot be used without the end-user',
  several_accounts:
    'the browser is signed in to several accounts and prompt=none was requested',
  agent_scope_mode_exceeded:
    'requested scope exceeds the agent scope mode for this client',
  unlisted_reserved_audience:
    'a QAuth API audience is issued only to a client that lists it',
  fresh_login: 'user interaction is required but prompt=none was requested',
  prompt_none: 'user interaction is required but prompt=none was requested',
  consent_withdrawn:
    'user interaction is required but prompt=none was requested',
};

type Given = Readonly<Record<string, string | boolean>>;
type NewClient = Parameters<
  FastifyInstance['repositories']['oauthClients']['create']
>[0];
type Query = Readonly<Record<string, string | readonly string[] | undefined>>;

/** What a walk's client differs in from one that every check passes. */
interface ClientSettings extends Partial<NewClient> {
  readonly flows?: readonly string[];
}

interface Client {
  readonly rowId: string;
  readonly clientId: string;
}

interface Person {
  readonly email: string;
  readonly userId: string;
  readonly jar: CookieJar;
}

/** A browser at a ceremony page. */
interface AtPage {
  readonly jar: CookieJar;
  readonly id: string;
  readonly started: LightMyRequestResponse;
}

interface Asked {
  readonly query?: Query;
  readonly jar?: CookieJar;
  readonly headers?: Readonly<Record<string, string>>;
  readonly remoteAddress?: string;
  /** Send the parameters as a JSON body, for more than an address line holds. */
  readonly post?: boolean;
}

/** Both kinds of client: an operator's gets its errors, any other's are shown to the person. */
const PROVISIONING = ['operator', 'selfService'] as const;
type Provisioning = (typeof PROVISIONING)[number];

// outside replay: delurio replays a flow with screens in a browser alone, and these are the server's own answers
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  /** The same deployment with DPoP off, as a rollout has it for a while. */
  let other: BootedAuthServer | undefined;
  let documents: CimdDocumentServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let somebody: Person;
  const trusted = getCACertificates('default');
  /** The codes mailed, by address. */
  const codes = new Map<string, string>();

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
    const environment = {
      ...baseEnvironment(infra, await generateJwtPem()),
      AUTHORIZE_RATE_LIMIT: String(RATE_LIMIT),
      REGISTRATION_RATE_LIMIT: '1000',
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
    const { emailService } = app;
    const send = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      if ('code' in mail && typeof mail.code === 'string')
        codes.set(to, mail.code);
      return send(realm, to, mail, context);
    };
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
    vi.restoreAllMocks();
  });

  const sql = (text: string, params: unknown[] = []) =>
    app.dbPool.query(text, params);

  // --- The realm, its clients and its people -------------------------------------------------------

  /** Changes the realm's policies, as an admin does. */
  async function setPolicies(patch: Record<string, unknown>): Promise<void> {
    const { version } = defined(await app.policyStore.get(realmId));
    await app.policyStore.update(realmId, patch, { expectedVersion: version });
    app.realmHostCache.clear();
  }

  /** Runs `run` in a realm with an error page, or with none. */
  async function withErrorPage<T>(
    errorPage: string,
    run: () => Promise<T>
  ): Promise<T> {
    if (errorPage === 'none') return run();
    await setPolicies({ ceremonyApp: { errorPage: ERROR_PAGE } });
    try {
      return await run();
    } finally {
      await setPolicies({ ceremonyApp: { errorPage: null } });
    }
  }

  async function newClient({
    flows,
    ...over
  }: ClientSettings = {}): Promise<Client> {
    const { id, clientId } = await app.repositories.oauthClients.create({
      realmId,
      clientId: `authorization-walk-${randomUUID()}`,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Authorization walks app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
      ...over,
    });
    if (flows !== undefined) {
      await sql(
        'UPDATE oauth_clients SET hosted_flows = $2::jsonb WHERE id = $1',
        [id, JSON.stringify(flows)]
      );
    }
    return { rowId: id, clientId };
  }

  const provisioned = (by: Provisioning): ClientSettings => ({
    provisionedByOperator: by === 'operator',
  });

  /** An account whose browser is signed in to it. */
  async function newPerson(jar = new CookieJar()): Promise<Person> {
    const email = `walk-${randomUUID()}@example.test`;
    const userId = await registerPasswordAccount(app, email);
    await signInInBrowser(app, jar, email);
    return { email, userId, jar };
  }

  /** The same browser, for one walk: the cookies it is given are its own. */
  function browserOf(person: Person): CookieJar {
    const jar = new CookieJar();
    jar.absorb(`${SESSION_COOKIE}=${defined(person.jar.get(SESSION_COOKIE))}`);
    return jar;
  }

  const consents = (
    person: Person,
    client: Client,
    scopes = ['openid', 'email']
  ) =>
    app.repositories.oauthConsents.upsertGrant(
      realmId,
      person.userId,
      client.rowId,
      scopes
    );

  async function withdrawConsent(
    person: Person,
    client: Client
  ): Promise<void> {
    const { oauthConsents } = app.repositories;
    const consent = await oauthConsents.findActive(
      realmId,
      person.userId,
      client.rowId
    );
    await oauthConsents.revoke(realmId, defined(consent).id);
  }

  async function liveSessionsOf(userId: string): Promise<string[]> {
    const { rows } = await sql('SELECT id FROM sessions WHERE user_id = $1', [
      userId,
    ]);
    const live: string[] = [];
    for (const { id: sid } of rows as { id: string }[]) {
      if ((await app.sessionService.get({ realmId, sid })) !== null)
        live.push(sid);
    }
    return live;
  }

  /** The person signs out everywhere, such as from another tab. */
  async function signOut({ userId }: Pick<Person, 'userId'>): Promise<void> {
    const actor = { type: 'user', id: userId } as const;
    for (const sid of await liveSessionsOf(userId)) {
      await app.sessionService.revoke({
        realmId,
        sid,
        userId,
        reason: 'sign_out',
        actor,
      });
    }
  }

  /** Registers a protected resource of the realm. */
  async function registerResource(
    resource: string,
    settings: { status?: 'pending'; algorithm?: 'RS256' | 'ML-DSA-65' } = {}
  ): Promise<void> {
    const row = await app.repositories.protectedResources.create(
      realmId,
      resource,
      {
        scopes: [],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg: settings.algorithm ?? null,
        ...(settings.status === undefined ? {} : { status: settings.status }),
      }
    );
    expect(row).toBeDefined();
  }
  const largeResources = (count: number, length: number) =>
    Array.from(
      { length: count },
      (_, n) => `https://api.example/${n}/${'a'.repeat(length)}`
    );
  const newResource = () => `https://${randomUUID()}.example.com/mcp`;

  /** A metadata document of a kind {@link startCimdDocumentServer} serves. */
  const documentUrl = (kind: string) =>
    `https://localhost:${defined(documents).port}/${kind}/${randomUUID()}.json`;

  // --- The browser ---------------------------------------------------------------------------------

  /** Asks for authorization. A parameter that is `undefined` is left out. */
  async function authorize(
    clientId: string,
    {
      query,
      jar = new CookieJar(),
      headers,
      remoteAddress,
      post = false,
    }: Asked = {},
    at: FastifyInstance = app
  ): Promise<LightMyRequestResponse> {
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
    const search = new URLSearchParams(
      Object.entries(asked).flatMap(([name, value]) =>
        value === undefined
          ? []
          : [value].flat().map((one) => [name, one] as [string, string])
      )
    );
    const cookie = jar.header();
    const response = await at.inject({
      method: post ? 'POST' : 'GET',
      url: post ? '/oauth/authorize' : `/oauth/authorize?${search.toString()}`,
      headers: {
        ...(cookie === undefined ? {} : { cookie }),
        ...(post
          ? { 'content-type': 'application/x-www-form-urlencoded' }
          : {}),
        ...headers,
      },
      ...(post ? { payload: search.toString() } : {}),
      ...(remoteAddress === undefined ? {} : { remoteAddress }),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  function idOf(response: LightMyRequestResponse): string {
    const location = String(response.headers['location']);
    const { pathname } = new URL(location, ORIGIN);
    expect(
      pathname.startsWith(CEREMONY_PAGE_PREFIX),
      `${location} ${response.body}`
    ).toBe(true);
    return pathname.slice(CEREMONY_PAGE_PREFIX.length);
  }

  /** Asks for authorization, which leads to a ceremony page. */
  async function start(
    clientId: string,
    { jar = new CookieJar(), ...asked }: Asked = {},
    at: FastifyInstance = app
  ): Promise<AtPage> {
    const started = await authorize(clientId, { ...asked, jar }, at);
    expect(started.statusCode, started.body).toBe(302);
    return { jar, id: idOf(started), started };
  }

  const stepOf = async (id: string) =>
    (
      await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      })
    ).json<{
      step: string;
      csrf: string;
    }>();

  async function expectStep(
    response: LightMyRequestResponse,
    step: string
  ): Promise<void> {
    expect(await stepOf(idOf(response))).toMatchObject({ step });
  }

  async function post(
    { jar, id }: AtPage,
    to: 'answer' | 'cancel',
    fields: Readonly<Record<string, string>>
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/${to}`,
      headers: { ...FROM_THE_PAGE, cookie: jar.header() ?? '' },
      payload: new URLSearchParams({ ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Answers the step shown; `meanwhile` happens while the person is at it. */
  async function answer(
    at: AtPage,
    type: string,
    fields: Readonly<Record<string, string>>,
    meanwhile: () => unknown = () => undefined
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await stepOf(at.id);
    await meanwhile();
    return post(at, 'answer', { type, csrf, ...fields });
  }

  /** Signs in at the ceremony page. The last answer finishes the interaction. */
  async function signIn(
    at: AtPage,
    { email }: Pick<Person, 'email'>,
    meanwhile?: () => unknown
  ): Promise<LightMyRequestResponse> {
    const named = await answer(at, IDENTIFIER, { login_hint: email });
    expect(named.statusCode, named.body).toBe(303);
    return answer(at, PASSWORD, { password: E2E_PASSWORD }, meanwhile);
  }

  /** Makes an account at the ceremony page. The new password finishes the interaction. */
  async function register(
    at: AtPage,
    meanwhile?: () => unknown
  ): Promise<LightMyRequestResponse> {
    const email = `walk-${randomUUID()}@example.test`;
    await answer(at, IDENTIFIER, { login_hint: email });
    await vi.waitFor(() => expect(codes.has(email)).toBe(true), {
      timeout: 5_000,
      interval: 20,
    });
    await answer(at, EMAIL_CODE, { otp: defined(codes.get(email)) });
    return answer(
      at,
      NEW_PASSWORD,
      { new_password: REGISTRATION_PASSWORD },
      meanwhile
    );
  }

  async function cancel(at: AtPage): Promise<LightMyRequestResponse> {
    const { csrf } = await stepOf(at.id);
    return post(at, 'cancel', { csrf });
  }

  // --- What is answered ----------------------------------------------------------------------------

  function expectCode(target: string): void {
    const url = new URL(target);
    expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
    expect(url.searchParams.get('code')).toMatch(/^[\w-]{43}$/);
    expect(url.searchParams.get('state')).toBe(STATE);
    expect(url.searchParams.get('iss')).toBe(ORIGIN);
  }

  /** Where the page that shows an error leads the person who goes on. */
  function linkOf(page: LightMyRequestResponse): string {
    expect(page.statusCode, page.body).toBe(400);
    expect(page.headers['content-type']).toBe('text/html; charset=utf-8');
    expect(page.body).toContain('<title>Sign-in not completed</title>');
    const [, href] =
      /<a href="([^"]+)" rel="noopener noreferrer">/.exec(page.body) ?? [];
    return defined(href).replaceAll('&#39;', "'").replaceAll('&amp;', '&');
  }

  /** The error an answer carries has to be the one its state is named after. */
  async function expectError(
    response: LightMyRequestResponse,
    ends: string,
    description?: RegExp
  ): Promise<void> {
    const [error = '', name = ''] = ends.split('.');
    const afterSignIn = name.includes('_after_sign_in');
    let target: string;
    if (name.endsWith('_shown') && !(name === 'consent_not_shown')) {
      if (afterSignIn) {
        expect(response.statusCode, response.body).toBe(303);
        const shown = String(response.headers['location']);
        expect(shown).toMatch(
          /^https:\/\/auth\.example\.com\/interaction\/v1-rc\.0\/authorization-error\/[\w-]{43}$/
        );
        target = linkOf(
          await app.inject({ method: 'GET', url: new URL(shown).pathname })
        );
      } else {
        target = linkOf(response);
      }
    } else if (afterSignIn || error === 'access_denied') {
      target = leavePageTarget(response);
    } else {
      expect(response.statusCode, response.body).toBe(302);
      target = String(response.headers['location']);
    }
    const url = new URL(target);
    expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
    const said = Object.fromEntries(url.searchParams);
    expect(said).toMatchObject({ error, state: STATE, iss: ORIGIN });
    const words = DESCRIPTIONS[name.replace(/(_after_sign_in)?(_shown)?$/, '')];
    if (description !== undefined)
      expect(said['error_description']).toMatch(description);
    else if (error !== 'access_denied')
      expect(said['error_description']).toBe(defined(words));
  }

  // --- The walks -----------------------------------------------------------------------------------

  /** A walk that ends in the answer of `/oauth/authorize`, as JSON or on the way to a page. */
  const answers = (
    given: Given,
    ends: string,
    run: () => Promise<LightMyRequestResponse>,
    events: WalkEvent[] = ['AUTHORIZE']
  ) => walk({ given, events, ends }, async () => httpAnswer(await run()));

  /** A refusal the client is told, and, for a client no operator provisioned, the person instead. */
  async function refused(
    ends: string,
    given: Given,
    run: (settings: ClientSettings) => Promise<LightMyRequestResponse>,
    { events, description }: { events?: WalkEvent[]; description?: RegExp } = {}
  ): Promise<void> {
    for (const provisioning of PROVISIONING) {
      const end = provisioning === 'operator' ? ends : `${ends}_shown`;
      await answers(
        { ...given, provisioning },
        end,
        async () => {
          const response = await run(provisioned(provisioning));
          await expectError(response, end, description);
          return response;
        },
        events
      );
    }
  }

  describe('before the client is known', () => {
    it('answers for no other host', async () => {
      const { clientId } = await newClient();
      await answers({ gate: 'unknownHost' }, 'misdirected_request.host', () =>
        authorize(clientId, { headers: { host: 'elsewhere.example.net' } })
      );
    });

    it('refuses an address over the limit, on the error page of a realm that names one', async () => {
      const { clientId } = await newClient();
      const remoteAddress = '203.0.113.91';
      const tooMany = () => authorize(clientId, { remoteAddress });
      for (let n = 0; n < RATE_LIMIT; n += 50) {
        await Promise.all(Array.from({ length: 50 }, tooMany));
      }
      const given = { gate: 'rateLimited' };
      await answers(
        { ...given, errorPage: 'none' },
        'too_many_requests.authorize_limit',
        tooMany
      );
      await answers(
        { ...given, errorPage: 'named' },
        'too_many_requests.error_page',
        () =>
          withErrorPage('named', async () => {
            const response = await tooMany();
            expect(response.headers['location']).toMatch(
              /^https:\/\/auth\.example\.com\/ui\/error\?code=too_many_requests&trace_id=[^&]+$/
            );
            return response;
          })
      );
    });

    it('reads a form, and no other body', async () => {
      const send = (type: string, payload: string) =>
        app.inject({
          method: 'POST',
          url: '/oauth/authorize',
          headers: { 'content-type': type },
          payload,
        });
      await answers(
        { gate: 'mediaUnsupported' },
        'invalid_request.unsupported_media_type',
        () => send('application/xml', '<authorize/>')
      );
      await answers(
        { gate: 'bodyTooLarge' },
        'invalid_request.body_too_large',
        () =>
          send(
            'application/x-www-form-urlencoded',
            `state=${'a'.repeat(128 * 1024)}`
          )
      );
      await answers(
        { gate: 'bodyMalformed' },
        'invalid_request.malformed_body',
        () => send('application/json', '{')
      );
    });
  });

  describe('a client the endpoint cannot trust with an answer', () => {
    /** A refusal that goes to nobody's redirect URI: the realm's error page, or a body of its own. */
    async function untold(
      gate: string,
      ends: string,
      page: 'client' | 'request' | 'schema',
      run: () => Promise<LightMyRequestResponse>
    ): Promise<void> {
      await answers({ gate, errorPage: 'none' }, ends, run);
      await answers(
        { gate, errorPage: 'named' },
        `authorization_refused.error_page_${page}`,
        () =>
          withErrorPage('named', async () => {
            const response = await run();
            const reason = page === 'client' ? 'client' : 'request';
            const location = String(response.headers['location']);
            const traceId = defined(
              new URL(location).searchParams.get('trace_id') ?? undefined
            );
            expect(traceId).not.toBe('');
            expect(location).toBe(
              `${ORIGIN}${ERROR_PAGE}?code=authorization_refused&trace_id=${traceId}&reason=${reason}`
            );
            return response;
          })
      );
    }

    it('refuses parameters that name no client or redirect URI', async () => {
      const { clientId } = await newClient();
      await untold('invalidTarget', 'invalid_request.schema', 'schema', () =>
        authorize(clientId, { query: { redirect_uri: undefined } })
      );
    });

    it('checks the client before it tells it that its request is malformed', async () => {
      const query = { code_challenge: undefined };
      const { clientId } = await newClient();
      await untold(
        'invalidInputUnknownClient',
        'invalid_request.schema',
        'client',
        () => authorize('nobody', { query })
      );
      await untold(
        'invalidInputRefusedRedirect',
        'invalid_request.schema',
        'request',
        () =>
          authorize(clientId, {
            query: { ...query, redirect_uri: 'https://elsewhere.example/' },
          })
      );
      await answers(
        { gate: 'invalidInputUncheckedClient' },
        'invalid_request.schema',
        () => authorize(documentUrl('unavailable'), { query })
      );
      await refused(
        'invalid_request.malformed_parameters',
        { gate: 'invalidInput' },
        async (settings) =>
          authorize((await newClient(settings)).clientId, { query }),
        { description: /^\/code_challenge: / }
      );
    });

    it('refuses a client it cannot find', async () => {
      await untold(
        'unknownClient',
        'invalid_request.unknown_client',
        'client',
        () => authorize('nobody')
      );
      const document = documentUrl('not-found');
      await untold(
        'refusedDocument',
        'invalid_client.document_refused',
        'client',
        () => authorize(document)
      );
      await answers(
        { gate: 'unavailableDocument' },
        'temporarily_unavailable.client_document',
        () => authorize(documentUrl('unavailable'))
      );
    });

    it('refuses a redirect URI that is not the client’s, or that no environment permits', async () => {
      const { clientId } = await newClient();
      await untold(
        'unregisteredRedirect',
        'invalid_request.redirect_uri_not_registered',
        'request',
        () =>
          authorize(clientId, {
            query: { redirect_uri: 'https://elsewhere.example/' },
          })
      );
      const plain = 'http://client.example.com/callback';
      const client = await newClient({ redirectUris: [plain] });
      await untold(
        'unpermittedRedirect',
        'invalid_request.redirect_uri_not_permitted',
        'request',
        () => authorize(client.clientId, { query: { redirect_uri: plain } })
      );
    });

    it('refuses a client that may not use the endpoint', async () => {
      for (const [gate, ends, settings] of [
        ['disabledClient', 'unauthorized_client.disabled', { enabled: false }],
        [
          'noCodeGrant',
          'unauthorized_client.grant_type',
          { grantTypes: ['refresh_token'] },
        ],
        [
          'noCodeResponse',
          'unauthorized_client.response_type',
          { responseTypes: [] },
        ],
      ] as const) {
        const { clientId } = await newClient(settings as ClientSettings);
        await untold(gate, ends, 'client', () => authorize(clientId));
      }
    });
  });

  describe('a request the client is told about', () => {
    it('refuses a DPoP key that is no thumbprint', async () => {
      await refused(
        'invalid_request.malformed_dpop_jkt',
        { gate: 'malformedDpopJkt' },
        async (settings) =>
          authorize((await newClient(settings)).clientId, {
            query: { dpop_jkt: NOT_A_THUMBPRINT },
          })
      );
    });

    it('refuses resources no one token can be issued for', async () => {
      const [withheld, rs256, mlDsa] = [
        newResource(),
        newResource(),
        newResource(),
      ];
      await registerResource(withheld, { status: 'pending' });
      await registerResource(rs256, { algorithm: 'RS256' });
      await registerResource(mlDsa, { algorithm: 'ML-DSA-65' });
      for (const [resources, ends, resource, audience] of [
        ['withheld', 'invalid_target.resource_not_approved', withheld, null],
        ['unlisted', 'invalid_target.resource_not_listed', rs256, null],
        [
          'conflicting',
          'invalid_target.algorithm_conflict',
          [rs256, mlDsa],
          [rs256, mlDsa],
        ],
      ] as const) {
        await refused(ends, { resources }, async (settings) => {
          const { clientId } = await newClient({
            ...settings,
            audience: audience === null ? null : [...audience],
          });
          return authorize(clientId, { query: { resource } });
        });
      }
    });

    it('refuses an agent scope over the cap, and a QAuth audience the client does not list', async () => {
      await refused(
        'invalid_scope.agent_scope_mode_exceeded',
        { refusal: 'overAgentCap' },
        async (settings) =>
          authorize((await newClient({ ...settings, ...AGENT })).clientId, {
            query: { scope: 'openid agent:exec' },
          })
      );
      await refused(
        'invalid_target.unlisted_reserved_audience',
        { refusal: 'unlistedAudience' },
        async (settings) =>
          authorize((await newClient(settings)).clientId, {
            query: { resource: RESERVED },
          })
      );
    });

    it('refuses a registration that cannot be offered', async () => {
      const prompt = 'create';
      const flows = ['register'];
      await refused(
        'invalid_request.create_without_openid',
        { create: 'withoutOpenid' },
        async (settings) =>
          authorize((await newClient({ ...settings, flows })).clientId, {
            query: { prompt, scope: 'email' },
          })
      );
      await refused(
        'unauthorized_client.registration_not_allowed',
        { create: 'clientNotAllowed' },
        async (settings) =>
          authorize((await newClient(settings)).clientId, { query: { prompt } })
      );
      await refused(
        'invalid_request.create_with_max_age',
        { create: 'withMaxAge' },
        async (settings) =>
          authorize((await newClient({ ...settings, flows })).clientId, {
            query: { prompt, max_age: '60' },
          })
      );
      await setPolicies({ accounts: { allowSignUp: false } });
      try {
        await refused(
          'invalid_request.registration_not_offered',
          { create: 'notOffered' },
          async (settings) =>
            authorize((await newClient({ ...settings, flows })).clientId, {
              query: { prompt },
            })
        );
      } finally {
        await setPolicies({ accounts: { allowSignUp: true } });
      }
    });
  });

  const AGENT: ClientSettings = {
    isAgent: true,
    maxAgentMode: 'readonly',
    scopes: ['openid', 'agent:exec'],
  };
  const RESERVED = 'urn:qauth:aud:developer:v1-rc.1';
  const LIVE = { session: 'live' };

  /** A client the person consented to before. */
  async function consented(
    person: Person,
    settings: ClientSettings = {}
  ): Promise<Client> {
    const client = await newClient(settings);
    await consents(person, client);
    return client;
  }

  describe('at the endpoint', () => {
    it('issues a code to a browser that is signed in and consented', async () => {
      await answers(LIVE, 'code_issued', async () => {
        const { clientId } = await consented(somebody);
        const response = await authorize(clientId, {
          jar: browserOf(somebody),
        });
        expectCode(String(response.headers['location']));
        return response;
      });
      await answers(
        { ...LIVE, account: 'hinted', promptNone: true },
        'code_issued',
        async () => {
          const { clientId } = await consented(somebody);
          const query = { prompt: 'none', login_hint: somebody.email };
          return authorize(clientId, { jar: browserOf(somebody), query });
        }
      );
    });

    it('sends the browser to sign in when it has no session the request can use', async () => {
      const signsIn = (given: Given, asked: () => Promise<Asked>) =>
        answers(given, 'atSignInCeremony', async () => {
          const { clientId } = await consented(somebody);
          const { started } = await start(clientId, await asked());
          await expectStep(started, IDENTIFIER);
          return started;
        });
      await signsIn({ session: 'none' }, async () => ({}));
      await signsIn({ session: 'unusable' }, async () => {
        const gone = await newPerson();
        await signOut(gone);
        return { jar: browserOf(gone) };
      });
      await signsIn({ ...LIVE, account: 'hintUnmatched' }, async () => ({
        jar: browserOf(somebody),
        query: { login_hint: 'nobody@example.test' },
      }));
      await signsIn({ ...LIVE, stepUp: 'freshLogin' }, async () => ({
        jar: browserOf(somebody),
        query: { max_age: '0' },
      }));
    });

    it('sends the browser to consent when nothing covers the request', async () => {
      await answers(
        { ...LIVE, consent: 'missing' },
        'atConsentCeremony',
        async () => {
          const { clientId } = await newClient();
          const { started } = await start(clientId, {
            jar: browserOf(somebody),
          });
          await expectStep(started, CONSENT);
          return started;
        }
      );
    });

    it('shows no consent it cannot put on the screen', async () => {
      for (const [refusal, ends, settings, scope, description] of [
        [
          'unshowableScopes',
          'invalid_scope.consent_not_shown_shown',
          { scopes: ['openid', UNSHOWABLE_SCOPE] },
          `openid ${UNSHOWABLE_SCOPE}`,
          /^the requested scopes cannot be shown for consent$/,
        ],
        [
          'unshowableResources',
          'invalid_target.consent_not_shown_shown',
          { audience: ['https://api.example/<notes>'] },
          'openid',
          /^the client's audience cannot be shown for consent$/,
        ],
      ] as const) {
        await answers(
          { ...LIVE, refusal, consent: 'missing' },
          ends,
          async () => {
            const { clientId } = await newClient(
              settings as unknown as ClientSettings
            );
            const response = await authorize(clientId, {
              jar: browserOf(somebody),
              query: { scope },
            });
            await expectError(response, ends, description);
            return response;
          }
        );
      }
    });

    it('answers without a screen under prompt=none', async () => {
      const prompt = 'none';
      const jar = () => browserOf(somebody);
      const several = await newPerson(browserOf(await newPerson()));
      const asked = (
        query: Query,
        browser: () => CookieJar,
        consent = true
      ) => {
        return async (settings: ClientSettings) => {
          const client = await newClient(settings);
          if (consent) await consents(somebody, client);
          return authorize(client.clientId, {
            jar: browser(),
            query: { prompt, ...query },
          });
        };
      };
      const silent = { promptNone: true };
      const gone = await newPerson();
      await signOut(gone);
      await refused(
        'login_required.no_session',
        { ...silent, session: 'unusable' },
        asked({}, () => browserOf(gone))
      );
      await refused(
        'login_required.hint_not_signed_in',
        { ...silent, ...LIVE, account: 'hintUnmatched' },
        asked({ login_hint: 'nobody@example.test' }, jar)
      );
      await refused(
        'account_selection_required.several_accounts',
        { ...silent, ...LIVE, account: 'several' },
        asked({}, () => browserOf(several))
      );
      await refused(
        'login_required.fresh_login',
        { ...silent, ...LIVE, stepUp: 'freshLogin' },
        asked({ max_age: '0' }, jar)
      );
      await refused(
        'consent_required.prompt_none',
        { ...silent, ...LIVE, consent: 'missing' },
        asked({}, jar, false)
      );
      await refused(
        'login_required.hinted_account',
        { ...silent, ...LIVE, account: 'hinted', consent: 'missing' },
        asked({ login_hint: somebody.email }, jar, false)
      );
    });

    it('takes a session cookie that does not decode for one that does not verify, and clears it (#1847)', async () => {
      const live = defined(somebody.jar.get(SESSION_COOKIE));
      const [kid, payload, mac = ''] = live.split('.');
      const unusable = {
        'not percent-encoding': '%zz',
        'signed wrongly': [
          kid,
          payload,
          `${mac.startsWith('A') ? 'B' : 'A'}${mac.slice(1)}`,
        ].join('.'),
      };
      for (const [what, value] of Object.entries(unusable)) {
        /** Asks with the cookie, which the answer takes from the browser. */
        const asks = async (clientId: string, query: Query = {}) => {
          const jar = new CookieJar();
          jar.absorb(`${SESSION_COOKIE}=${value}`);
          const response = await authorize(clientId, { jar, query });
          expect([response.headers['set-cookie']].flat(), what).toContainEqual(
            expect.stringMatching(
              new RegExp(`^${SESSION_COOKIE}=;.*; Max-Age=0(;|$)`)
            )
          );
          return response;
        };
        const given = { session: 'unusable' };
        await answers(given, 'atSignInCeremony', async () => {
          const { clientId } = await newClient();
          const response = await asks(clientId);
          await expectStep(response, IDENTIFIER);
          return response;
        });
        await answers(
          { ...given, create: 'allowed' },
          'atRegistrationCeremony',
          async () => {
            const { clientId } = await newClient({ flows: ['register'] });
            return asks(clientId, { prompt: 'create' });
          }
        );
        await refused(
          'login_required.no_session',
          { ...given, promptNone: true },
          async (settings) => {
            const { clientId } = await newClient(settings);
            return asks(clientId, { prompt: 'none' });
          }
        );
      }
    });

    it('lets no cache keep a redirect: to the client with a code or an error, or to a page (#1847)', async () => {
      const { clientId } = await consented(somebody);
      const jar = () => browserOf(somebody);
      for (const [asked, target] of [
        [{ jar: jar() }, /^https:\/\/client\.example\.com\/callback\?code=/],
        [
          { query: { prompt: 'none' } },
          /^https:\/\/client\.example\.com\/callback\?error=login_required&/,
        ],
        [
          { query: { code_challenge: undefined } },
          /^https:\/\/client\.example\.com\/callback\?error=invalid_request&/,
        ],
        [{}, /^\/ui\/interaction\/[\w-]{43}$/],
      ] as const) {
        const response = await authorize(clientId, asked);
        expect(response.statusCode, response.body).toBe(302);
        expect(response.headers['location']).toMatch(target);
        expect(response.headers['cache-control']).toBe('no-store');
      }
    });
  });

  describe('a change between the checks and the code', () => {
    const { AUTHORIZE, CONSENT_GONE, SIGNED_OUT } = {
      AUTHORIZE: 'AUTHORIZE',
      CONSENT_GONE: 'FAIL.consentWithdrawn',
      SIGNED_OUT: 'FAIL.sessionEnded',
    } as const;

    /** The request of a person who consented, and what happens right before its code is written. */
    async function overtaken(
      change: 'consent' | 'session',
      query: (person: Person) => Query,
      settings: ClientSettings = {}
    ): Promise<LightMyRequestResponse> {
      const person = change === 'session' ? await newPerson() : somebody;
      const client = await consented(person, settings);
      before(app.repositories.oauthConsents, 'findActiveForShare', () =>
        change === 'session' ? signOut(person) : withdrawConsent(person, client)
      );
      return authorize(client.clientId, {
        jar: browserOf(person),
        query: query(person),
      });
    }

    it('asks the person again', async () => {
      await answers(
        LIVE,
        'atSignInCeremony',
        async () => {
          const response = await overtaken('session', () => ({}));
          await expectStep(response, IDENTIFIER);
          return response;
        },
        [AUTHORIZE, SIGNED_OUT]
      );
      await answers(
        LIVE,
        'atConsentCeremony',
        async () => {
          const response = await overtaken('consent', () => ({}));
          await expectStep(response, CONSENT);
          return response;
        },
        [AUTHORIZE, CONSENT_GONE]
      );
    });

    it('is told the client under prompt=none, and nothing of an account it hinted', async () => {
      const given = { ...LIVE, promptNone: true };
      for (const [change, ends, event] of [
        ['session', 'login_required.session_ended', SIGNED_OUT],
        ['consent', 'consent_required.consent_withdrawn', CONSENT_GONE],
      ] as const) {
        const events = [AUTHORIZE, event];
        const prompt = 'none';
        await refused(
          ends,
          given,
          (settings) => overtaken(change, () => ({ prompt }), settings),
          {
            events,
          }
        );
        await refused(
          'login_required.hinted_account',
          { ...given, account: 'hinted' },
          (settings) =>
            overtaken(
              change,
              ({ email }) => ({ prompt, login_hint: email }),
              settings
            ),
          { events }
        );
      }
    });
  });

  describe('a store that cannot answer', () => {
    it('fails the request, and leaves no code', async () => {
      await answers(
        LIVE,
        'server_error.store',
        async () => {
          const { clientId } = await consented(somebody);
          const fault = failOnce(
            app.repositories.oauthConsents,
            'findActiveForShare'
          );
          const response = await authorize(clientId, {
            jar: browserOf(somebody),
          });
          expect(fault.failed()).toBe(true);
          return response;
        },
        ['AUTHORIZE', 'FAIL.server']
      );
    });

    it('starts no interaction it cannot keep', async () => {
      const flows = ['register'];
      for (const [given, query, jar] of [
        [{ session: 'none' }, {}, () => new CookieJar()],
        [{ ...LIVE, consent: 'missing' }, {}, () => browserOf(somebody)],
        [{ create: 'allowed' }, { prompt: 'create' }, () => new CookieJar()],
      ] as const) {
        await answers(
          given,
          'server_error.interaction_store',
          async () => {
            const { clientId } = await newClient({ flows });
            const fault = failTransactionWith(
              app.redis,
              'zadd',
              INTERACTION_INDEX
            );
            const response = await authorize(clientId, { jar: jar(), query });
            expect(fault.failed()).toBe(true);
            return response;
          },
          ['AUTHORIZE', 'FAIL.server']
        );
        await answers(
          given,
          'invalid_request.authorization_too_large',
          async () => {
            const { clientId } = await newClient({ flows });
            // More than an interaction keeps of a request: 16 KiB.
            const resource = largeResources(9, 1_950);
            return authorize(clientId, {
              post: true,
              jar: jar(),
              query: { ...query, resource },
            });
          },
          ['AUTHORIZE', 'FAIL.tooLarge']
        );
      }
    });
  });

  // --- Once the person was at a page ---------------------------------------------------------------

  /** The events of a request whose interaction finishes, up to the check that follows. */
  const FINISHED: WalkEvent[] = ['AUTHORIZE', 'DONE', 'FINISH', 'DONE'];

  describe('once the person signed in', () => {
    it('issues the code, and takes no answer twice', async () => {
      const person = await newPerson();
      const { clientId } = await consented(person);
      const at = await start(clientId);
      await walk({ events: ['AUTHORIZE'], ends: 'atSignInCeremony' }, () =>
        httpAnswer(at.started)
      );
      let sent: { fields: Record<string, string>; jar: CookieJar } | undefined;
      await walk(
        { events: FINISHED, ends: 'code_issued.after_sign_in' },
        async () => {
          await answer(at, IDENTIFIER, { login_hint: person.email });
          const { csrf } = await stepOf(at.id);
          const jar = new CookieJar();
          jar.absorb(defined(at.jar.header()).split('; '));
          sent = {
            fields: { type: PASSWORD, csrf, password: E2E_PASSWORD },
            jar,
          };
          const signedIn = await post(at, 'answer', sent.fields);
          expectCode(leavePageTarget(signedIn));
          return httpAnswer(signedIn);
        }
      );
      await walk(
        { events: ['REPLAY'], ends: 'interaction_expired.finished' },
        async () => {
          const { fields, jar } = defined(sent);
          return httpAnswer(await post({ ...at, jar }, 'answer', fields));
        }
      );
    });

    it('goes on to the consent, whose answer is another graph’s', async () => {
      const person = await newPerson();
      const given = { consent: 'missing' };
      const at = await start((await newClient()).clientId);
      let next: AtPage | undefined;
      await walk(
        { given, events: FINISHED, ends: 'atConsentCeremony' },
        async () => {
          const signedIn = await signIn(at, person);
          await expectStep(signedIn, CONSENT);
          next = { jar: at.jar, id: idOf(signedIn), started: signedIn };
          return httpAnswer(signedIn);
        }
      );
      await walk(
        {
          given,
          events: [...FINISHED, 'DONE', 'ANSWER'],
          ends: 'consent_step.answered',
        },
        async () => {
          const allowed = await answer(defined(next), CONSENT, {
            decision: 'allow',
          });
          expectCode(leavePageTarget(allowed));
          return httpAnswer(allowed);
        }
      );
    });

    it('goes on to the consent of an account just made', async () => {
      const given = { create: 'allowed', consent: 'missing' };
      const events = ['AUTHORIZE'];
      const { clientId } = await newClient({ flows: ['register'] });
      const at = await start(clientId, { query: { prompt: 'create' } });
      await walk({ given, events, ends: 'atRegistrationCeremony' }, () =>
        httpAnswer(at.started)
      );
      await walk(
        { given, events: FINISHED, ends: 'atConsentCeremony' },
        async () => {
          const registered = await register(at);
          await expectStep(registered, CONSENT);
          return httpAnswer(registered);
        }
      );
    });

    it('asks for a sign-in again when the session ended before the request was decided', async () => {
      await walk(
        {
          given: { finishSession: 'unusable' },
          events: FINISHED,
          ends: 'atSignInCeremony',
        },
        async () => {
          const email = `walk-${randomUUID()}@example.test`;
          const userId = await registerPasswordAccount(app, email);
          const at = await start((await newClient()).clientId);
          const response = await signIn(at, { email }, () =>
            signOutBeforeTheRequestIsChecked(userId)
          );
          await expectStep(response, IDENTIFIER);
          return httpAnswer(response);
        }
      );
    });

    /** The person signs in, and out again once the interaction is over. */
    function signOutBeforeTheRequestIsChecked(userId: string): void {
      before(
        app.repositories.oauthClients,
        'findByClientId',
        () => signOut({ userId }),
        async () => (await liveSessionsOf(userId)).length > 0
      );
    }

    it('fails when the next interaction cannot be kept', async () => {
      const givens: Record<string, string>[] = [
        { consent: 'missing' },
        { finishSession: 'unusable' },
      ];
      for (const given of givens) {
        await walk(
          {
            given,
            events: [...FINISHED, 'FAIL.server'],
            ends: 'server_error.interaction_store_after_sign_in',
          },
          async () => {
            const at = await start((await newClient()).clientId);
            const email = `walk-${randomUUID()}@example.test`;
            const userId = await registerPasswordAccount(app, email);
            let fault: ReturnType<typeof failTransactionWith> | undefined;
            const response = await signIn(at, { email }, () => {
              fault = failTransactionWith(app.redis, 'zadd', INTERACTION_INDEX);
              if ('finishSession' in given)
                signOutBeforeTheRequestIsChecked(userId);
            });
            expect(fault?.failed()).toBe(true);
            return httpAnswer(response);
          }
        );
      }
    });

    it('keeps no consent that is too large with its request', async () => {
      // The request alone is within its 16 KiB. The consent step names each resource and scope again.
      const scopes = Array.from(
        { length: 60 },
        (_, n) => `${n}-${'n'.repeat(20)}:read`
      );
      const resource = largeResources(7, 1_850);
      await walk(
        {
          given: { consent: 'missing' },
          events: [...FINISHED, 'FAIL.tooLarge'],
          ends: 'invalid_request.authorization_too_large_after_sign_in',
        },
        async () => {
          const { clientId } = await newClient({ scopes });
          const query = { resource, scope: scopes.join(' ') };
          return httpAnswer(
            await signIn(await start(clientId, { post: true, query }), somebody)
          );
        }
      );
    });

    it('decides again when the consent goes, and fails when the database does', async () => {
      const at = async (client: Client) => start(client.clientId);
      await walk(
        {
          events: [...FINISHED, 'FAIL.consentWithdrawn'],
          ends: 'atConsentCeremony',
        },
        async () => {
          const client = await consented(somebody);
          before(app.repositories.oauthConsents, 'findActiveForShare', () =>
            withdrawConsent(somebody, client)
          );
          const response = await signIn(await at(client), somebody);
          await expectStep(response, CONSENT);
          return httpAnswer(response);
        }
      );
      await walk(
        {
          events: [...FINISHED, 'FAIL.server'],
          ends: 'server_error.store_after_sign_in',
        },
        async () => {
          const client = await consented(somebody);
          const fault = failOnce(
            app.repositories.oauthConsents,
            'findActiveForShare'
          );
          const response = await signIn(await at(client), somebody);
          expect(fault.failed()).toBe(true);
          return httpAnswer(response);
        }
      );
    });

    it('ends nothing twice', async () => {
      const events = (fault: string): WalkEvent[] => [
        'AUTHORIZE',
        'DONE',
        'FINISH',
        fault,
      ];
      await walk(
        {
          events: events('FAIL.expired'),
          ends: 'interaction_expired.finished_late',
        },
        async () => {
          const at = await start((await newClient()).clientId);
          // The sweep claims an interaction by taking it off this list.
          return httpAnswer(
            await signIn(at, somebody, () => app.redis.del(INTERACTION_INDEX))
          );
        }
      );
      await walk(
        {
          events: events('FAIL.server'),
          ends: 'server_error.interaction_store_after_sign_in',
        },
        async () => {
          const at = await start((await newClient()).clientId);
          const fault = failTransactionWith(
            app.redis,
            'zrem',
            INTERACTION_INDEX
          );
          const response = await signIn(at, somebody);
          expect(fault.failed()).toBe(true);
          return httpAnswer(response);
        }
      );
      await walk(
        {
          events: events('FAIL.sessionEnded'),
          ends: 'interaction_expired.session_ended',
        },
        async () => {
          const email = `walk-${randomUUID()}@example.test`;
          const userId = await registerPasswordAccount(app, email);
          const at = await start((await newClient()).clientId);
          // A reset of the password is recorded once the old one was found right.
          before(app.repositories.sessions, 'create', () =>
            app.sessionEpochs.publish({
              realmId,
              userId,
              advancedAt: Date.now(),
            })
          );
          const finished = await signIn(at, { email });
          expect(await liveSessionsOf(userId)).toEqual([]);
          return httpAnswer(finished);
        }
      );
    });
  });

  describe('a request that no longer passes once the person signed in', () => {
    it('is refused with nothing sent to the client when the client changed', async () => {
      const changes = [
        [
          'clientGone',
          'invalid_request.client_changed',
          `UPDATE oauth_clients SET redirect_uris = '["https://moved.example/"]' WHERE id = $1`,
        ],
        [
          'clientUnusable',
          'unauthorized_client.client_changed',
          'UPDATE oauth_clients SET enabled = false WHERE id = $1',
        ],
      ] as const;
      for (const [since, ends, change] of changes) {
        await walk({ given: { since }, events: FINISHED, ends }, async () => {
          const { rowId, clientId } = await newClient();
          const at = await start(clientId);
          return httpAnswer(
            await signIn(at, somebody, () => sql(change, [rowId]))
          );
        });
        await walk(
          { given: { since }, events: ['AUTHORIZE', 'CANCEL'], ends },
          async () => {
            const { rowId, clientId } = await newClient();
            const at = await start(clientId);
            await sql(change, [rowId]);
            return httpAnswer(await cancel(at));
          }
        );
      }
    });

    it('is not sent on when the client’s document is refused, or cannot be fetched', async () => {
      const query = {
        redirect_uri: CIMD_DOCUMENT_REDIRECT_URI,
        scope: 'openid',
      };
      // While the server keeps a copy, a document that cannot be fetched is served from it.
      const forget = async () => {
        const kept = await app.redis.keys('cimd:*:*');
        expect(kept).not.toHaveLength(0);
        await app.redis.del(...kept);
      };
      for (const [since, ends, kind] of [
        [
          'documentRefused',
          'invalid_request.client_document_refused',
          'then/not-found',
        ],
        [
          'documentUnavailable',
          'service_unavailable.client_document_after_sign_in',
          'then/unavailable',
        ],
      ] as const) {
        const given = { since };
        await walk({ given, events: FINISHED, ends }, async () => {
          const at = await start(documentUrl(kind), { query });
          return httpAnswer(await signIn(at, somebody, forget));
        });
        await walk(
          { given, events: ['AUTHORIZE', 'CANCEL'], ends },
          async () => {
            const at = await start(documentUrl(kind), { query });
            await forget();
            return httpAnswer(await cancel(at));
          }
        );
      }
    });

    it('is refused for a DPoP key, now that DPoP is on', async () => {
      await refused(
        'invalid_request.malformed_dpop_jkt_after_sign_in',
        { since: 'dpopRefused' },
        async (settings) => {
          const { clientId } = await newClient(settings);
          const query = { dpop_jkt: NOT_A_THUMBPRINT };
          return signIn(
            await start(clientId, { query }, defined(other).app),
            somebody
          );
        },
        { events: FINISHED }
      );
    });

    it('is refused for a resource registered since', async () => {
      for (const [since, ends, registered] of [
        ['resourceWithheld', 'resource_not_approved', [{ status: 'pending' }]],
        ['resourceUnlisted', 'resource_not_listed', [{ algorithm: 'RS256' }]],
        [
          'resourcesConflicting',
          'algorithm_conflict',
          [{ algorithm: 'RS256' }, { algorithm: 'ML-DSA-65' }],
        ],
      ] as const) {
        await refused(
          `invalid_target.${ends}_after_sign_in`,
          { since },
          async (settings) => {
            const resource = registered.map(newResource);
            const audience = registered.length > 1 ? resource : null;
            const { clientId } = await newClient({ ...settings, audience });
            const at = await start(clientId, { query: { resource } });
            return signIn(at, somebody, () =>
              Promise.all(
                registered.map((how, n) =>
                  registerResource(defined(resource[n]), how)
                )
              )
            );
          },
          { events: FINISHED }
        );
      }
    });

    it('is refused for a scope or an audience of a registration, which starts unchecked', async () => {
      const flows = ['register'];
      const create = 'allowed';
      const prompt = 'create';
      await refused(
        'invalid_scope.agent_scope_mode_exceeded_after_sign_in',
        { create, refusal: 'overAgentCap' },
        async (settings) => {
          const { clientId } = await newClient({
            ...settings,
            ...AGENT,
            flows,
          });
          return register(
            await start(clientId, {
              query: { prompt, scope: 'openid agent:exec' },
            })
          );
        },
        { events: FINISHED }
      );
      await refused(
        'invalid_target.unlisted_reserved_audience_after_sign_in',
        { create, refusal: 'unlistedAudience' },
        async (settings) => {
          const { clientId } = await newClient({ ...settings, flows });
          return register(
            await start(clientId, { query: { prompt, resource: RESERVED } })
          );
        },
        { events: FINISHED }
      );
    });

    it('is refused for a consent that cannot be shown', async () => {
      await refused(
        'invalid_scope.consent_not_shown_after_sign_in',
        { refusal: 'unshowableScopes', consent: 'missing' },
        async (settings) => {
          const scopes = ['openid', UNSHOWABLE_SCOPE];
          const { clientId } = await newClient({ ...settings, scopes });
          return signIn(
            await start(clientId, { query: { scope: scopes.join(' ') } }),
            somebody
          );
        },
        {
          events: FINISHED,
          description: /^the requested scopes cannot be shown for consent$/,
        }
      );
      await refused(
        'invalid_target.consent_not_shown_after_sign_in',
        { refusal: 'unshowableResources', consent: 'missing' },
        async (settings) => {
          const audience = ['https://api.example/<notes>'];
          const { clientId } = await newClient({ ...settings, audience });
          return signIn(await start(clientId), somebody);
        },
        {
          events: FINISHED,
          description: /^the client's audience cannot be shown for consent$/,
        }
      );
    });
  });

  it('tells the client that the person cancelled, whichever page they were at', async () => {
    const ends = 'access_denied.cancelled';
    for (const [given, query, jar] of [
      [{ session: 'none' }, {}, () => new CookieJar()],
      [{ ...LIVE, consent: 'missing' }, {}, () => browserOf(somebody)],
      [{ create: 'allowed' }, { prompt: 'create' }, () => new CookieJar()],
    ] as const) {
      await walk({ given, events: ['AUTHORIZE', 'CANCEL'], ends }, async () => {
        const { clientId } = await newClient({ flows: ['register'] });
        const cancelled = await cancel(
          await start(clientId, { query, jar: jar() })
        );
        await expectError(cancelled, ends);
        return httpAnswer(cancelled);
      });
    }
  });
});
