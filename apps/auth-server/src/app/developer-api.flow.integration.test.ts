import { randomBytes, randomUUID } from 'node:crypto';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  developerPortalToken,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';

/**
 * The walks of the developer API's flows (graphs/flows/developer): `cimd-validation` (#604),
 * `client-secret-rotation` (#606), `client-sessions` (#625), `portal-search` and `token-inspection` (#607),
 * and `resource-server-registration` (#605), on the real server with Postgres and Redis. What the portal's
 * pages do before they call it is walked on the pages themselves
 * (apps/developer-portal/src/routes/_authed/developer-pages.flow.browser.test.tsx).
 */

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

// The production egress client on the fixture network: its DNS and its dialler alone are the test's.
vi.mock(
  '../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => {
    const actual = await importOriginal<Record<string, unknown>>();
    const real = actual['NODE_TRANSPORT'] as EgressTransport;
    const current = (): EgressTransport => network.current ?? real;
    return {
      ...actual,
      NODE_TRANSPORT: {
        resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
          current().resolveHost(...args),
        exchange: (...args: Parameters<EgressTransport['exchange']>) =>
          current().exchange(...args),
      },
    };
  }
);

const API = '/developer/v1-rc.1';
const AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const REDIRECT_URI = 'https://app.example.com/callback';
/** The most validations, and the most inspections, one developer makes in a window here. */
const PER_DEVELOPER = 2;

type Method = 'GET' | 'POST' | 'DELETE';
type Given = Readonly<Record<string, string | boolean>>;

// outside replay: a developer's token of each kind, a limit reached, and what another developer's data answers
describe('the developer API, on the real server', () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let net: FixtureNetwork | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let documents: FixtureServer;
  let internal: FixtureServer;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    net = await createFixtureNetwork();
    documents = await net.serve('93.184.215.14', () => undefined);
    internal = await net.serve('10.0.0.9', () => undefined);
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      CIMD_VALIDATE_RATE_LIMIT: '10000',
      CIMD_VALIDATE_USER_RATE_LIMIT: String(PER_DEVELOPER),
      TOKEN_INSPECT_RATE_LIMIT: String(PER_DEVELOPER),
      REGISTER_CLIENT_RATE_LIMIT: '10000',
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    network.current = undefined;
    await server?.close();
    await net?.close();
    await infra?.teardown();
  });

  beforeEach(async (context) => {
    if (server === undefined || net === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    network.current = net.transport;
    net.dns.clear();
    net.dns.set('client.egress.test', ['93.184.215.14']);
    net.dns.set('internal.egress.test', ['10.0.0.9']);
    documents.requests.length = 0;
    internal.requests.length = 0;
  });

  /** A verified account, with the token the developer portal holds for it. */
  async function developer() {
    const userId = await registerPasswordAccount(
      app,
      `developer-${randomUUID()}@example.test`
    );
    return { userId, token: await developerPortalToken(app, userId) };
  }
  type Developer = Awaited<ReturnType<typeof developer>>;

  /** A call to the developer API; without a token, an anonymous one. */
  const call = (
    method: Method,
    path: string,
    token: string | undefined,
    payload?: object
  ): Promise<LightMyRequestResponse> =>
    app.inject({
      method,
      url: `${API}${path}`,
      headers: token === undefined ? {} : { authorization: `Bearer ${token}` },
      ...(payload === undefined ? {} : { payload }),
    });

  async function changePolicies(change: object): Promise<void> {
    const { version } = defined(await app.policyStore.get(realmId));
    await app.policyStore.update(
      realmId,
      change as Parameters<typeof app.policyStore.update>[1],
      { expectedVersion: version }
    );
    app.realmHostCache.clear();
  }

  /** A confidential client the developer makes, which gets tokens of its own. */
  async function confidentialClient({ token }: Developer, name = 'Reports') {
    const made = await call('POST', '/clients', token, {
      client_name: name,
      redirect_uris: [REDIRECT_URI],
      scopes: ['openid'],
      grant_types: [
        'authorization_code',
        'refresh_token',
        'client_credentials',
      ],
      token_endpoint_auth_method: 'client_secret_post',
    });
    expect(made.statusCode, made.body).toBe(201);
    return made.json<{
      id: string;
      client_id: string;
      client_secret: string;
    }>();
  }

  const tokenRequest = (fields: Record<string, string>) =>
    app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams(fields).toString(),
    });

  describe('developer.cimd-validation', () => {
    const { walk } = flowWalks('developer/cimd-validation');
    const URL_OF = {
      cimd: 'https://client.egress.test/oauth/client.json',
      notCimd: 'http://client.egress.test/oauth/client.json',
      notPublic: 'https://internal.egress.test/oauth/client.json',
    };

    /** Serves the document each `given` says, and validates its URL. */
    async function validate(
      { caller, overLimit, url, realmPolicy, address, fetch, document }: Given,
      token: string | undefined
    ) {
      if (realmPolicy === 'refuses')
        await changePolicies({ registration: { cimd: { enabled: false } } });
      documents.handler = (_request, _body, response) => {
        if (fetch !== 'ok') {
          response.writeHead(fetch === 'transient' ? 503 : 404).end();
          return;
        }
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(
          JSON.stringify({
            client_id:
              document === 'valid' ? URL_OF.cimd : `${URL_OF.cimd}?other`,
            client_name: 'Notes',
            redirect_uris: ['https://client.egress.test/callback'],
            grant_types: ['authorization_code'],
            response_types: ['code'],
            token_endpoint_auth_method: 'none',
          })
        );
      };
      const asked = {
        url:
          url === 'notCimd'
            ? URL_OF.notCimd
            : address === 'notPublic'
              ? URL_OF.notPublic
              : URL_OF.cimd,
      };
      const send = () =>
        call(
          'POST',
          '/cimd/validate',
          caller === 'anonymous' ? undefined : token,
          asked
        );
      if (overLimit === true)
        for (let i = 0; i < PER_DEVELOPER; i += 1)
          expect((await send()).statusCode).toBe(200);
      const before = documents.requests.length;
      const answer = await send();
      expect(internal.requests).toEqual([]);
      return { answer, fetched: documents.requests.length > before };
    }

    it.each([
      [{}, 'accepted', undefined, true],
      [{ url: 'notCimd' }, 'refused', /^url_/, false],
      [{ realmPolicy: 'refuses' }, 'refused', /^cimd_disabled$/, false],
      [
        { address: 'notPublic' },
        'unavailable',
        /^fetch_address_not_public$/,
        false,
      ],
      [{ fetch: 'transient' }, 'unavailable', /^http_unavailable$/, true],
      [{ fetch: 'refused' }, 'refused', /^http_status$/, true],
      [{ document: 'invalid' }, 'refused', /^client_id/, true],
    ] as const)(
      'answers the findings of %j',
      async (given, verdict, code, fetches) => {
        const { token } = await developer();
        await walk(
          { given, events: ['CALL'], ends: 'showingFindings' },
          async (path) => {
            const { answer, fetched } = await validate(
              path.given as Given,
              token
            );
            expect(answer.statusCode, answer.body).toBe(200);
            expect(answer.headers['cache-control']).toBe('no-store');
            const body = answer.json<{
              verdict: string;
              findings: { code: string; severity: string }[];
            }>();
            expect(body.verdict).toBe(verdict);
            const errors = body.findings.filter(
              ({ severity }) => severity === 'error'
            );
            if (code === undefined) expect(errors).toEqual([]);
            else expect(errors[0]?.code).toMatch(code);
            expect(fetched).toBe(fetches);
          }
        );
      }
    );

    it.each([
      [{ caller: 'anonymous' }, 'unauthorized.token'],
      [{ overLimit: true }, 'too_many_requests.developer_limit'],
    ] as const)(
      'refuses %j before anything is fetched',
      async (given, ends) => {
        const { token } = await developer();
        await walk({ given, events: ['CALL'], ends }, async (path) => {
          const { answer, fetched } = await validate(
            path.given as Given,
            token
          );
          expect(fetched).toBe(false);
          return httpAnswer(answer);
        });
      }
    );
  });

  describe('developer.client-secret-rotation', () => {
    const { walk } = flowWalks('developer/client-secret-rotation');

    interface Secret {
      readonly id: string;
      readonly value: string;
    }

    /** What each event asks of a client of `owner`'s, and what the last one was answered. */
    async function rotate(
      { caller, presented }: Given,
      events: readonly string[]
    ): Promise<LightMyRequestResponse> {
      const owner = await developer();
      const client = await confidentialClient(owner);
      const secrets = `/clients/${client.id}/secrets`;
      const { token } = caller === 'owner' ? owner : await developer();
      const [made] = (await call('GET', secrets, owner.token)).json<{
        items: { id: string }[];
      }>().items;
      const slots: { first?: Secret; second?: Secret } = {
        first: { id: defined(made).id, value: client.client_secret },
      };
      /** The secrets that were retired, which a second retirement names. */
      const gone: { first?: string; second?: string } = {};

      const retire = async (slot: 'first' | 'second') => {
        const id = slots[slot]?.id ?? gone[slot] ?? randomUUID();
        const answer = await call('DELETE', `${secrets}/${id}`, token);
        if (answer.statusCode === 204) {
          gone[slot] = id;
          delete slots[slot];
        }
        return answer;
      };
      const ask: Readonly<
        Record<string, () => Promise<LightMyRequestResponse>>
      > = {
        LIST: () => call('GET', secrets, token),
        ADD: async () => {
          const answer = await call('POST', secrets, token, {});
          if (answer.statusCode === 201) {
            const added = answer.json<{ id: string; client_secret: string }>();
            slots[slots.first === undefined ? 'first' : 'second'] = {
              id: added.id,
              value: added.client_secret,
            };
          }
          return answer;
        },
        RETIRE_FIRST: () => retire('first'),
        RETIRE_SECOND: () => retire('second'),
        AUTHENTICATE: () =>
          tokenRequest({
            grant_type: 'client_credentials',
            client_id: client.client_id,
            client_secret:
              slots[presented as 'first' | 'second']?.value ??
              randomBytes(32).toString('hex'),
            scope: 'openid',
          }),
      };

      let answer: LightMyRequestResponse | undefined;
      for (const [i, event] of events.entries()) {
        answer = await defined(ask[event])();
        if (i < events.length - 1)
          expect(answer.statusCode, `${event}: ${answer.body}`).toBeLessThan(
            300
          );
      }
      // What the realm holds is what the walk says it holds.
      const held = (await call('GET', secrets, owner.token)).json<{
        items: { id: string }[];
      }>().items;
      expect(held.map(({ id }) => id).sort()).toEqual(
        Object.values(slots)
          .map(({ id }) => id)
          .sort()
      );
      return defined(answer);
    }

    it.each([
      ['LIST', 'ADD', 'AUTHENTICATE', 'RETIRE_FIRST', 'AUTHENTICATE'],
      ['ADD', 'RETIRE_FIRST', 'ADD', 'RETIRE_SECOND'],
    ])('keeps the client working through %s, %s, %s, %s', (...events) =>
      walk({ events, ends: 'clientState' }, async (path) => {
        const answer = await rotate(path.given as Given, events);
        expect(answer.statusCode, answer.body).toBeLessThan(300);
      })
    );

    it('takes the first secret of a client that holds one', () =>
      walk(
        {
          given: { presented: 'first' },
          events: ['AUTHENTICATE'],
          ends: 'clientState',
        },
        async (path) => {
          const answer = await rotate(path.given as Given, ['AUTHENTICATE']);
          expect(answer.statusCode, answer.body).toBe(200);
        }
      ));

    it.each([
      [{ caller: 'otherDeveloper' }, ['LIST'], 'not_found.client'],
      [{ caller: 'otherDeveloper' }, ['ADD'], 'not_found.client'],
      [{ caller: 'otherDeveloper' }, ['RETIRE_FIRST'], 'not_found.client'],
      [{ caller: 'otherDeveloper' }, ['RETIRE_SECOND'], 'not_found.client'],
      [{}, ['ADD', 'ADD'], 'conflict.two_secrets'],
      [{}, ['RETIRE_FIRST'], 'conflict.last_secret'],
      [{}, ['RETIRE_SECOND'], 'not_found.secret'],
      [{}, ['ADD', 'RETIRE_FIRST', 'RETIRE_FIRST'], 'not_found.secret'],
      [{}, ['ADD', 'RETIRE_FIRST', 'RETIRE_SECOND'], 'conflict.last_secret'],
      [
        { presented: 'retired' },
        ['AUTHENTICATE'],
        'invalid_client.secret_mismatch',
      ],
    ])('answers %j, %j with %s', (given, events, ends) =>
      walk({ given, events, ends }, async (path) =>
        httpAnswer(await rotate(path.given as Given, events))
      )
    );
  });

  describe('developer.client-sessions', () => {
    const { walk } = flowWalks('developer/client-sessions');

    /** A public client of `developerId`, with a user signed in to it and holding a refresh token. */
    async function clientInUse(developerId: string) {
      const client = await app.repositories.oauthClients.create({
        realmId,
        clientId: `app-${randomUUID()}`,
        clientSecretHash: 'unused-public-client',
        name: 'Reports',
        redirectUris: [REDIRECT_URI],
        grantTypes: ['authorization_code', 'refresh_token'],
        responseTypes: ['code'],
        scopes: ['openid', 'profile'],
        tokenEndpointAuthMethod: 'none',
        developerId,
        enabled: true,
      } as Parameters<typeof app.repositories.oauthClients.create>[0]);
      const { id: userId } = await app.repositories.users.create(
        { realmId },
        testPrimaryCredential()
      );
      // The refresh grant takes only a token of the issued shape: 64 hex digits.
      const refreshToken = randomBytes(32).toString('hex');
      const { familyId } = await app.repositories.refreshTokens.create({
        userId,
        oauthClientId: client.id,
        tokenHash: app.jwtUtils.hashRefreshToken(refreshToken),
        scopes: ['openid', 'profile'],
        familyCreatedAt: Date.now(),
        familySessionExpiresAt: null,
        consentBasis: 'user' as const,
        authTime: null,
        amr: null,
        upstream: null,
        expiresAt: Date.now() + 3_600_000,
      } as Parameters<typeof app.repositories.refreshTokens.create>[0]);
      const { id: sessionId } = await app.repositories.sessions.create({
        realmId,
        userId,
        authTime: Date.now() - 1_000,
        amr: ['pwd'],
        expiresAt: Date.now() + 3_600_000,
      });
      await app.db.transaction((tx) =>
        app.repositories.sessions.recordClient(
          realmId,
          sessionId,
          client.id,
          tx
        )
      );
      return {
        id: client.id,
        clientId: client.clientId,
        familyId,
        sessionId,
        refreshToken,
      };
    }

    /** Asks for what each confirmed event asks, in order, and answers the last. */
    async function act(
      { caller, typed }: Given,
      events: readonly string[]
    ): Promise<LightMyRequestResponse> {
      const owner = await developer();
      const client = await clientInUse(owner.userId);
      const { token } = caller === 'owner' ? owner : await developer();
      const base = `/clients/${client.id}`;
      let refreshToken = client.refreshToken;
      let asked = '';
      let answer: LightMyRequestResponse | undefined;
      for (const [i, event] of events.entries()) {
        if (event === 'LIST') {
          answer = await call('GET', `${base}/refresh-families`, token);
          const sessions = await call('GET', `${base}/sessions`, token);
          expect(sessions.statusCode).toBe(answer.statusCode);
          for (const list of [answer, sessions])
            expect(list.body).not.toContain(client.refreshToken);
        } else if (event === 'REFRESH') {
          answer = await tokenRequest({
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
            client_id: client.clientId,
          });
          refreshToken =
            answer.json<{ refresh_token?: string }>().refresh_token ??
            refreshToken;
        } else if (event === 'CONFIRM') {
          answer =
            asked === 'REVOKE_FAMILY'
              ? await call(
                  'DELETE',
                  `${base}/refresh-families/${client.familyId}`,
                  token
                )
              : asked === 'END_SESSION'
                ? await call(
                    'DELETE',
                    `${base}/sessions/${client.sessionId}`,
                    token
                  )
                : await call('POST', `${base}/sessions/revoke-all`, token, {
                    confirm: typed === 'clientId' ? client.clientId : 'Reports',
                  });
        } else {
          // The page's dialog, which asks nothing of the server.
          asked = event;
          continue;
        }
        if (i < events.length - 1)
          expect(answer.statusCode, `${event}: ${answer.body}`).toBeLessThan(
            300
          );
      }
      return defined(answer);
    }

    it.each([
      [['LIST', 'REFRESH', 'REVOKE_FAMILY', 'CONFIRM']],
      [['END_SESSION', 'CONFIRM', 'LIST']],
      [['REVOKE_ALL', 'CONFIRM']],
    ])('lets the client’s developer do %j', (events) =>
      walk({ events, ends: 'clientPage' }, async (path) => {
        const answer = await act(path.given as Given, events);
        expect(answer.statusCode, answer.body).toBeLessThan(300);
      })
    );

    it.each([
      [{ caller: 'otherDeveloper' }, ['LIST'], 'not_found.client'],
      [
        { caller: 'otherDeveloper' },
        ['REVOKE_FAMILY', 'CONFIRM'],
        'not_found.client',
      ],
      [
        { caller: 'otherDeveloper' },
        ['END_SESSION', 'CONFIRM'],
        'not_found.client',
      ],
      [
        { caller: 'otherDeveloper' },
        ['REVOKE_ALL', 'CONFIRM'],
        'not_found.client',
      ],
      [
        {},
        ['REVOKE_FAMILY', 'CONFIRM', 'REVOKE_FAMILY', 'CONFIRM'],
        'not_found.family',
      ],
      [
        {},
        ['END_SESSION', 'CONFIRM', 'END_SESSION', 'CONFIRM'],
        'not_found.session',
      ],
      [
        { typed: 'other' },
        ['REVOKE_ALL', 'CONFIRM'],
        'bad_request.confirmation',
      ],
      [
        {},
        ['REVOKE_FAMILY', 'CONFIRM', 'REFRESH'],
        'invalid_grant.family_revoked',
      ],
    ])('answers %j, %j with %s', (given, events, ends) =>
      walk({ given, events, ends }, async (path) =>
        httpAnswer(await act(path.given as Given, events))
      )
    );
  });

  describe('developer.portal-search', () => {
    const { walk } = flowWalks('developer/portal-search');

    async function search({ caller, query, match }: Given) {
      const mine = await developer();
      if (match !== 'none')
        await confidentialClient(
          match === 'own' ? mine : await developer(),
          'Orbit dashboard'
        );
      const q =
        query === 'plain'
          ? 'orbit'
          : query === 'token'
            ? mine.token
            : 'o'.repeat(257);
      return call(
        'GET',
        `/search?q=${encodeURIComponent(q)}`,
        caller === 'anonymous' ? undefined : mine.token
      );
    }

    it.each([
      ['own', 'showingGroups', 1],
      ['foreign', 'showingNothing', 0],
      ['none', 'showingNothing', 0],
    ])('lists what is the developer’s own: %s', (match, ends, found) =>
      walk({ given: { match }, events: ['CALL'], ends }, async (path) => {
        const answer = await search(path.given as Given);
        expect(answer.statusCode, answer.body).toBe(200);
        expect(answer.json()).toMatchObject({ sessions: [], tokens: [] });
        expect(answer.json<{ clients: unknown[] }>().clients).toHaveLength(
          found
        );
      })
    );

    it.each([
      [{ caller: 'anonymous' }, 'unauthorized.token'],
      [{ query: 'token' }, 'validation_error.query'],
      [{ query: 'unusable' }, 'validation_error.query'],
    ])('refuses %j', (given, ends) =>
      walk({ given, events: ['CALL'], ends }, async (path) =>
        httpAnswer(await search(path.given as Given))
      )
    );
  });

  describe('developer.token-inspection', () => {
    const { walk } = flowWalks('developer/token-inspection');

    async function inspect({ caller, body, overLimit, issued }: Given) {
      const mine = await developer();
      const client = await confidentialClient(
        issued === 'toAnotherDevelopersClient' ? await developer() : mine
      );
      // Another realm's keys sign the token this realm did not issue.
      let issuer = realmId;
      if (issued === 'notByTheRealm') {
        const name = `tenant-${randomUUID().slice(0, 8)}`;
        const host = `${name}.example.com`;
        const { realm } = await app.repositories.realms.createWithPrimaryHost(
          { name, issuer: `https://${host}`, enabled: true },
          host
        );
        await provisionRealmKeys(app, name);
        issuer = realm.id;
      }
      // Imported after the boot, so it reads the configuration the server has.
      const { issueAccessToken } = await import('./helpers/hybrid-token');
      const pasted = await issueAccessToken(
        app,
        { id: issuer },
        {
          sub: randomUUID(),
          clientId: client.client_id,
          aud: 'https://api.example.com',
          scope: 'openid',
        }
      );
      const send = () =>
        call(
          'POST',
          '/tokens/inspect',
          caller === 'anonymous' ? undefined : mine.token,
          { token: body === 'valid' ? pasted : '' }
        );
      if (overLimit === true)
        for (let i = 0; i < PER_DEVELOPER; i += 1)
          expect((await send()).statusCode).toBe(200);
      const answer = await send();
      expect(answer.body).not.toContain(pasted);
      return { answer, client };
    }

    it('reads a token of the developer’s own client', () =>
      walk({ events: ['CALL'], ends: 'showingInspection' }, async (path) => {
        const { answer, client } = await inspect(path.given as Given);
        expect(answer.statusCode, answer.body).toBe(200);
        expect(answer.json()).toMatchObject({
          issuedByRealm: true,
          client_id: client.client_id,
        });
      }));

    it.each([
      [{ caller: 'anonymous' }, 'unauthorized.token'],
      [{ body: 'invalid' }, 'validation_error.body'],
      [{ overLimit: true }, 'too_many_requests.developer_limit'],
      [{ issued: 'notByTheRealm' }, 'not_found.not_a_realm_token'],
      [
        { issued: 'toAnotherDevelopersClient' },
        'not_found.other_developers_client',
      ],
    ])('refuses %j', (given, ends) =>
      walk({ given, events: ['CALL'], ends }, async (path) => {
        const { answer } = await inspect(path.given as Given);
        return httpAnswer(answer);
      })
    );
  });

  describe('developer.resource-server-registration', () => {
    const { walk } = flowWalks('developer/resource-server-registration');
    const RESOURCE = {
      https: 'https://notes.example.com/mcp',
      loopbackHttp: 'http://127.0.0.1:8080/mcp',
      otherHttp: 'http://notes.example.com/mcp',
      fragment: 'https://notes.example.com/mcp#tools',
      trailingSlash: 'https://notes.example.com/mcp/',
    };

    async function register(given: Given) {
      const owner = await developer();
      const resource = RESOURCE[given['indicator'] as keyof typeof RESOURCE];
      const scope = { scope: 'notes:read', text: { en: 'Read your notes' } };
      const registered = (url: string, ownerUserId: string) =>
        app.repositories.protectedResources.create(realmId, url, {
          scopes: [],
          anyClient: true,
          clientIds: [],
          accessTokenSigningAlg: null,
          name: 'Notes',
          status: 'approved',
          ownerUserId,
        });
      /** A client no developer owns, as an operator makes one. */
      const operatorClient = (columns: {
        audience?: string[];
        scopes?: string[];
      }) =>
        app.repositories.oauthClients.create({
          realmId,
          clientId: `operator-${randomUUID()}`,
          clientSecretHash: 'unused-public-client',
          tokenEndpointAuthMethod: 'none',
          name: 'Reports',
          redirectUris: [REDIRECT_URI],
          enabled: true,
          ...columns,
        });

      if (given['approvalRequired'] === false)
        await changePolicies({ resourceServers: { approvalRequired: false } });
      if (given['atLimit'] === true)
        for (let i = 0; i < 20; i += 1)
          await registered(`https://${i}.example.com/mcp`, owner.userId);
      if (given['taken'] === true)
        await registered(resource, (await developer()).userId);
      if (given['inUse'] === true)
        await operatorClient({ audience: [resource] });
      if (given['scopeTaken'] === true)
        await operatorClient({ scopes: [scope.scope] });

      const token =
        given['caller'] === 'developer'
          ? owner.token
          : given['caller'] === 'anonymous'
            ? undefined
            : await signTestAccessToken(
                app,
                { id: realmId },
                {
                  sub: 'notes-agent',
                  clientId: 'notes-agent',
                  aud: AUDIENCE,
                  scope: 'qauth:developer:read qauth:developer:write',
                }
              );
      const scopes =
        given['body'] === 'invalid'
          ? [{ ...scope, scope: 'offline_access' }]
          : given['showable'] === false
            ? Array.from({ length: 30 }, (_, i) => ({
                ...scope,
                scope: `notes:${i}`,
              }))
            : [scope];
      const answer = await call('POST', '/resource-servers', token, {
        resource,
        name: 'Notes MCP server',
        scopes,
      });
      const mine = await call('GET', '/resource-servers', owner.token);
      const listed = mine
        .json<{ items: { resource: string }[] }>()
        .items.some((item) => item.resource === resource);
      expect(listed).toBe(answer.statusCode === 201);
      return httpAnswer(answer);
    }

    it.each([
      [{}, 'created.pending'],
      [{ approvalRequired: false }, 'created.approved'],
    ])('registers %j', (given, ends) =>
      walk({ given, events: ['CALL'], ends }, (path) =>
        register(path.given as Given)
      )
    );

    it.each([
      [{ caller: 'anonymous' }, 'unauthorized.token'],
      [{ caller: 'notAPerson' }, 'invalid_token.not_a_person'],
      [{ body: 'invalid' }, 'validation_error.body'],
      [{ indicator: 'loopbackHttp' }, 'unprocessable_content.resource'],
      [{ indicator: 'otherHttp' }, 'unprocessable_content.resource'],
      [{ indicator: 'fragment' }, 'unprocessable_content.resource'],
      [{ indicator: 'trailingSlash' }, 'unprocessable_content.resource'],
      [{ showable: false }, 'unprocessable_content.not_showable'],
      [{ atLimit: true }, 'forbidden.limit'],
      [{ taken: true }, 'already_exists.resource'],
      [{ inUse: true }, 'already_exists.resource'],
      [{ scopeTaken: true }, 'unprocessable_content.scope'],
    ])('refuses %j', (given, ends) =>
      walk({ given, events: ['CALL'], ends }, (path) =>
        register(path.given as Given)
      )
    );
  });
});
