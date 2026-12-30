import { randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import type * as PasswordPlugin from '@qauth-labs/fastify-plugin-password';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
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

import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../testing/admin-dpop';
import {
  type ClientAssertionClaims,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import { before, failOnce, keyHolds } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { REDIS_KEYS } from './constants';
import { authSessionHandleHash } from './helpers/auth-session';
import { clientAddressKey } from './helpers/client-address';
import { createServerDigests } from './helpers/password-attempts';

/**
 * The walks of `core.authorization-challenge` (graphs/flows/core/authorization-challenge, #565) on the
 * real server, with Postgres and Redis: every answer of `/oauth/authorize-challenge`, a native app's
 * backend calling it. Many refusals have one body on purpose, so each walk also compares the reason the
 * server audited. A store that fails, a transaction that ends while a round runs and a budget that is
 * spent are brought about where they would happen.
 */

const { id: flowId, walk } = flowWalks('core/authorization-challenge');

const ROUTE = '/oauth/authorize-challenge';
const REDIRECT_URI = 'https://notes.example.com/callback';
const PASSWORD = stepUrn('password');
const PASSWORD_RESET = stepUrn('password_reset');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
const LISTING = [PASSWORD, EMAIL_CODE, PASSWORD_RESET, NEW_PASSWORD];
const WRONG_PASSWORD = 'Not-The-Password-1!';
const CHOSEN_PASSWORD = 'Quiet-Lantern-Orbit-Meadow-73';
const ROUND_LIMITS = 'round-limits:';
const TRANSACTION = 'auth-session-transaction:';
const AUDITED = 'urn:qauth:event:authorize_challenge.';

/** What a round of a sign-in that gives a code goes through. */
const ROUND_ZERO: readonly WalkEvent[] = ['CHALLENGE', 'DONE'];
const LATER_ROUND: readonly WalkEvent[] = ['CHALLENGE', 'DONE', 'DONE'];

/** The audited reason of an end that is not named after it. `null`: the server records no refusal. */
const REASONS: Readonly<Record<string, string | null>> = {
  'invalid_client.authentication_failed': 'client_authentication_failed',
  'temporarily_unavailable.authentication_shed': 'client_authentication_failed',
  'invalid_dpop_proof.proof_required': 'dpop_missing_proof',
  'invalid_dpop_proof.proof_refused': 'dpop_proof_refused',
  'invalid_dpop_proof.session_key_mismatch': 'dpop_key_mismatch',
  'invalid_dpop_proof.session_proof_missing': 'dpop_missing_proof',
  use_dpop_nonce: 'dpop_nonce_required',
  'temporarily_unavailable.proof_unchecked': 'sign_in_unavailable',
  'temporarily_unavailable.session_store': 'session_store_unavailable',
  'temporarily_unavailable.throttled': null,
  'temporarily_unavailable.throttled_continuing': null,
  'invalid_session.ended_in_flight': 'ended',
  'invalid_session.sign_in_overtaken': 'ended',
  'invalid_request.pkce': 'pkce_missing',
  'invalid_request.redirect_uri': 'redirect_uri_not_registered',
  'invalid_request.login_hint': 'login_hint_invalid',
  'invalid_request.prompt': 'prompt_unsupported',
  unsupported_response_type: 'unsupported_response_type',
  unmet_authentication_requirements: 'acr_values',
  login_required: 'prompt_none',
  'invalid_target.resource': 'resource_outside_client_audience',
  'unauthorized_client.sign_in_not_allowed': 'flow_not_allowed',
  'unauthorized_client.transaction_flow_not_allowed': 'flow_not_allowed',
  'server_error.mint': null,
  code_issued: null,
  'insufficient_authorization.next_step': null,
  'insufficient_authorization.answer_rejected': null,
};

type Given = Readonly<Record<string, string>>;
type NewClient = Parameters<
  FastifyInstance['repositories']['oauthClients']['create']
>[0];
type Fields = Readonly<Record<string, string | undefined>>;

interface ClientSettings extends Partial<NewClient> {
  /** The operator's flag; `null` for a client no operator flagged. */
  readonly profile?: 'native_backend' | 'web_redirect' | null;
  readonly flows?: readonly string[];
}

interface Client {
  readonly rowId: string;
  readonly clientId: string;
}

interface Person {
  readonly email: string;
  readonly userId: string;
}

interface Sent {
  readonly headers?: Readonly<Record<string, string>>;
  readonly claims?: ClientAssertionClaims;
  /** The end user's address. Each client has its own, so no walk meets another's limits. */
  readonly endUserIp?: string;
  readonly proof?: {
    readonly key: DpopTestKey;
    readonly nonce?: string;
    readonly method?: string;
  };
  readonly at?: FastifyInstance;
}

// outside replay: a replay sends requests from outside, and cannot sign a new client assertion for each
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  /** The same deployment with DPoP off, as after an operator switched it off. */
  let withoutDpop: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let issuer: string;
  let key: ClientAssertionKey;
  let addresses = 0;
  /** What the hasher of this server throws when its queue is full. */
  let queueFull: Error;
  /** The codes mailed, by address. */
  const codes = new Map<string, string>();

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    key = await clientAssertionKey('native-key');
    infra = await startE2eInfrastructure();
    const environment = {
      ...baseEnvironment(infra, await generateJwtPem()),
      FIRST_PARTY_LOGIN_ENABLED: 'true',
      REGISTRATION_RATE_LIMIT: '1000',
      TOKEN_RATE_LIMIT: '1000',
      TOKEN_RATE_LIMIT_LENIENT: '1000',
      CONFIG_DIGEST_ROLLOUT: 'true',
    };
    server = await bootAuthServer({ ...environment, DPOP_ENABLED: 'true' });
    // Loaded once the server is: every boot loads the packages again, and an error is known by its class.
    const { Argon2QueueFullError } = await vi.importActual<
      typeof PasswordPlugin
    >('@qauth-labs/fastify-plugin-password');
    queueFull = new Argon2QueueFullError(1, 1);
    withoutDpop = await bootAuthServer({
      ...environment,
      DPOP_ENABLED: 'false',
    });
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
    const realm = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    );
    realmId = realm.id;
    issuer = defined(realm.issuer ?? undefined);
  }, 240_000);

  afterAll(async () => {
    await withoutDpop?.close();
    await server?.close();
    await infra?.teardown();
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

  async function setPolicies(patch: Record<string, unknown>): Promise<void> {
    const { version } = defined(await app.policyStore.get(realmId));
    await app.policyStore.update(realmId, patch, { expectedVersion: version });
    app.realmHostCache.clear();
  }

  const setFlows = (client: Client, flows: readonly string[]) =>
    sql(
      `UPDATE oauth_clients
          SET first_party_policy = jsonb_set(first_party_policy, '{flows}', $2::jsonb) WHERE id = $1`,
      [client.rowId, JSON.stringify(flows)]
    );

  /** A native app's backend, flagged by an operator, whose tokens are not DPoP-bound unless a walk says so. */
  async function newClient({
    profile = 'native_backend',
    flows = ['login', 'register', 'reset'],
    ...over
  }: ClientSettings = {}): Promise<Client> {
    const { id, clientId } = await app.repositories.oauthClients.create({
      realmId,
      clientId: `challenge-walk-${randomUUID()}`,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
      name: 'Challenge walks app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email', 'write:notes'],
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
      dpopBoundAccessTokens: false,
      ...over,
    });
    if (profile !== null) {
      await sql(
        `UPDATE oauth_clients SET first_party_profile = $2, first_party_reason = 'Our own app.',
                first_party_policy = $3::jsonb WHERE id = $1`,
        [
          id,
          profile,
          profile === 'web_redirect'
            ? null
            : JSON.stringify({
                flows,
                email_code_after_password: false,
                pkce_required: true,
              }),
        ]
      );
    }
    return { rowId: id, clientId };
  }

  async function newPerson(): Promise<Person> {
    const email = `walk-${randomUUID()}@example.test`;
    return { email, userId: await registerPasswordAccount(app, email) };
  }

  /** An account that has to set a new password once it proved the one it has. */
  async function newPersonWithTwoSteps(): Promise<Person> {
    const person = await newPerson();
    await app.repositories.userRequiredActions.add({
      realmId,
      userId: person.userId,
      action: 'update_password',
      source: 'admin',
    });
    return person;
  }

  async function mailedCode(email: string): Promise<string> {
    await vi.waitFor(() => expect(codes.has(email)).toBe(true), {
      timeout: 5_000,
      interval: 20,
    });
    const code = defined(codes.get(email));
    codes.delete(email);
    return code;
  }

  /** An address no walk used before. */
  const newAddress = () => `198.51.100.${(addresses += 1)}`;

  // --- The backend ---------------------------------------------------------------------------------

  const encode = (fields: Fields) =>
    new URLSearchParams(
      Object.entries(fields).filter(
        (entry): entry is [string, string] => entry[1] !== undefined
      )
    ).toString();

  const post = (
    payload: string,
    headers: Readonly<Record<string, string>> = {},
    at: FastifyInstance = app
  ) =>
    at.inject({
      method: 'POST',
      url: ROUTE,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
      },
      payload,
    });

  /** One request of the client's backend, with a new assertion. A field that is `undefined` is left out. */
  async function challenge(
    client: Client,
    fields: Fields,
    { headers, claims, endUserIp = newAddress(), proof, at }: Sent = {}
  ): Promise<LightMyRequestResponse> {
    const assertion = await clientAssertionFields(
      key,
      client.clientId,
      issuer,
      {
        extra: { qauth_end_user_ip: endUserIp },
        ...claims,
      }
    );
    const dpop: Record<string, string> =
      proof === undefined
        ? {}
        : {
            dpop: await dpopProof(proof.key, {
              method: proof.method ?? 'POST',
              url: `${issuer}${ROUTE}`,
              claims: { nonce: proof.nonce },
            }),
          };
    return post(
      encode({ ...assertion, ...fields }),
      { ...dpop, ...headers },
      at
    );
  }

  /** Round 0: an authorization request every check passes, with `extra`. */
  const start = (client: Client, extra: Fields = {}, sent?: Sent) =>
    challenge(
      client,
      {
        response_type: 'code',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        scope: 'openid email',
        interaction_types_supported: LISTING.join(','),
        ...extra,
      },
      sent
    );

  const eager = (email: string, password = E2E_PASSWORD) => ({
    login_hint: email,
    qauth_interaction_type: PASSWORD,
    password,
  });

  /** The handle an answer goes on with. */
  function handleOf(response: LightMyRequestResponse, status = 403): string {
    expect(response.statusCode, response.body).toBe(status);
    const { auth_session: handle } = response.json<{ auth_session?: string }>();
    expect(handle).toMatch(/^[\w-]{43}$/);
    return defined(handle);
  }

  /** A later round, which answers `step` on the transaction of `handle`. */
  const answer = (
    client: Client,
    handle: string,
    step: string | undefined,
    fields: Fields = {},
    sent?: Sent
  ) =>
    challenge(
      client,
      { auth_session: handle, qauth_interaction_type: step, ...fields },
      sent
    );

  /** A transaction that waits for the person's password. */
  async function firstHandle(
    client: Client,
    email: string,
    sent?: Sent
  ): Promise<string> {
    return handleOf(await start(client, { login_hint: email }, sent));
  }

  // --- The stores ----------------------------------------------------------------------------------

  const stateKey = (handle: string) =>
    REDIS_KEYS.AUTH_SESSION(realmId, authSessionHandleHash(handle));

  async function changeState(
    handle: string,
    change: Record<string, unknown>
  ): Promise<void> {
    const state = JSON.parse(
      defined((await app.redis.get(stateKey(handle))) ?? undefined)
    ) as object;
    await app.redis.set(
      stateKey(handle),
      JSON.stringify({ ...state, ...change }),
      'KEEPTTL'
    );
  }

  /** The transaction of `handle` ends, such as by a replay, once the next round has taken the handle. */
  async function endsInFlight(handle: string): Promise<void> {
    const { transactionId } = JSON.parse(
      defined((await app.redis.get(stateKey(handle))) ?? undefined)
    ) as {
      transactionId: string;
    };
    before(
      app.redis,
      'evalsha',
      () =>
        app.redis.del(
          REDIS_KEYS.AUTH_SESSION_TRANSACTION(realmId, transactionId)
        ),
      async () => (await app.redis.exists(stateKey(handle))) === 0
    );
  }

  /** Blocks an address for ten minutes, as the round limits' hard limit does. */
  async function block(ip: string): Promise<void> {
    const digest = await createServerDigests(app).ipDigest({
      realmId,
      identifier: clientAddressKey({ ip } as Parameters<
        typeof clientAddressKey
      >[0]),
    });
    const ttl = 10 * 60_000;
    const until = String(Date.now() + ttl);
    await app.redis.set(
      `${ROUND_LIMITS}{${realmId}}:ip:${digest}:block`,
      until,
      'PX',
      ttl
    );
  }

  const roundLimits = {
    when: (...args: unknown[]) =>
      args.some((one) => String(one).startsWith(ROUND_LIMITS)),
  };

  // --- What is answered ----------------------------------------------------------------------------

  async function lastAudited(): Promise<{
    seq: number;
    reason: string | null;
  }> {
    const { rows } = await sql(
      `SELECT seq, data->>'reason' AS reason FROM events
        WHERE type LIKE $1 AND data->>'reason' IS NOT NULL ORDER BY seq DESC LIMIT 1`,
      [`${AUDITED}%`]
    );
    const [row] = rows as { seq: string; reason: string }[];
    return row === undefined
      ? { seq: 0, reason: null }
      : { ...row, seq: Number(row.seq) };
  }

  /** Walks to `ends`, which has to be answered and audited for the reason it is named after. */
  async function answers(
    given: Given,
    ends: string,
    run: () => Promise<LightMyRequestResponse>,
    events: readonly WalkEvent[] = ['CHALLENGE'],
    reason: string | null = REASONS[ends] === undefined
      ? ends.slice(ends.indexOf('.') + 1)
      : REASONS[ends]
  ): Promise<void> {
    await walk({ given, events, ends }, async () => {
      const response = await run();
      const [error] = ends.split('.');
      const body = response.json<Record<string, unknown>>();
      const audited = await lastAudited();
      expect(body['error'], `${ends}: ${response.body} ${audited.reason}`).toBe(
        error === 'code_issued' ? undefined : error
      );
      expect(response.headers['set-cookie']).toBeUndefined();
      expect(audited.reason, ends).toBe(reason ?? audited.reason);
      return httpAnswer(response);
    });
  }

  /** A walk of a refusal has to have been audited by it, not by the one before. */
  async function audits<T>(run: () => Promise<T>): Promise<T> {
    const { seq } = await lastAudited();
    const result = await run();
    expect(
      (await lastAudited()).seq,
      JSON.stringify((result as { body?: unknown }).body)
    ).toBeGreaterThan(seq);
    return result;
  }

  const later: Given = { round: 'later' };

  describe('a request the endpoint does not read', () => {
    it('is refused at the edge', async () => {
      const client = await newClient();
      const refuses = (
        edge: string,
        name: string,
        run: () => Promise<LightMyRequestResponse>
      ) => answers({ edge }, `invalid_request.${name}`, () => audits(run));

      await refuses('browser', 'browser_origin', () =>
        start(client, {}, { headers: { origin: 'https://notes.example.com' } })
      );
      await refuses('unbindable', 'unsupported_header', () =>
        start(
          client,
          {},
          { headers: { 'oauth-client-attestation': 'e30.e30.c2ln' } }
        )
      );
      await refuses('unbindable', 'unsupported_header', async () =>
        start(
          client,
          {},
          { proof: { key: await dpopTestKey() }, at: defined(withoutDpop).app }
        )
      );
      await refuses('notForm', 'unsupported_media_type', () =>
        post('{}', { 'content-type': 'application/json' })
      );
      await refuses('repeated', 'repeated_parameter', () =>
        post('scope=openid&scope=email')
      );
      await refuses('tooLarge', 'body_too_large', () =>
        post(`state=${'a'.repeat(16 * 1024)}`)
      );
      await refuses('unreadable', 'malformed_body', () =>
        post('scope=openid', { 'content-length': '5' })
      );
      await refuses('refused', 'invalid_parameter', () =>
        start(client, { prompt: 'x'.repeat(257) })
      );
    });
  });

  describe('a client that may not sign a person in', () => {
    it('is refused, whoever it is', async () => {
      for (const [client, ends, settings] of [
        ['notFirstParty', 'not_first_party', { profile: null }],
        [
          'webRedirect',
          'profile_not_native_backend',
          { profile: 'web_redirect' },
        ],
        ['noCodeResponse', 'code_response_type_missing', { responseTypes: [] }],
      ] satisfies [string, string, ClientSettings][]) {
        await answers({ client }, `unauthorized_client.${ends}`, () =>
          audits(async () => start(await newClient(settings)))
        );
      }
      await answers({ client: 'cimd' }, 'unauthorized_client.cimd_client', () =>
        audits(() =>
          post(encode({ client_id: 'https://notes.example.com/client.json' }))
        )
      );
      await answers(
        { client: 'unauthenticated' },
        'invalid_client.authentication_failed',
        () =>
          audits(async () =>
            start(await newClient(), {}, { claims: { lifetimeSeconds: 61 } })
          )
      );
      await answers(
        { client: 'unauthenticated' },
        'invalid_client.authentication_failed',
        () => audits(async () => start(await newClient({ enabled: false })))
      );
      await answers(
        { flowListed: 'no' },
        'unauthorized_client.flow_not_allowed',
        () =>
          audits(async () =>
            start(await newClient({ flows: ['login'] }), { prompt: 'create' })
          )
      );
    });

    it('is told to come back when too many secrets wait to be checked', async () => {
      const { clientId } = await newClient({
        profile: null,
        tokenEndpointAuthMethod: 'client_secret_post',
        clientSecretHash: await app.passwordHasher.hashPassword(
          'a-secret-of-sufficient-length'
        ),
      });
      await answers(
        { client: 'shed' },
        'temporarily_unavailable.authentication_shed',
        () =>
          audits(async () => {
            vi.spyOn(
              app.passwordHasher,
              'verifyPassword'
            ).mockRejectedValueOnce(queueFull);
            return post(
              encode({ client_id: clientId, client_secret: 'whatever-it-is' })
            );
          })
      );
    });

    it('has to name the address of its user, and nothing the endpoint does not honour', async () => {
      const client = await newClient();
      for (const [address, ends, extra] of [
        ['missing', 'end_user_ip_missing', {}],
        [
          'malformed',
          'end_user_ip_malformed',
          { qauth_end_user_ip: 'somewhere' },
        ],
        [
          'notPublic',
          'end_user_ip_not_public',
          { qauth_end_user_ip: '10.0.0.7' },
        ],
      ] as const) {
        await answers({ address }, `invalid_request.${ends}`, () =>
          audits(() => start(client, {}, { claims: { extra } }))
        );
      }
      await answers(
        { parameters: 'unsupported' },
        'invalid_request.unsupported_parameter',
        () => audits(() => start(client, { dpop_jkt: 'a'.repeat(43) }))
      );
    });
  });

  describe('the DPoP proof of a round', () => {
    async function nonceFor(
      client: Client,
      dpopKey: DpopTestKey
    ): Promise<string> {
      const asked = await start(client, {}, { proof: { key: dpopKey } });
      return String(defined(asked.headers['dpop-nonce']));
    }

    it('is refused at round 0', async () => {
      const bound = await newClient({ dpopBoundAccessTokens: true });
      const dpopKey = await dpopTestKey();
      const nonce = await nonceFor(bound, dpopKey);

      await answers(
        { proof: 'missing' },
        'invalid_dpop_proof.proof_required',
        () => audits(() => start(bound))
      );
      await answers(
        { proof: 'refused' },
        'invalid_dpop_proof.proof_refused',
        () =>
          audits(() =>
            start(bound, {}, { proof: { key: dpopKey, nonce, method: 'GET' } })
          )
      );
      await answers({ proof: 'noNonce' }, 'use_dpop_nonce', () =>
        audits(() => start(bound, {}, { proof: { key: dpopKey } }))
      );
      await answers(
        { proof: 'uncheckable' },
        'temporarily_unavailable.proof_unchecked',
        () =>
          audits(async () => {
            const fault = failOnce(app.redis, 'set', {
              when: keyHolds('dpop-jti:'),
            });
            const response = await start(
              bound,
              {},
              { proof: { key: dpopKey, nonce } }
            );
            expect(fault.failed()).toBe(true);
            return response;
          })
      );
    });

    it('has to be of the key round 0 proved', async () => {
      const { email } = await newPerson();
      const [first, second] = await Promise.all([dpopTestKey(), dpopTestKey()]);
      const boundTransaction = async () => {
        const client = await newClient({ dpopBoundAccessTokens: true });
        const nonce = await nonceFor(client, first);
        const handle = await firstHandle(client, email, {
          proof: { key: first, nonce },
        });
        return { client, nonce, handle };
      };
      const password = { password: E2E_PASSWORD };
      const refuses = (
        handle: string,
        ends: string,
        run: () => Promise<LightMyRequestResponse>
      ) =>
        answers({ ...later, handle }, ends, () => audits(run), [
          'CHALLENGE',
          'DONE',
        ]);

      await refuses(
        'otherKey',
        'invalid_dpop_proof.session_key_mismatch',
        async () => {
          const { client, nonce, handle } = await boundTransaction();
          return answer(client, handle, PASSWORD, password, {
            proof: { key: second, nonce },
          });
        }
      );
      await refuses(
        'boundWithoutProof',
        'invalid_dpop_proof.session_proof_missing',
        async () => {
          const { client, handle } = await boundTransaction();
          await sql(
            'UPDATE oauth_clients SET dpop_bound_access_tokens = false WHERE id = $1',
            [client.rowId]
          );
          return answer(client, handle, PASSWORD, password);
        }
      );
      await refuses('bindingOff', 'invalid_session.dpop_disabled', async () => {
        const { client, handle } = await boundTransaction();
        return answer(client, handle, PASSWORD, password, {
          at: defined(withoutDpop).app,
        });
      });
      await refuses('notBound', 'invalid_session.dpop_not_bound', async () => {
        const client = await newClient();
        const handle = await firstHandle(client, email);
        const nonce = await nonceFor(client, first);
        return answer(client, handle, PASSWORD, password, {
          proof: { key: first, nonce },
        });
      });
    });
  });

  describe('the request of round 0', () => {
    it('is refused for what it asks', async () => {
      const [withheld, unlisted] = [randomUUID(), randomUUID()].map(
        (name) => `https://${name}.example.com/mcp`
      ) as [string, string];
      for (const [resource, over] of [
        [withheld, { status: 'pending' }],
        [unlisted, { accessTokenSigningAlg: 'RS256' }],
      ] as const) {
        await app.repositories.protectedResources.create(realmId, resource, {
          scopes: [],
          anyClient: true,
          clientIds: [],
          accessTokenSigningAlg: null,
          ...over,
        });
      }
      const client = await newClient();
      const none = {
        code_challenge: undefined,
        code_challenge_method: undefined,
      };
      for (const [request, ends, extra] of [
        [
          'responseType',
          'unsupported_response_type',
          { response_type: 'token' },
        ],
        ['pkce', 'invalid_request.pkce', none],
        [
          'redirectUri',
          'invalid_request.redirect_uri',
          { redirect_uri: 'https://x.example/cb' },
        ],
        ['loginHint', 'invalid_request.login_hint', { login_hint: 'nobody' }],
        [
          'acrValues',
          'unmet_authentication_requirements',
          { acr_values: 'urn:example:loa:2' },
        ],
        ['promptInvalid', 'invalid_request.prompt', { prompt: 'sometimes' }],
        ['promptNone', 'login_required', { prompt: 'none' }],
        [
          'createWithoutOpenid',
          'invalid_request.create_without_openid',
          { prompt: 'create', scope: 'email' },
        ],
        [
          'agentScope',
          'invalid_scope.agent_scope_mode_exceeded',
          { scope: 'agent:readonly' },
        ],
        [
          'resourceNotApproved',
          'invalid_target.resource_not_approved',
          { resource: withheld },
        ],
        ['resource', 'invalid_target.resource', { resource: unlisted }],
        [
          'promptConsent',
          'redirect_to_web.prompt_consent',
          { prompt: 'consent' },
        ],
        [
          'notAdministrative',
          'redirect_to_web.consent_required',
          { scope: 'openid write:notes' },
        ],
        [
          'freshFlow',
          'redirect_to_web.fresh_sign_in',
          { prompt: 'create', max_age: '0' },
        ],
        [
          'noListing',
          'redirect_to_web.no_interaction_types',
          { interaction_types_supported: undefined },
        ],
      ] as const) {
        await answers(
          { request },
          ends,
          () => audits(() => start(client, extra)),
          ROUND_ZERO
        );
      }
    });

    it('waits for the limits, and is refused while they cannot be read', async () => {
      const client = await newClient();
      const endUserIp = newAddress();
      await block(endUserIp);
      await answers(
        { limits: 'throttled' },
        'temporarily_unavailable.throttled',
        () => start(client, {}, { endUserIp }),
        ['CHALLENGE', 'FAIL.throttled']
      );
      await answers(
        { limits: 'down' },
        'temporarily_unavailable.sign_in_unavailable',
        () =>
          audits(async () => {
            const fault = failOnce(app.redis, 'evalsha', roundLimits);
            const response = await start(client);
            expect(fault.failed()).toBe(true);
            return response;
          }),
        ['CHALLENGE', 'FAIL.store']
      );
    });

    it('signs a person in with the password it brings', async () => {
      const { email } = await newPerson();
      await answers(
        {},
        'code_issued',
        async () => start(await newClient(), eager(email)),
        [...ROUND_ZERO, 'DONE', 'DONE']
      );
      await answers(
        {},
        'server_error.mint',
        async () => {
          const fault = failOnce(app.repositories.authorizationCodes, 'create');
          const response = await start(await newClient(), eager(email));
          expect(fault.failed()).toBe(true);
          return response;
        },
        [...ROUND_ZERO, 'DONE', 'FAIL.server']
      );
    });

    it('gives no code when the password is reset while it is checked', async () => {
      const { email, userId } = await newPerson();
      await answers(
        { overtaken: 'yes' },
        'invalid_session.sign_in_overtaken',
        () =>
          audits(async () => {
            before(app.repositories.authorizationCodes, 'create', () =>
              app.sessionEpochs.publish({
                realmId,
                userId,
                advancedAt: Date.now(),
              })
            );
            return start(await newClient(), eager(email));
          }),
        [...ROUND_ZERO, 'DONE', 'DONE']
      );
      const { rows } = await sql('SELECT id FROM sessions WHERE user_id = $1', [
        userId,
      ]);
      for (const { id: sid } of rows as { id: string }[]) {
        expect(await app.sessionService.get({ realmId, sid })).toBeNull();
      }
    });

    it('starts a transaction with the first step, or none', async () => {
      const { email } = await newPerson();
      const step: readonly WalkEvent[] = [...ROUND_ZERO, 'FAIL.step'];
      await answers(
        {},
        'insufficient_authorization.next_step',
        async () => start(await newClient(), { login_hint: email }),
        [...step, 'DONE']
      );
      await answers(
        { rejected: 'yes' },
        'insufficient_authorization.answer_rejected',
        async () => start(await newClient(), eager(email, WRONG_PASSWORD)),
        [...step, 'DONE']
      );
      await answers(
        {},
        'temporarily_unavailable.session_store',
        () =>
          audits(async () => {
            const fault = failOnce(app.redis, 'set', {
              when: keyHolds(TRANSACTION),
            });
            const response = await start(await newClient(), {
              login_hint: email,
            });
            expect(fault.failed()).toBe(true);
            return response;
          }),
        [...step, 'FAIL.store']
      );
      await answers(
        { offered: 'unlisted' },
        'redirect_to_web.step_not_offered',
        // Nobody is named, and the client did not list the step that asks who it is.
        () => audits(async () => start(await newClient())),
        step
      );
    });

    it('is refused for a malformed answer it brings', async () => {
      const { email } = await newPerson();
      await answers(
        {},
        'invalid_request.invalid_answer',
        () =>
          audits(async () =>
            start(await newClient(), { ...eager(email), password: undefined })
          ),
        [...ROUND_ZERO, 'FAIL.invalid']
      );
    });

    it('leads to a flow that is closed or cannot be served', async () => {
      const email = () => `walk-${randomUUID()}@example.test`;
      await answers(
        {},
        'redirect_to_web.step_not_available',
        () =>
          audits(async () =>
            start(await newClient(), {
              prompt: 'create',
              login_hint: email(),
              interaction_types_supported: PASSWORD,
            })
          ),
        [...ROUND_ZERO, 'FAIL.redirect']
      );
      await setPolicies({ accounts: { allowSignUp: false } });
      try {
        await answers(
          {},
          'unauthorized_client.registration_not_allowed',
          () =>
            audits(async () =>
              start(await newClient(), {
                prompt: 'create',
                login_hint: email(),
              })
            ),
          [...ROUND_ZERO, 'FAIL.registrationClosed']
        );
      } finally {
        await setPolicies({ accounts: { allowSignUp: true } });
      }
    });

    it('starts no reset in a realm that turned passwords off', async () => {
      const { email } = await newPerson();
      const methods = defined(await app.policyStore.get(realmId)).policies
        .signIn.methods;
      await setPolicies({ signIn: { methods: ['passkey'] } });
      try {
        await answers(
          {},
          'unauthorized_client.reset_not_allowed',
          () =>
            audits(async () =>
              start(await newClient(), {
                qauth_interaction_type: PASSWORD_RESET,
                login_hint: email,
              })
            ),
          [...ROUND_ZERO, 'FAIL.resetClosed']
        );
      } finally {
        await setPolicies({ signIn: { methods } });
      }
    });

    it('waits when the password was wrong too often', async () => {
      const { email } = await newPerson();
      const client = await newClient();
      await answers(
        {},
        'temporarily_unavailable.throttled',
        async () => {
          let response = await start(client, eager(email, WRONG_PASSWORD));
          for (
            let tries = 1;
            tries < 10 && response.statusCode === 403;
            tries += 1
          ) {
            response = await start(client, eager(email, WRONG_PASSWORD));
          }
          return response;
        },
        [...ROUND_ZERO, 'FAIL.throttled']
      );
    });
  });

  describe('a later round', () => {
    it('may not change the request, nor answer what was not offered', async () => {
      const { email } = await newPerson();
      const client = await newClient();
      await answers(
        { ...later, frozen: 'present' },
        'invalid_request.frozen_parameter',
        () =>
          audits(async () =>
            answer(client, await firstHandle(client, email), PASSWORD, {
              scope: 'openid',
            })
          )
      );
      await answers(
        { ...later, answer: 'unlisted' },
        'invalid_request.answer_not_offered',
        () =>
          audits(async () =>
            answer(client, await firstHandle(client, email), NEW_PASSWORD)
          ),
        ['CHALLENGE', 'DONE']
      );
      await answers(
        { ...later, answer: 'unnamed' },
        'invalid_request.interaction_type_missing',
        () =>
          audits(async () =>
            answer(client, await firstHandle(client, email), undefined)
          ),
        ['CHALLENGE', 'DONE']
      );
    });

    it('needs a handle that is live, and its own', async () => {
      const { email } = await newPerson();
      const client = await newClient();
      const password = { password: E2E_PASSWORD };
      const refuses = (
        handle: string,
        name: string,
        run: () => Promise<LightMyRequestResponse>
      ) =>
        answers(
          { ...later, handle },
          `invalid_session.${name}`,
          () => audits(run),
          ['CHALLENGE', 'DONE']
        );

      await refuses('unknown', 'unknown', () =>
        answer(client, 'u'.repeat(43), PASSWORD, password)
      );
      await refuses('clientMismatch', 'client_mismatch', async () =>
        answer(
          await newClient(),
          await firstHandle(client, email),
          PASSWORD,
          password
        )
      );
      await refuses('replay', 'replay', async () => {
        const handle = await firstHandle(client, email);
        handleOf(
          await answer(client, handle, PASSWORD, { password: WRONG_PASSWORD })
        );
        return answer(client, handle, PASSWORD, password);
      });
      await refuses('ended', 'ended', async () => {
        const handle = await firstHandle(client, email);
        const signedIn = await answer(client, handle, PASSWORD, password);
        expect(signedIn.statusCode, signedIn.body).toBe(200);
        return answer(client, handle, PASSWORD, password);
      });
      await refuses('roundsSpent', 'rounds_exhausted', async () => {
        const handle = await firstHandle(client, email);
        await changeState(handle, { rounds: 10 });
        return answer(client, handle, PASSWORD, password);
      });
      // The failure that spends a budget ends the transaction; a node of another version may leave one.
      await refuses('failuresSpent', 'failures_exhausted', async () => {
        const handle = await firstHandle(client, email);
        await changeState(handle, { failures: { [PASSWORD]: 4 } });
        return answer(client, handle, PASSWORD, password);
      });
    });

    it('is refused when the client may no longer run its flow', async () => {
      const { email } = await newPerson();
      await answers(
        { ...later, flowListed: 'no' },
        'unauthorized_client.transaction_flow_not_allowed',
        () =>
          audits(async () => {
            const client = await newClient();
            const handle = await firstHandle(client, email);
            await setFlows(client, ['reset']);
            return answer(client, handle, PASSWORD, { password: E2E_PASSWORD });
          }),
        ['CHALLENGE', 'DONE']
      );
    });

    it('goes on, and signs the person in', async () => {
      const { email } = await newPerson();
      const step: readonly WalkEvent[] = [...LATER_ROUND, 'FAIL.step'];
      const client = await newClient();
      await answers(
        { ...later, rejected: 'yes' },
        'insufficient_authorization.answer_rejected',
        async () =>
          answer(client, await firstHandle(client, email), PASSWORD, {
            password: WRONG_PASSWORD,
          }),
        [...step, 'DONE']
      );
      await answers(
        later,
        'insufficient_authorization.next_step',
        async () => {
          const { email: owing } = await newPersonWithTwoSteps();
          return answer(client, await firstHandle(client, owing), PASSWORD, {
            password: E2E_PASSWORD,
          });
        },
        [...step, 'DONE']
      );
      await answers(
        later,
        'code_issued',
        async () =>
          answer(client, await firstHandle(client, email), PASSWORD, {
            password: E2E_PASSWORD,
          }),
        [...LATER_ROUND, 'DONE', 'DONE', 'DONE']
      );
    });

    it('ends its transaction for what cannot go on', async () => {
      const { email } = await newPerson();
      const other = await newPersonWithTwoSteps();
      await answers(
        { ...later, rejected: 'yes', budget: 'spent' },
        'invalid_session.failures_exhausted',
        () =>
          audits(async () => {
            const wrong = { password: WRONG_PASSWORD };
            const client = await newClient();
            let handle = await firstHandle(client, email);
            for (let tries = 0; tries < 3; tries += 1) {
              handle = handleOf(await answer(client, handle, PASSWORD, wrong));
            }
            return answer(client, handle, PASSWORD, wrong);
          }),
        [...LATER_ROUND, 'FAIL.step']
      );
      await answers(
        { ...later, subject: 'other' },
        'invalid_session.subject_mismatch',
        () =>
          audits(async () => {
            const client = await newClient();
            const handle = await firstHandle(client, other.email);
            await changeState(handle, { userId: randomUUID() });
            return answer(client, handle, PASSWORD, { password: E2E_PASSWORD });
          }),
        [...LATER_ROUND, 'FAIL.step']
      );
      await answers(
        { ...later, answer: 'malformed' },
        'invalid_request.invalid_answer',
        () =>
          audits(async () => {
            const client = await newClient();
            return answer(
              client,
              await firstHandle(client, other.email),
              PASSWORD
            );
          }),
        ['CHALLENGE', 'DONE']
      );
      await answers(
        later,
        'temporarily_unavailable.sign_in_unavailable',
        () =>
          audits(async () => {
            const client = await newClient();
            const handle = await firstHandle(client, other.email);
            const fault = failOnce(app.redis, 'evalsha', {
              ...roundLimits,
              after: 1,
            });
            const response = await answer(client, handle, PASSWORD, {
              password: E2E_PASSWORD,
            });
            expect(fault.failed()).toBe(true);
            return response;
          }),
        [...LATER_ROUND, 'FAIL.store']
      );
      await answers(
        { ...later, subject: 'other' },
        'invalid_session.subject_mismatch',
        () =>
          audits(async () => {
            const client = await newClient();
            const handle = await firstHandle(client, other.email);
            return answer(client, handle, PASSWORD, eager(email));
          }),
        [...LATER_ROUND, 'FAIL.ended']
      );
      for (const [happens, events] of [
        // The password is reset elsewhere while the person looks for the code.
        [
          ({ userId }: Person) =>
            app.sessionEpochs.publish({
              realmId,
              userId,
              advancedAt: Date.now(),
            }),
          ['CHALLENGE', 'DONE', 'FAIL.ended'],
        ],
        // An admin disables the account meanwhile.
        [
          ({ userId }: Person) =>
            sql('UPDATE users SET enabled = false WHERE id = $1', [userId]),
          [...LATER_ROUND, 'FAIL.ended'],
        ],
      ] as const) {
        await answers(
          later,
          'invalid_session.transaction_ended',
          () =>
            audits(async () => {
              const person = await newPersonWithTwoSteps();
              const client = await newClient();
              const handle = handleOf(
                await answer(
                  client,
                  await firstHandle(client, person.email),
                  PASSWORD,
                  {
                    password: E2E_PASSWORD,
                  }
                )
              );
              const otp = await mailedCode(person.email);
              await happens(person);
              return answer(client, handle, EMAIL_CODE, { otp });
            }),
          events
        );
      }
    });

    it('answers for a limit, and its transaction goes on', async () => {
      const { email } = await newPerson();
      const client = await newClient();
      const throttled: readonly WalkEvent[] = [
        'CHALLENGE',
        'DONE',
        'FAIL.throttled',
      ];
      const blocked = async (
        meanwhile: (handle: string) => unknown = () => undefined
      ) => {
        const endUserIp = newAddress();
        const handle = await firstHandle(client, email, { endUserIp });
        await block(endUserIp);
        await meanwhile(handle);
        return answer(
          client,
          handle,
          PASSWORD,
          { password: E2E_PASSWORD },
          { endUserIp }
        );
      };
      await answers(
        later,
        'temporarily_unavailable.throttled_continuing',
        async () => {
          const response = await blocked();
          handleOf(response, 429);
          return response;
        },
        [...throttled, 'DONE']
      );
      await answers(
        later,
        'invalid_session.ended_in_flight',
        () => audits(() => blocked(endsInFlight)),
        [...throttled, 'FAIL.ended']
      );
      await answers(
        later,
        'temporarily_unavailable.session_store',
        () =>
          audits(() =>
            blocked(() =>
              failOnce(app.redis, 'set', { when: keyHolds(TRANSACTION) })
            )
          ),
        [...throttled, 'FAIL.store']
      );
    });

    it('issues nothing when the transaction ended or its store failed', async () => {
      const { email } = await newPerson();
      const client = await newClient();
      const round = async (
        password: string,
        meanwhile: (handle: string) => unknown
      ) => {
        const handle = await firstHandle(client, email);
        await meanwhile(handle);
        return answer(client, handle, PASSWORD, { password });
      };
      const step: readonly WalkEvent[] = [...LATER_ROUND, 'FAIL.step'];
      const complete: readonly WalkEvent[] = [...LATER_ROUND, 'DONE'];
      const failing = (method: 'get' | 'set' | 'getdel', key: string) => () =>
        failOnce(app.redis, method, { when: keyHolds(key) });

      for (const [given, ends, events, run] of [
        [
          later,
          'temporarily_unavailable.session_store',
          ['CHALLENGE', 'FAIL.store'],
          () => round(E2E_PASSWORD, failing('get', 'auth-session')),
        ],
        [
          { ...later, rejected: 'yes' },
          'invalid_session.ended_in_flight',
          [...step, 'FAIL.ended'],
          () => round(WRONG_PASSWORD, endsInFlight),
        ],
        [
          { ...later, rejected: 'yes' },
          'temporarily_unavailable.session_store',
          [...step, 'FAIL.store'],
          () => round(WRONG_PASSWORD, failing('set', TRANSACTION)),
        ],
        [
          later,
          'invalid_session.ended_in_flight',
          [...complete, 'FAIL.ended'],
          () => round(E2E_PASSWORD, endsInFlight),
        ],
        [
          later,
          'temporarily_unavailable.session_store',
          [...complete, 'FAIL.store'],
          () => round(E2E_PASSWORD, failing('getdel', TRANSACTION)),
        ],
      ] as const) {
        await answers(given, ends, () => audits(run), events);
      }
    });

    it('gives no code to a client that may not have one', async () => {
      const complete: readonly WalkEvent[] = [...LATER_ROUND, 'DONE'];
      const { email } = await newPerson();
      await answers(
        { ...later, signInListed: 'no' },
        'unauthorized_client.sign_in_not_allowed',
        () =>
          audits(async () => {
            const client = await newClient({ flows: ['register'] });
            const handle = handleOf(
              await start(client, { prompt: 'create', login_hint: email })
            );
            const proved = await answer(client, handle, EMAIL_CODE, {
              otp: await mailedCode(email),
            });
            if (proved.statusCode === 400) return proved;
            return answer(client, handleOf(proved), PASSWORD, {
              password: E2E_PASSWORD,
            });
          }),
        complete
      );
      await answers(
        { ...later, clientMfa: 'owed' },
        'redirect_to_web.step_not_available',
        () =>
          audits(async () => {
            const client = await newClient();
            await sql(
              'UPDATE oauth_clients SET sign_in_policy = $2::jsonb WHERE id = $1',
              [
                client.rowId,
                JSON.stringify({
                  methods: null,
                  mfa: 'required',
                  passkeyFirst: null,
                  stepUp: { freshSignInSeconds: null },
                }),
              ]
            );
            const started = await start(client, {
              qauth_interaction_type: PASSWORD_RESET,
              login_hint: email,
            });
            const proved = await answer(client, handleOf(started), EMAIL_CODE, {
              otp: await mailedCode(email),
            });
            return answer(client, handleOf(proved), NEW_PASSWORD, {
              new_password: CHOSEN_PASSWORD,
            });
          }),
        complete
      );
    });
  });
});
