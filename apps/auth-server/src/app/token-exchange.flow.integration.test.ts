import type * as SharedErrors from '@qauth-labs/shared-errors';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance } from 'fastify';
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

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { before, failOnce, keyHolds } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';

/**
 * The walks of `core.token-exchange` (graphs/flows/core/token-exchange) that its binding cannot make,
 * each by a real request to the real server on Postgres and Redis: a store or a signer that fails, a
 * token no request of today gets, a token that ends while it is checked, and a server with DPoP and
 * the Authority Tree off.
 */

const { id, walk } = flowWalks('core/token-exchange');
const APP = 'exchange-flow-app';
const OTHER_APP = 'exchange-flow-suspended-app';
const AGENT = 'exchange-flow-agent';
const SECRET = 'exchange-flow-secret-of-sufficient-length';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const DPOP_KEY = 'A'.repeat(43);

// outside replay: a failing store or signer, a token QAuth issues to nobody, a clock that moves and DPoP off
describe(`${id}, what no request brings about`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let issuer: string;
  let userId: string;
  // The classes of the booted server, whose modules the boot loaded anew.
  let errors: typeof SharedErrors;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      TOKEN_RATE_LIMIT: '10000',
      DPOP_ENABLED: 'false',
    });
    app = server.app;
    errors = await vi.importActual<typeof SharedErrors>(
      '@qauth-labs/shared-errors'
    );
    const realm = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    );
    realmId = realm.id;
    issuer = defined(realm.issuer ?? undefined);
    userId = await registerPasswordAccount(app, 'exchange-flow@example.test');
    await app.repositories.oauthClients.create({
      realmId,
      clientId: AGENT,
      clientSecretHash: await app.passwordHasher.hashPassword(SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Agent',
      redirectUris: [],
      scopes: ['read:notes'],
      grantTypes: ['urn:ietf:params:oauth:grant-type:token-exchange'],
      isAgent: true,
      enabled: true,
    });
    // A client an operator suspended a minute ago: the database keeps when, and the client is refused
    // every token since.
    const suspendedAt = Date.now() - 60_000;
    await app.dbPool.query(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris,
         suspended, suspended_at, not_valid_before)
       VALUES ($1, $2, 'unused-public-client', 'Suspended', '[]', true, $3, $3)`,
      [realmId, OTHER_APP, suspendedAt]
    );
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** An access token of the user for the agent, signed as the server signs them. */
  function subjectToken(
    claims: {
      readonly clientId?: string;
      readonly cnf?: { readonly jkt: string };
      readonly treeId?: string;
    } = {}
  ): Promise<string> {
    return signTestAccessToken(
      app,
      { id: realmId },
      { sub: userId, clientId: APP, aud: AGENT, scope: 'read:notes', ...claims }
    );
  }

  /** The agent exchanges a subject token, with an actor token if one is given. */
  async function exchange(subject: string, actor?: string) {
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        client_id: AGENT,
        client_secret: SECRET,
        subject_token: subject,
        subject_token_type: ACCESS_TOKEN,
        ...(actor === undefined
          ? {}
          : { actor_token: actor, actor_token_type: ACCESS_TOKEN }),
      }).toString(),
    });
    return httpAnswer(response);
  }

  /** Why the server refused the last exchange, as it recorded it. */
  async function recordedReason(): Promise<unknown> {
    const { rows } = await app.dbPool.query(
      `SELECT data->>'reason' AS reason FROM events
        WHERE type = 'urn:qauth:event:token.request_failed:v1-rc.0' ORDER BY seq DESC LIMIT 1`
    );
    return rows[0]?.reason;
  }

  it('delegates a good token, which the walks below differ from in one thing each', async () => {
    // The binding walks this one, with the hybrid signature this server leaves out.
    expect((await exchange(await subjectToken())).status).toBe(200);
  });

  // The verifier's own answer is changed: QAuth signs no token with these claims.
  it.for([
    [
      'noSubject',
      'subject_token_no_subject',
      'subject_token_missing_sub',
      { sub: '' },
    ],
    [
      'notAccessToken',
      'subject_token_use',
      'subject_token_not_access_token',
      { token_use: 'id' },
    ],
  ] as const)(
    'refuses a subject token that is $0',
    async ([subject, ends, reason, claims]) => {
      await walk(
        {
          given: { subject },
          events: ['EXCHANGE_TOKEN', 'DONE'],
          ends: `invalid_request.${ends}`,
        },
        async () => {
          const token = await subjectToken();
          const verified = await app.jwtUtils.verifyOwnAccessToken(
            { id: realmId, issuer },
            token
          );
          vi.spyOn(app.jwtUtils, 'verifyOwnAccessToken').mockResolvedValueOnce({
            ...verified,
            ...claims,
          });
          const answer = await exchange(token);
          expect(await recordedReason()).toBe(reason);
          return answer;
        }
      );
    }
  );

  it('refuses a token of an Authority Tree while those are off, their default', async () => {
    await walk(
      {
        given: { subject: 'treeOff' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends: 'invalid_request.subject_token_authority_tree_off',
      },
      async () => {
        const answer = await exchange(
          await subjectToken({ treeId: '3b1f0c52-8d1e-4a7c-9f24-6c5d7e8f9a01' })
        );
        expect(await recordedReason()).toBe('subject_token_authority_tree_off');
        return answer;
      }
    );
  });

  it('refuses a token bound to a DPoP key while DPoP is off', async () => {
    await walk(
      {
        given: { subject: 'dpopOff' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends: 'invalid_request.subject_token_dpop_disabled',
      },
      async () => exchange(await subjectToken({ cnf: { jkt: DPOP_KEY } }))
    );
  });

  it('refuses a token of a client that is suspended, however new the token is', async () => {
    await walk(
      {
        given: { subject: 'clientSuspended' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends: 'invalid_request.subject_client_suspended',
      },
      async () => {
        const answer = await exchange(
          await subjectToken({ clientId: OTHER_APP })
        );
        expect(await recordedReason()).toBe('client_suspended');
        return answer;
      }
    );
    await walk(
      {
        given: { actor: 'clientSuspended' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE', 'DONE'],
        ends: 'invalid_request.actor_client_suspended',
      },
      async () => {
        const answer = await exchange(
          await subjectToken(),
          await subjectToken({ clientId: OTHER_APP })
        );
        expect(await recordedReason()).toBe('actor_client_suspended');
        return answer;
      }
    );
  });

  it('refuses a token that ends while it is checked', async () => {
    await walk(
      {
        given: { lifetime: 'over' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends: 'invalid_request.subject_token_expired',
      },
      async () => {
        const token = await subjectToken();
        // The user is read once both tokens are verified. A day later no access token is left.
        const later = Date.now() + 86_400_000;
        before(app.repositories.users, 'findById', async () => {
          vi.spyOn(Date, 'now').mockReturnValue(later);
        });
        try {
          return await exchange(token);
        } finally {
          vi.restoreAllMocks();
        }
      }
    );
  });

  it.for([
    ['the subject token', 'absent', ['EXCHANGE_TOKEN']],
    ['the actor token', 'good', ['EXCHANGE_TOKEN', 'DONE']],
  ] as const)('fails while $0 cannot be checked', async ([, actor, events]) => {
    for (const [fails, ends, error] of [
      // What the verifier throws when it cannot read a signature's row, and when it cannot read a key's.
      [
        'FAIL.unavailable',
        'temporarily_unavailable.signature_store',
        new errors.PqcSignatureUnavailableError(),
      ],
      // And when it cannot read whether a plain ML-DSA token's audience asked for one (#1850).
      [
        'FAIL.unavailable',
        'temporarily_unavailable.signature_store',
        new errors.ResourceRegistrationsUnavailableError(),
      ],
      [
        'FAIL.server',
        'server_error.store',
        new Error('the keys cannot be read'),
      ],
    ] as const) {
      await walk(
        { given: { actor }, events: [...events, fails], ends },
        async () => {
          const subject = await subjectToken();
          const verify = app.jwtUtils.verifyOwnAccessToken.bind(app.jwtUtils);
          const spy = vi.spyOn(app.jwtUtils, 'verifyOwnAccessToken');
          if (actor === 'good') spy.mockImplementationOnce(verify);
          spy.mockRejectedValueOnce(error);
          const answer = await exchange(
            subject,
            actor === 'good' ? await subjectToken() : undefined
          );
          expect(spy).toHaveBeenCalledTimes(events.length);
          spy.mockRestore();
          return answer;
        }
      );
    }
  });

  it('fails while the denylist cannot be read', async () => {
    await walk(
      {
        events: ['EXCHANGE_TOKEN', 'DONE', 'FAIL.server'],
        ends: 'server_error.denylist',
      },
      async () => {
        const fault = failOnce(app.redis, 'exists', {
          when: keyHolds('revoked'),
        });
        const answer = await exchange(await subjectToken());
        expect(fault.failed()).toBe(true);
        return answer;
      }
    );
  });

  it('issues nothing while the signer fails', async () => {
    for (const [fails, ends, error] of [
      // What the SLH-DSA pool, the client of the signer service and a signer without a key throw.
      [
        'FAIL.busy',
        'temporarily_unavailable.signer_busy',
        new errors.PqcHbsSigningBusyError(),
      ],
      [
        'FAIL.unreachable',
        'temporarily_unavailable.signer_unreachable',
        new errors.TemporarilyUnavailableError(3, {
          reason: 'signer_unreachable',
        }),
      ],
      [
        'FAIL.server',
        'server_error.signing',
        new Error('the signer cannot sign'),
      ],
    ] as const) {
      await walk(
        { events: ['EXCHANGE_TOKEN', 'DONE', 'DONE', fails], ends },
        async () => {
          const token = await subjectToken();
          const sign = (
            ['signAccessToken', 'signHybridAccessToken'] as const
          ).map((method) =>
            vi.spyOn(app.jwtUtils, method).mockRejectedValue(error)
          );
          const answer = await exchange(token);
          expect(sign.flatMap(({ mock }) => mock.calls)).toHaveLength(1);
          for (const spy of sign) spy.mockRestore();
          return answer;
        }
      );
    }
  });

  it('answers no token it could not record', async () => {
    await walk(
      {
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE', 'DONE', 'FAIL.server'],
        ends: 'server_error.store',
      },
      async () => {
        const fault = failOnce(app.repositories.events, 'emitInOwnTransaction');
        const answer = await exchange(await subjectToken());
        expect(fault.failed()).toBe(true);
        return answer;
      }
    );
  });
});
