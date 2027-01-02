import { createHash, randomBytes, randomUUID } from 'node:crypto';

import type * as SharedErrors from '@qauth-labs/shared-errors';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance } from 'fastify';
import { decodeJwt } from 'jose';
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
  CLIENT_ASSERTION_TYPE,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
  signClientAssertion,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  REQUIRED_TEST_ENVIRONMENT,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';

/**
 * The walks of `core.token` (graphs/flows/core/token) that its binding cannot make, each by a real
 * request to the real server on Postgres and Redis. What a replay cannot bring about from outside is
 * brought about here: a change another request makes between two reads of one request, a write the
 * database refuses (a trigger), a full queue of the password hasher, a server with DPoP off, and an
 * account with a passkey. The signer and the assertion store fail as their clients say they do.
 */

const { id, walk } = flowWalks('core/token');
const mappers = flowWalks('core/token-mappers');
/** What the flow's main story leaves open, as in the binding's scenarios: nothing of it is wrong. */
const OPEN = {
  secret: 'matches',
  assertion: 'good',
  credentials: 'issuable',
  refresh: 'active',
  secondUse: 'replay',
};
const ADMIN_API = 'urn:qauth:aud:admin:v1-rc.0';
const REDIRECT_URI = 'https://web.example/callback';
const WEB = 'flow-web';
const POST = 'flow-post';
const ADMIN = 'flow-admin';
const SECRET = 'flow-post-secret-of-sufficient-length-42';
const DPOP_KEY = 'A'.repeat(43);
const pkce = pkcePair();

/** Runs `change` once, right before the next call of a method, which then runs as it is. */
function before<T extends object>(
  owner: T,
  method: keyof T & string,
  change: () => Promise<unknown>
): void {
  const methods = owner as unknown as Record<
    string,
    (...args: unknown[]) => Promise<unknown>
  >;
  const original = defined(methods[method]).bind(owner);
  vi.spyOn(methods, method).mockImplementationOnce(async (...args) => {
    await change();
    return original(...args);
  });
}

// outside replay: a failing store or signer, a lost race, DPoP off and a passkey, which no request brings about
describe(`${id}, a client is refused what the server cannot vouch for`, () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair;
  let key: ClientAssertionKey;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realm: { id: string; issuer: string };
  let userId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    key = await clientAssertionKey();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (infra === undefined) context.skip();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Boots the server of a `describe`, with the clients and the account its walks start from. */
  function serverWith(environment: Record<string, string>): void {
    beforeAll(async () => {
      if (infra === undefined) return;
      server = await bootAuthServer({
        ...baseEnvironment(infra, jwt),
        TOKEN_RATE_LIMIT: '10000',
        ...environment,
      });
      app = server.app;
    }, 240_000);

    afterAll(async () => {
      await server?.close();
    });

    beforeEach(async () => {
      await resetE2eState(app);
      const found = defined(
        (await app.repositories.realms.findByName(E2E_REALM_NAME)) ?? undefined
      );
      realm = { id: found.id, issuer: defined(found.issuer ?? undefined) };
      userId = await registerPasswordAccount(app, 'token-flow@example.test');
      const { oauthClients, oauthConsents } = app.repositories;
      const web = await oauthClients.create({
        realmId: realm.id,
        clientId: WEB,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: 'Web',
        redirectUris: [REDIRECT_URI],
        scopes: ['openid', 'profile'],
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
      });
      await oauthConsents.upsertGrant(realm.id, userId, web.id, [
        'openid',
        'profile',
      ]);
      await oauthClients.create({
        realmId: realm.id,
        clientId: POST,
        clientSecretHash: await app.passwordHasher.hashPassword(SECRET),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: 'Machine',
        redirectUris: [],
        scopes: ['read:notes'],
        grantTypes: ['client_credentials'],
        enabled: true,
      });
      await oauthClients.create({
        realmId: realm.id,
        clientId: ADMIN,
        clientSecretHash: 'unused-private-key-jwt-client',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: clientJwks(key),
        name: 'Admin console',
        redirectUris: [REDIRECT_URI],
        scopes: ['openid', 'qauth:admin:read'],
        grantTypes: ['authorization_code', 'refresh_token'],
        audience: [ADMIN_API],
        enabled: true,
        requirePkce: true,
      });
    });
  }

  const sql = (text: string, values: unknown[] = []) =>
    app.dbPool.query(text, values);

  interface Code {
    readonly client?: string;
    readonly scopes?: readonly string[];
    readonly resources?: readonly string[];
    readonly dpopKey?: string;
    readonly amr?: readonly string[];
    /** A code of the authorization challenge endpoint, minted without PKCE. */
    readonly withoutPkce?: boolean;
    /** Whether the person approved an agent, so that the code starts an Authority Tree. */
    readonly agent?: boolean;
  }

  /** An unspent code of the account, as the endpoint that issues it leaves it. */
  async function codeOf(given: Code = {}): Promise<string> {
    const code = randomBytes(32).toString('base64url');
    const bare = given.withoutPkce === true;
    const now = Date.now();
    await sql(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, issued_via, redirect_uri, code_challenge,
          code_challenge_method, scopes, resource, dpop_jkt, auth_time, amr, expires_at, used, created_at,
          agent_client)
       SELECT $1, c.id, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, false, $13, $16
         FROM oauth_clients c WHERE c.realm_id = $14 AND c.client_id = $15`,
      [
        code,
        userId,
        bare ? 'authorization_challenge' : 'authorize',
        bare ? null : REDIRECT_URI,
        bare ? null : pkce.challenge,
        bare ? null : 'S256',
        JSON.stringify(given.scopes ?? ['openid', 'profile']),
        JSON.stringify(given.resources ?? []),
        given.dpopKey ?? null,
        given.amr === undefined ? null : now - 60_000,
        given.amr === undefined ? null : JSON.stringify(given.amr),
        now + 300_000,
        now - 30_000,
        realm.id,
        given.client ?? WEB,
        given.agent === true,
      ]
    );
    return code;
  }

  /** An active refresh token of the account and the web client. */
  async function refreshTokenOf(
    given: {
      readonly dpopKey?: string;
      readonly basis?: 'administrative';
      /** The Authority Tree of the family, and the audience its grant issued. */
      readonly tree?: { readonly id: string; readonly aud: readonly string[] };
    } = {}
  ): Promise<string> {
    const token = randomBytes(32).toString('hex');
    const now = Date.now();
    await sql(
      `INSERT INTO refresh_tokens
         (token_hash, user_id, oauth_client_id, family_created_at, family_session_expires_at,
          consent_basis, scopes, resource, expires_at, cnf_jkt, created_at, tree_id, granted_aud)
       SELECT $1, $2, c.id, $3, $4, $5, '["openid", "profile"]', '[]', $6, $7, $3, $10, $11
         FROM oauth_clients c WHERE c.realm_id = $8 AND c.client_id = $9`,
      [
        createHash('sha256').update(token).digest('hex'),
        userId,
        now - 60_000,
        given.basis === undefined ? null : now + 3_600_000,
        given.basis ?? 'user',
        now + 604_800_000,
        given.dpopKey ?? null,
        realm.id,
        WEB,
        given.tree?.id ?? null,
        given.tree === undefined ? null : JSON.stringify(given.tree.aud),
      ]
    );
    return token;
  }

  async function post(
    form: Record<string, string>,
    headers: Record<string, string> = {}
  ) {
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
      },
      payload: new URLSearchParams(form).toString(),
    });
    return httpAnswer(response);
  }

  const redeem = (
    code: string,
    client: Record<string, string> = { client_id: WEB }
  ) =>
    post({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: pkce.verifier,
      ...client,
    });
  const refresh = (token: string, headers?: Record<string, string>) =>
    post(
      { grant_type: 'refresh_token', client_id: WEB, refresh_token: token },
      headers
    );
  const assertionOf = async (clientId: string) => ({
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await signClientAssertion(key, clientId, realm.issuer),
  });

  const codeIsSpent = async (code: string) =>
    (await sql('SELECT used FROM authorization_codes WHERE code = $1', [code]))
      .rows[0]?.used;
  const tokenIsRevoked = async (token: string) =>
    (
      await sql('SELECT revoked FROM refresh_tokens WHERE token_hash = $1', [
        createHash('sha256').update(token).digest('hex'),
      ])
    ).rows[0]?.revoked;

  /** The database refuses every update of a table while `run` runs. Reads go on. */
  async function whileUpdatesFail<T>(
    table: 'authorization_codes' | 'refresh_tokens',
    run: () => Promise<T>
  ): Promise<T> {
    await sql(`CREATE FUNCTION flow_test_refuses() RETURNS trigger LANGUAGE plpgsql
      AS $$ BEGIN RAISE EXCEPTION 'the flow test refuses this write'; END $$`);
    await sql(`CREATE TRIGGER flow_test_refuses BEFORE UPDATE ON ${table}
      FOR EACH STATEMENT EXECUTE FUNCTION flow_test_refuses()`);
    try {
      return await run();
    } finally {
      await sql('DROP FUNCTION flow_test_refuses() CASCADE');
    }
  }

  async function makeAdmin(): Promise<void> {
    await app.repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realm.id,
      createdBy: null,
    });
    await app.repositories.userCredentials.create({
      realmId: realm.id,
      userId,
      providerType: 'webauthn',
      externalSub: 'the-passkey-of-the-token-flow',
      credentialData: {
        public_key: 'cHVibGljLWtleQ',
        algorithm: -8,
        sign_count: 0,
        transports: [],
        backup_eligible: false,
        backed_up: false,
        aaguid: '00000000-0000-0000-0000-000000000000',
        rp_id: 'auth.example.com',
        user_handle: 'dXNlci1oYW5kbGU',
        nickname: null,
        created_at: Date.now(),
        last_used_at: null,
        sign_counter_regressed_at: null,
      },
    });
  }

  describe('with DPoP on', () => {
    // No client secret waits for its check: it is made at once or not at all.
    serverWith({ DPOP_ENABLED: 'true', PASSWORD_HASH_QUEUE_LIMIT: '0' });

    it('refuses an assertion while the store of used ones is down', async () => {
      const code = await codeOf({ client: ADMIN, scopes: ['openid'] });

      await walk(
        {
          given: {
            ...OPEN,
            method: 'assertion',
            assertion: 'storeUnavailable',
          },
          events: ['REDEEM_CODE'],
          ends: 'invalid_client.assertion_store_unavailable',
        },
        async () => {
          const set = vi
            .spyOn(app.redis, 'set')
            .mockRejectedValue(new Error('Connection is closed.'));
          const answer = await redeem(code, await assertionOf(ADMIN));
          expect(set).toHaveBeenCalled();
          expect(await codeIsSpent(code)).toBe(false);
          return answer;
        }
      );
    });

    it('asks to try again while the password hasher is busy', async () => {
      await walk(
        {
          given: { ...OPEN, method: 'post', secret: 'checkShed' },
          events: ['REQUEST_CLIENT_TOKEN'],
          ends: 'temporarily_unavailable.client_secret_queue',
        },
        async () => {
          const busy = Array.from({ length: 40 }, () =>
            app.passwordHasher.hashPassword('busy')
          );
          const answer = await post({
            grant_type: 'client_credentials',
            client_id: POST,
            client_secret: SECRET,
            scope: 'read:notes',
          });
          await Promise.all(busy);
          return answer;
        }
      );
    });

    it('refuses a redirect code that has no challenge', async () => {
      // The schema lets a request without a verifier through for a challenge endpoint's code alone, and the
      // database keeps no other code without a challenge: this one becomes one between the two reads.
      const code = await codeOf({ withoutPkce: true });
      const constraint = 'authorization_codes_browser_code_pkce';
      const { rows } = await sql(
        'SELECT pg_get_constraintdef(oid) AS rule FROM pg_constraint WHERE conname = $1',
        [constraint]
      );
      await sql(
        `ALTER TABLE authorization_codes DROP CONSTRAINT ${constraint}`
      );

      try {
        await walk(
          {
            given: { ...OPEN, code: 'noChallenge' },
            events: ['REDEEM_CODE'],
            ends: 'invalid_grant.pkce_required',
          },
          async () => {
            const { authorizationCodes } = app.repositories;
            const original =
              authorizationCodes.findByCodeIncludingUsed.bind(
                authorizationCodes
              );
            const reads = vi
              .spyOn(authorizationCodes, 'findByCodeIncludingUsed')
              .mockImplementationOnce(async (...args) => {
                const found = await original(...args);
                await sql(
                  `UPDATE authorization_codes SET issued_via = 'authorize', redirect_uri = $2 WHERE code = $1`,
                  [code, REDIRECT_URI]
                );
                return found;
              });
            const answer = await post({
              grant_type: 'authorization_code',
              client_id: WEB,
              code,
              redirect_uri: REDIRECT_URI,
            });
            expect(reads).toHaveBeenCalledTimes(2);
            return answer;
          }
        );
      } finally {
        await sql('DELETE FROM authorization_codes WHERE code = $1', [code]);
        await sql(
          `ALTER TABLE authorization_codes ADD CONSTRAINT ${constraint} ${defined(rows[0]).rule}`
        );
      }
    });

    it('refuses a code whose user is deleted while it is redeemed', async () => {
      const code = await codeOf();

      await walk(
        {
          given: { ...OPEN, code: 'userMissing' },
          events: ['REDEEM_CODE'],
          ends: 'invalid_grant.code_user_missing',
        },
        async () => {
          before(app.repositories.users, 'findById', () =>
            sql('DELETE FROM users WHERE id = $1', [userId])
          );
          return redeem(code);
        }
      );
    });

    it('refuses a refresh token whose user is deleted while it is used', async () => {
      const token = await refreshTokenOf();

      await walk(
        {
          given: { ...OPEN, refresh: 'userMissing' },
          events: ['REFRESH_TOKEN'],
          ends: 'invalid_grant.refresh_user_missing',
        },
        async () => {
          before(app.repositories.users, 'findById', () =>
            sql('DELETE FROM users WHERE id = $1', [userId])
          );
          return refresh(token);
        }
      );
    });

    it('gives a service account a token for no other audience than the admin API', async () => {
      const clientId = 'flow-service-account';
      await app.repositories.serviceAccounts.create({
        realmId: realm.id,
        name: 'token-flow',
        clientId,
        jwks: clientJwks(key),
        createdBy: null,
      });
      await sql(
        `UPDATE oauth_clients SET audience = '["https://api.example.com"]', dpop_bound_access_tokens = false
          WHERE client_id = $1`,
        [clientId]
      );

      await walk(
        {
          given: {
            ...OPEN,
            method: 'assertion',
            credentials: 'notAdminAudience',
          },
          events: ['REQUEST_CLIENT_TOKEN'],
          ends: 'invalid_target.service_account_audience',
        },
        async () =>
          post({
            grant_type: 'client_credentials',
            scope: 'qauth:admin:read',
            ...(await assertionOf(clientId)),
          })
      );
    });

    it.for([
      {
        what: 'the admin API',
        issuance: 'adminAudiencePasskeyUnused',
        ends: 'invalid_target.admin_without_passkey',
        code: { scopes: ['openid'], resources: [ADMIN_API] },
      },
      {
        what: 'admin scopes',
        issuance: 'adminScopesPasskeyUnused',
        ends: 'invalid_scope.admin_without_passkey',
        code: { scopes: ['qauth:admin:read'], resources: [] },
      },
    ])(
      'refuses $what to a sign-in that did not use the passkey',
      async (given) => {
        await makeAdmin();
        const code = await codeOf({
          client: ADMIN,
          amr: ['pwd'],
          ...given.code,
        });

        await walk(
          {
            given: { ...OPEN, method: 'assertion', issuance: given.issuance },
            events: ['REDEEM_CODE'],
            ends: given.ends,
          },
          async () => redeem(code, await assertionOf(ADMIN))
        );
      }
    );

    describe('when the signer fails', () => {
      /** What the server signs an access token through: the signer itself is a frozen object. */
      const signerFails = (error: Error) =>
        (['signAccessToken', 'signHybridAccessToken'] as const).map((method) =>
          vi.spyOn(app.jwtUtils, method).mockRejectedValue(error)
        );

      it.for([
        { fails: 'FAIL.busy', ends: 'temporarily_unavailable.signer_busy' },
        {
          fails: 'FAIL.unreachable',
          ends: 'temporarily_unavailable.signer_unreachable',
        },
        { fails: 'FAIL.server', ends: 'server_error.signing' },
      ])('answers $ends and spends no code', async ({ fails, ends }) => {
        // The classes of the booted server, whose modules the boot loaded anew.
        const errors = await vi.importActual<typeof SharedErrors>(
          '@qauth-labs/shared-errors'
        );
        const code = await codeOf();
        // What the SLH-DSA pool, the client of the signer service and a signer without a key throw.
        const error =
          fails === 'FAIL.busy'
            ? new errors.PqcHbsSigningBusyError()
            : fails === 'FAIL.unreachable'
              ? new errors.TemporarilyUnavailableError(3, {
                  reason: 'signer_unreachable',
                })
              : new Error('the signer cannot sign');

        await walk(
          { given: OPEN, events: ['REDEEM_CODE', fails], ends },
          async () => {
            const sign = signerFails(error);
            const answer = await redeem(code);
            expect(sign.flatMap(({ mock }) => mock.calls)).toHaveLength(1);
            expect(await codeIsSpent(code)).toBe(false);
            return answer;
          }
        );
      });
    });

    describe(`${mappers.id}, a store that a token's mappers are read from fails`, () => {
      const ROLE = 'flow-editor';
      const roleClaim = ({ body }: Awaited<ReturnType<typeof post>>) =>
        decodeJwt((body as { access_token: string }).access_token)[
          'flow_roles'
        ];
      const asItself = () =>
        post({
          grant_type: 'client_credentials',
          client_id: POST,
          client_secret: SECRET,
          scope: 'read:notes',
        });

      /** A mapper of the client writes the role that the account and the machine client hold. */
      async function mapRoleFor(clientId: string): Promise<void> {
        const name = [realm.id, ROLE];
        await sql('INSERT INTO roles (realm_id, name) VALUES ($1, $2)', name);
        await sql(
          `INSERT INTO user_roles (user_id, role_id)
           SELECT $3, id FROM roles WHERE realm_id = $1 AND name = $2`,
          [...name, userId]
        );
        await sql(
          `INSERT INTO oauth_client_roles (realm_id, oauth_client_id, role_id)
           SELECT o.realm_id, c.id, o.id FROM roles o
             JOIN oauth_clients c ON c.realm_id = o.realm_id AND c.client_id = $3
            WHERE o.realm_id = $1 AND o.name = $2`,
          [...name, POST]
        );
        const mapper = {
          type: 'role',
          claim: ['flow_roles'],
          tokens: ['access_token'],
        };
        await sql(
          `INSERT INTO token_mappers (realm_id, oauth_client_id, name, definition)
           SELECT realm_id, id, 'flow', $3 FROM oauth_clients WHERE realm_id = $1 AND client_id = $2`,
          [realm.id, clientId, JSON.stringify(mapper)]
        );
      }

      /** What the token endpoint answers while a table is under another name. */
      async function without(
        table: string,
        ask: () => ReturnType<typeof post>
      ) {
        await sql(`ALTER TABLE ${table} RENAME TO flow_test_away`);
        try {
          return await ask();
        } finally {
          await sql(`ALTER TABLE flow_test_away RENAME TO ${table}`);
        }
      }

      const FAILED = { status: 500, body: { error: 'server_error' } };

      it('issues nothing when the roles of a client cannot be read', async () => {
        await mapRoleFor(POST);

        await mappers.walk(
          {
            given: { grant: 'clientCredentials' },
            events: ['CLAIMS', 'FAIL.server'],
            ends: 'server_error.store',
          },
          async () => {
            expect(await without('oauth_client_roles', asItself)).toMatchObject(
              FAILED
            );
            expect(roleClaim(await asItself())).toEqual([ROLE]);
          }
        );
      });

      it.for([
        {
          store: 'the mappers',
          table: 'token_mappers',
          events: ['CLAIMS', 'FAIL.server'],
        },
        {
          store: 'the groups of the account',
          table: 'group_members',
          events: ['CLAIMS', 'DONE', 'FAIL.server'],
        },
      ])(
        'spends no code when $store cannot be read',
        async ({ table, events }) => {
          const code = await codeOf();
          if (table === 'group_members') {
            // A client with no mapper is not held up by it: only the mapper reads the table.
            expect(
              (await without(table, async () => redeem(await codeOf()))).status
            ).toBe(200);
          }
          await mapRoleFor(WEB);

          await mappers.walk(
            { events, ends: 'server_error.store' },
            async () => {
              expect(await without(table, () => redeem(code))).toMatchObject(
                FAILED
              );
              expect(await codeIsSpent(code)).toBe(false);
              expect(roleClaim(await redeem(code))).toEqual([ROLE]);
            }
          );
        }
      );
    });

    it('treats a code another request spends first as used twice', async () => {
      const code = await codeOf();

      await walk(
        {
          given: OPEN,
          events: ['REDEEM_CODE', 'DONE', 'FAIL.lostRace', 'DONE'],
          ends: 'invalid_grant.code_replay',
        },
        async () => {
          before(app.repositories.authorizationCodes, 'markUsed', () =>
            sql(
              'UPDATE authorization_codes SET used = true, used_at = $2 WHERE code = $1',
              [code, Date.now()]
            )
          );
          return redeem(code);
        }
      );
    });

    it('spends no code when the database cannot keep it', async () => {
      const code = await codeOf();

      await walk(
        {
          given: OPEN,
          events: ['REDEEM_CODE', 'DONE', 'FAIL.server'],
          ends: 'server_error.store',
        },
        async () => {
          const answer = await whileUpdatesFail('authorization_codes', () =>
            redeem(code)
          );
          expect(await codeIsSpent(code)).toBe(false);
          return answer;
        }
      );
    });

    it('fails when the family of a used code cannot be revoked', async () => {
      const code = await codeOf();
      const first = await redeem(code);
      expect(first.status).toBe(200);

      await walk(
        {
          given: { ...OPEN, code: 'used' },
          events: ['REDEEM_CODE', 'FAIL.server'],
          ends: 'server_error.store',
        },
        async () => {
          const answer = await whileUpdatesFail('refresh_tokens', () =>
            redeem(code)
          );
          expect(await tokenIsRevoked(first.body.refresh_token)).toBe(false);
          return answer;
        }
      );
    });

    it('treats a refresh token another request rotates first as used twice', async () => {
      const token = await refreshTokenOf();

      await walk(
        {
          given: OPEN,
          events: ['REFRESH_TOKEN', 'DONE', 'FAIL.lostRace', 'DONE'],
          ends: 'invalid_grant.replay',
        },
        async () => {
          before(app.repositories.refreshTokens, 'revokeIfActive', () =>
            sql(
              `UPDATE refresh_tokens SET revoked = true, revoked_at = $2, revoked_reason = 'rotated'
                WHERE token_hash = $1`,
              [createHash('sha256').update(token).digest('hex'), Date.now()]
            )
          );
          return refresh(token);
        }
      );
    });

    it('keeps a refresh token active when the database cannot rotate it', async () => {
      const token = await refreshTokenOf();

      await walk(
        {
          given: OPEN,
          events: ['REFRESH_TOKEN', 'DONE', 'FAIL.server'],
          ends: 'server_error.store',
        },
        async () => {
          const answer = await whileUpdatesFail('refresh_tokens', () =>
            refresh(token)
          );
          expect(await tokenIsRevoked(token)).toBe(false);
          return answer;
        }
      );
    });

    it('fails when the family of a rotated token cannot be revoked', async () => {
      const token = await refreshTokenOf();
      const first = await refresh(token);
      expect(first.status).toBe(200);

      await walk(
        {
          given: { ...OPEN, refresh: 'rotated' },
          events: ['REFRESH_TOKEN', 'FAIL.server'],
          ends: 'server_error.store',
        },
        async () => {
          const answer = await whileUpdatesFail('refresh_tokens', () =>
            refresh(token)
          );
          expect(await tokenIsRevoked(first.body.refresh_token)).toBe(false);
          return answer;
        }
      );
    });

    it('fails when a family whose consent lapsed cannot be ended', async () => {
      const token = await refreshTokenOf({ basis: 'administrative' });

      await walk(
        {
          given: { ...OPEN, refresh: 'consentLapsed' },
          events: ['REFRESH_TOKEN', 'FAIL.server'],
          ends: 'server_error.store',
        },
        async () => {
          const answer = await whileUpdatesFail('refresh_tokens', () =>
            refresh(token)
          );
          expect(await tokenIsRevoked(token)).toBe(false);
          return answer;
        }
      );
    });
  });

  describe('with the Authority Tree on', () => {
    serverWith({ DPOP_ENABLED: 'true', AUTHORITY_TREE_ENABLED: 'true' });

    const granted = 'https://api.flow.example';
    const treeId = '3b1f0c52-8d1e-4a7c-9f24-6c5d7e8f9a01';

    /** The client may use the audience of the tree again, and asks for a token. */
    async function refreshForGranted(
      token: string,
      headers?: Record<string, string>
    ) {
      await sql(
        'UPDATE oauth_clients SET audience = $1 WHERE realm_id = $2 AND client_id = $3',
        [JSON.stringify([granted]), realm.id, WEB]
      );
      return refresh(token, headers);
    }

    /** The first row of the tree in the ledger, as the code that started it left it. */
    async function recordRoot(): Promise<void> {
      const now = Date.now();
      await app.repositories.agentTokenLedger.insert({
        jti: randomUUID(),
        treeId,
        nodeId: randomUUID(),
        realmId: realm.id,
        userId,
        kind: 'root',
        clientId: WEB,
        scope: ['openid', 'profile'],
        aud: [granted],
        depth: 0,
        issuedAt: now - 60_000,
        expiresAt: now + 840_000,
      });
    }

    it('refuses a code whose client is suspended before it is spent, and keeps it (#1725)', async () => {
      const code = await codeOf({ agent: true });

      await walk(
        {
          given: OPEN,
          events: ['REDEEM_CODE', 'DONE', 'FAIL.treeRefused'],
          ends: 'invalid_grant.code_authority_tree_refused',
        },
        async () => {
          before(app.repositories.authorizationCodes, 'markUsed', () =>
            sql(
              'UPDATE oauth_clients SET suspended = true, suspended_at = $2 WHERE client_id = $1',
              [WEB, Date.now()]
            )
          );
          return redeem(code);
        }
      );

      const { rows } = await sql(
        `SELECT (SELECT count(*) FROM authorization_codes WHERE used)::int AS spent,
                (SELECT count(*) FROM refresh_tokens)::int AS refresh_tokens,
                (SELECT count(*) FROM agent_token_ledger)::int AS ledger`
      );
      expect(rows).toEqual([{ spent: 0, refresh_tokens: 0, ledger: 0 }]);
    });

    it('refuses an agent’s code from before its person ended every agent session, and spends it', async () => {
      await sql(
        'UPDATE oauth_clients SET is_agent = true WHERE realm_id = $1 AND client_id = $2',
        [realm.id, WEB]
      );
      const code = await codeOf();
      await sql(
        'UPDATE users SET agent_sessions_revoked_at = $1 WHERE id = $2',
        [Date.now(), userId]
      );

      await walk(
        {
          given: OPEN,
          events: ['REDEEM_CODE', 'DONE', 'FAIL.agentsEnded'],
          ends: 'invalid_grant.code_agent_sessions_ended',
        },
        async () => {
          const answer = await redeem(code);
          expect(await codeIsSpent(code)).toBe(true);
          return answer;
        }
      );
    });

    it('refuses a refresh token whose tree has ended, and keeps it', async () => {
      const token = await refreshTokenOf({
        tree: { id: treeId, aud: [granted] },
      });
      await recordRoot();
      await sql('UPDATE agent_token_ledger SET revoked_at = $1', [Date.now()]);

      await walk(
        {
          given: OPEN,
          events: ['REFRESH_TOKEN', 'DONE', 'FAIL.treeEnded'],
          ends: 'invalid_grant.authority_tree_ended',
        },
        async () => {
          const answer = await refreshForGranted(token);
          expect(await tokenIsRevoked(token)).toBe(false);
          return answer;
        }
      );
    });

    it('refuses a refresh token whose client lost every audience it was granted for, and keeps it', async () => {
      const token = await refreshTokenOf({
        tree: { id: treeId, aud: [granted] },
      });
      await recordRoot();

      await walk(
        {
          given: { ...OPEN, refresh: 'audienceNotGranted' },
          events: ['REFRESH_TOKEN'],
          ends: 'invalid_grant.audience_not_granted',
        },
        async () => {
          const answer = await refresh(token);
          expect(await tokenIsRevoked(token)).toBe(false);
          return answer;
        }
      );

      expect((await refreshForGranted(token)).status).toBe(200);
    });

    describe('when the answer of a refresh was lost (#1729)', () => {
      const LOST = { ...OPEN, refresh: 'rotated', secondUse: 'repeat' };
      let proofKey: DpopTestKey;

      beforeAll(async () => {
        proofKey = await dpopTestKey();
      });

      /** A refresh with a proof under the one key of these walks. */
      const refreshUnderKey = async (token: string) =>
        refreshForGranted(token, {
          dpop: await dpopProof(proofKey, {
            method: 'POST',
            url: `${defined(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'])}/oauth/token`,
          }),
        });

      /** An active refresh token of a tree. */
      async function tokenOfTree(): Promise<string> {
        await recordRoot();
        return refreshTokenOf({ tree: { id: treeId, aud: [granted] } });
      }

      /** One that was rotated under the key, and the refresh token of the answer that was lost. */
      async function rotated() {
        const token = await tokenOfTree();
        const first = await refreshUnderKey(token);
        expect(first.status).toBe(200);
        return { token, lost: first.body.refresh_token as string };
      }

      /** Whether the access token of the lost answer is revoked in the ledger, and why. */
      const revokeReasons = async () =>
        (
          await sql(
            'SELECT revoke_reason FROM agent_token_ledger WHERE revoked_at IS NOT NULL'
          )
        ).rows.map(({ revoke_reason: reason }) => reason);

      it('gives a new pair in place of the one nobody used', async () => {
        const { token, lost } = await rotated();

        await walk(
          {
            given: LOST,
            events: ['REFRESH_TOKEN', 'DONE', 'DONE', 'DONE'],
            ends: 'refresh_repeated',
          },
          async () => {
            const answer = await refreshUnderKey(token);
            expect(await tokenIsRevoked(lost)).toBe(true);
            expect(await tokenIsRevoked(answer.body.refresh_token)).toBe(false);
            expect(await revokeReasons()).toEqual(['refresh_repeated']);
            return answer;
          }
        );
      });

      it('gives one while the denylist cannot be written', async () => {
        const { token } = await rotated();

        await walk(
          {
            given: LOST,
            events: ['REFRESH_TOKEN', 'DONE', 'DONE', 'FAIL.unavailable'],
            ends: 'refresh_repeated',
          },
          async () => {
            vi.spyOn(app.redis, 'pipeline').mockImplementation(() => {
              throw new Error('Connection is closed.');
            });
            const answer = await refreshUnderKey(token);
            expect(await revokeReasons()).toEqual(['refresh_repeated']);
            return answer;
          }
        );
      });

      it('gives one to the request that lost the race for the token to its twin', async () => {
        const token = await tokenOfTree();

        await walk(
          {
            given: { ...OPEN, secondUse: 'repeat' },
            events: [
              'REFRESH_TOKEN',
              'DONE',
              'FAIL.lostRace',
              'DONE',
              'DONE',
              'DONE',
            ],
            ends: 'refresh_repeated',
          },
          async () => {
            before(app.repositories.refreshTokens, 'revokeIfActive', () =>
              refreshUnderKey(token)
            );
            return refreshUnderKey(token);
          }
        );
      });

      it('takes it for a replay when a token is made from the unused one meanwhile', async () => {
        const { token, lost } = await rotated();

        await walk(
          {
            given: LOST,
            events: ['REFRESH_TOKEN', 'DONE', 'FAIL.used', 'DONE'],
            ends: 'invalid_grant.replay',
          },
          async () => {
            const { agentTokenLedger } = app.repositories;
            before(agentTokenLedger, 'revokeUnusedRefresh', async () => {
              const { rows } = await sql(
                `SELECT jti FROM agent_token_ledger WHERE kind = 'refresh'`
              );
              const parent = defined(
                await agentTokenLedger.findByJti(realm.id, rows[0]?.jti)
              );
              await agentTokenLedger.insert({
                ...parent,
                jti: randomUUID(),
                nodeId: randomUUID(),
                kind: 'spawn',
                depth: 1,
                parentJti: parent.jti,
                parentNodeId: parent.nodeId,
              });
            });
            const answer = await refreshUnderKey(token);
            expect(await tokenIsRevoked(lost)).toBe(true);
            return answer;
          }
        );
      });

      it('refuses it in a tree that has ended, and keeps the live token', async () => {
        const { token, lost } = await rotated();
        await sql(
          `UPDATE agent_token_ledger SET revoked_at = $1 WHERE kind = 'root'`,
          [Date.now()]
        );

        await walk(
          {
            given: LOST,
            events: ['REFRESH_TOKEN', 'DONE', 'FAIL.treeEnded'],
            ends: 'invalid_grant.authority_tree_ended',
          },
          async () => {
            const answer = await refreshUnderKey(token);
            expect(await tokenIsRevoked(lost)).toBe(false);
            return answer;
          }
        );
      });

      it('leaves the lost pair as it was when the database cannot replace it', async () => {
        const { token, lost } = await rotated();

        await walk(
          {
            given: LOST,
            events: ['REFRESH_TOKEN', 'DONE', 'FAIL.server'],
            ends: 'server_error.store',
          },
          async () => {
            const answer = await whileUpdatesFail('refresh_tokens', () =>
              refreshUnderKey(token)
            );
            expect(await tokenIsRevoked(lost)).toBe(false);
            expect(await revokeReasons()).toEqual([]);
            return answer;
          }
        );
      });
    });
  });

  describe('with DPoP off', () => {
    serverWith({ DPOP_ENABLED: 'false' });

    it('refuses a code bound to a key', async () => {
      const code = await codeOf({ dpopKey: DPOP_KEY });

      await walk(
        {
          given: { ...OPEN, code: 'dpopOff' },
          events: ['REDEEM_CODE'],
          ends: 'invalid_grant.code_dpop_disabled',
        },
        async () => {
          const answer = await redeem(code);
          expect(await codeIsSpent(code)).toBe(false);
          return answer;
        }
      );
    });

    it('refuses a refresh token bound to a key', async () => {
      const token = await refreshTokenOf({ dpopKey: DPOP_KEY });

      await walk(
        {
          given: { ...OPEN, refresh: 'dpopOff' },
          events: ['REFRESH_TOKEN'],
          ends: 'invalid_grant.refresh_dpop_disabled',
        },
        async () => {
          const answer = await refresh(token);
          expect(await tokenIsRevoked(token)).toBe(false);
          return answer;
        }
      );
    });

    it('issues no token for the admin API, which only a bound one may name', async () => {
      await makeAdmin();
      const code = await codeOf({
        client: ADMIN,
        amr: ['pop'],
        scopes: ['openid'],
        resources: [ADMIN_API],
      });

      await walk(
        {
          given: {
            ...OPEN,
            method: 'assertion',
            issuance: 'adminAudienceDpopOff',
          },
          events: ['REDEEM_CODE'],
          ends: 'invalid_target.admin_token_without_dpop',
        },
        async () => redeem(code, await assertionOf(ADMIN))
      );
    });
  });
});
