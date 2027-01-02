import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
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
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { AUTHORIZATION_CODE_TTL_MS } from './constants/security';
import {
  type AuthorizationCodeGrant,
  type ChallengeAuthorizationCodeGrant,
  mintAuthorizationCode,
  PkceChallengeRequiredError,
} from './helpers/authorization-code';

/**
 * CODES OF THE AUTHORIZATION CHALLENGE ENDPOINT (ADR-017 Decisions 2 and 10,
 * #664), end to end against real Postgres and Redis.
 *
 * The suite mints codes the way the endpoint's rounds do (#665): through
 * `mintAuthorizationCode`, with the grant a password sign-in, a registration
 * or a reset gives. It proves the issue's integration criteria:
 *
 * - A challenge code lives 60 seconds; a browser code keeps
 *   `AUTHORIZATION_CODE_TTL_MS`.
 * - The token request takes an absent `redirect_uri` for a challenge code,
 *   the challenge request's own when it carried one, and refuses another
 *   value; a browser code without `redirect_uri` still fails.
 * - Tokens from a password challenge carry `amr: ["pwd"]` and `auth_time`,
 *   and keep them after a refresh; tokens from a registration or a reset
 *   carry neither.
 * - With `pkce_required` false a code is minted without PKCE and redeemed
 *   without a `code_verifier`, bound only to the client; a client that keeps
 *   PKCE gets no such code; and a boot warning names the client.
 *
 * The CHECKs of migration 0109 are proved by
 * `libs/infra/db/src/lib/schema/migration-0109.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const EMAIL = 'challenge-codes@example.test';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const SCOPES = ['openid', 'email'];

/** A `native_backend` client that keeps PKCE, the default. */
const NATIVE_ID = 'notes-backend';
/** A `native_backend` client whose operator set `pkce_required: false`. */
const PKCE_OFF_ID = 'cli-backend';
const CALLBACK = 'https://notes.example.com/callback';
const APP_CALLBACK = 'com.example.notes:/callback';

/** When the user signed in, for the grant of a password sign-in. */
const AUTH_TIME = Date.UTC(2026, 11, 1, 9, 30, 15, 250);
/** The `auth_time` claim of that sign-in, in seconds. */
const AUTH_TIME_CLAIM = Math.floor(AUTH_TIME / 1000);

/** The decoded tokens of a token response. */
interface IssuedTokens {
  readonly access: Record<string, unknown>;
  readonly id?: Record<string, unknown>;
  readonly refreshToken?: string;
}

describe('codes of the authorization challenge endpoint (#664, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let nativeKey: ClientAssertionKey;
  let pkceOffKey: ClientAssertionKey;
  /** The `aud` of a client assertion: the realm's issuer. */
  let audience = '';
  let realmId = '';
  let userId = '';
  /** `oauth_clients.id` of each client, by `client_id`. */
  const clientRows = new Map<string, string>();

  beforeAll(async () => {
    nativeKey = await clientAssertionKey('native-key');
    pkceOffKey = await clientAssertionKey('pkce-off-key');
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    booted = await bootAuthServer(baseEnvironment(infra, jwt));
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await seed(booted.app);
  }, 120_000);

  afterEach(() => {
    vi.useRealTimers();
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * A clean state: the account, and two operator-flagged `native_backend`
   * clients that authenticate with `private_key_jwt`, one that keeps PKCE and
   * one whose operator switched it off, each with a remembered consent so a
   * code buys a refresh token too.
   */
  async function seed(app: FastifyInstance): Promise<void> {
    await resetE2eState(app);
    userId = await registerPasswordAccount(app, EMAIL);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    realmId = realm.id;
    audience = realm.issuer;
    clientRows.clear();
    for (const [clientId, key, pkceRequired] of [
      [NATIVE_ID, nativeKey, true],
      [PKCE_OFF_ID, pkceOffKey, false],
    ] as const) {
      const client = await app.repositories.oauthClients.create({
        realmId: realm.id,
        clientId,
        clientSecretHash: 'unused',
        name: clientId,
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: clientJwks(key),
        redirectUris: [CALLBACK, APP_CALLBACK],
        scopes: SCOPES,
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        provisionedByOperator: true,
      });
      clientRows.set(clientId, client.id);
      // The operator flags it (ADR-017 Decision 2), as the seed manifest
      // does: the repository never writes a profile.
      await app.dbPool.query(
        `UPDATE oauth_clients
            SET first_party_profile = 'native_backend', first_party_reason = 'The notes app.',
                first_party_policy = $2::jsonb
          WHERE id = $1`,
        [
          client.id,
          JSON.stringify({
            flows: ['login', 'register', 'reset'],
            email_code_after_password: false,
            pkce_required: pkceRequired,
          }),
        ]
      );
      await app.repositories.oauthConsents.upsertGrant(
        realm.id,
        userId,
        client.id,
        SCOPES
      );
    }
  }

  function rowOf(clientId: string): string {
    const row = clientRows.get(clientId);
    if (row === undefined) throw new Error(`no client ${clientId}`);
    return row;
  }

  /**
   * The grant of a password sign-in at the authorization challenge endpoint
   * for `clientId`, PKCE-bound to `challenge`, with no browser session.
   */
  function challengeGrant(
    clientId: string,
    challenge: string | null,
    overrides: Partial<ChallengeAuthorizationCodeGrant> = {}
  ): ChallengeAuthorizationCodeGrant {
    return {
      issuedVia: 'authorization_challenge',
      realmId,
      oauthClientId: rowOf(clientId),
      userId,
      challengeRedirectUri: null,
      codeChallenge: challenge,
      codeChallengeMethod: challenge === null ? null : 'S256',
      scopes: SCOPES,
      resource: [],
      nonce: null,
      state: null,
      authTime: AUTH_TIME,
      amr: ['pwd'],
      upstream: null,
      assuranceLevel: null,
      sessionExpiresAt: null,
      dpopJkt: null,
      remembered: true,
      agentClient: false,
      agentTask: null,
      consentBasis: 'user',
      spawnAudience: null,
      agentId: null,
      session: null,
      ...overrides,
    };
  }

  /** Mint `grant`'s code. */
  async function mint(grant: AuthorizationCodeGrant): Promise<string> {
    const minted = await mintAuthorizationCode(server(), grant);
    if (minted === 'session_ended') throw new Error('no session ended here');
    return minted.code;
  }

  /** The members that authenticate `clientId` at the token endpoint. */
  function asClient(clientId: string): Promise<Record<string, string>> {
    return clientAssertionFields(
      clientId === PKCE_OFF_ID ? pkceOffKey : nativeKey,
      clientId,
      audience
    );
  }

  /** A token request of `clientId` with `form`. */
  async function tokenRequest(
    clientId: string,
    form: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    return server().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        ...form,
        ...(await asClient(clientId)),
      }).toString(),
    });
  }

  /** The code exchange of `clientId`: `code`, and `extra` (a verifier, a redirect URI). */
  function exchange(
    clientId: string,
    code: string,
    extra: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return tokenRequest(clientId, {
      grant_type: 'authorization_code',
      code,
      ...extra,
    });
  }

  /** The decoded tokens of a successful token response. */
  function tokensOf(response: LightMyRequestResponse): IssuedTokens {
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json() as {
      access_token: string;
      id_token?: string;
      refresh_token?: string;
    };
    return {
      access: decodeJwtClaims(body.access_token),
      ...(body.id_token === undefined
        ? {}
        : { id: decodeJwtClaims(body.id_token) }),
      ...(body.refresh_token === undefined
        ? {}
        : { refreshToken: body.refresh_token }),
    };
  }

  /** A refresh of `clientId`'s `refreshToken`. */
  async function refresh(
    clientId: string,
    refreshToken: string
  ): Promise<IssuedTokens> {
    return tokensOf(
      await tokenRequest(clientId, {
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
      })
    );
  }

  /** Expect a 400 `invalid_grant`. */
  function expectInvalidGrant(response: LightMyRequestResponse): void {
    expect(response.statusCode, response.body).toBe(400);
    expect(response.json()).toMatchObject({ error: 'invalid_grant' });
  }

  /** The stored row of `code`. */
  async function codeRow(
    code: string
  ): Promise<Record<string, unknown> | undefined> {
    const { rows } = await server().dbPool.query(
      'SELECT * FROM authorization_codes WHERE code = $1',
      [code]
    );
    return rows[0];
  }

  describe('its life', () => {
    it('lives 60 seconds, where a browser code keeps AUTHORIZATION_CODE_TTL_MS', async () => {
      const start = Date.now();
      vi.setSystemTime(start);
      const stale = pkcePair();
      const lateCode = await mint(challengeGrant(NATIVE_ID, stale.challenge));
      const timely = pkcePair();
      const timelyCode = await mint(
        challengeGrant(NATIVE_ID, timely.challenge)
      );
      const browser = await mint({
        ...challengeGrant(NATIVE_ID, pkcePair().challenge),
        issuedVia: 'authorize',
        redirectUri: CALLBACK,
        codeChallengeMethod: 'S256',
      } as AuthorizationCodeGrant);

      const late = await codeRow(lateCode);
      expect(late).toMatchObject({
        issued_via: 'authorization_challenge',
        redirect_uri: null,
      });
      expect(Number(late?.['expires_at'])).toBe(start + 60_000);
      const browserRow = await codeRow(browser);
      expect(browserRow).toMatchObject({
        issued_via: 'authorize',
        redirect_uri: CALLBACK,
      });
      expect(Number(browserRow?.['expires_at'])).toBe(
        start + AUTHORIZATION_CODE_TTL_MS
      );

      vi.setSystemTime(start + 59_000);
      tokensOf(
        await exchange(NATIVE_ID, timelyCode, {
          code_verifier: timely.verifier,
        })
      );

      vi.setSystemTime(start + 60_001);
      expectInvalidGrant(
        await exchange(NATIVE_ID, lateCode, { code_verifier: stale.verifier })
      );
    });
  });

  describe('the token request’s redirect_uri (Decision 10)', () => {
    it('takes a challenge code without redirect_uri', async () => {
      const pkce = pkcePair();
      const code = await mint(challengeGrant(NATIVE_ID, pkce.challenge));

      tokensOf(
        await exchange(NATIVE_ID, code, { code_verifier: pkce.verifier })
      );
    });

    it.each([
      ['the redirect URI the client registered', CALLBACK],
      ['another redirect URI', 'https://notes.example.com/elsewhere'],
    ])(
      'refuses a challenge code presented with %s when its challenge request carried none, and redeems it after',
      async (_label, redirectUri) => {
        const pkce = pkcePair();
        const code = await mint(challengeGrant(NATIVE_ID, pkce.challenge));

        expectInvalidGrant(
          await exchange(NATIVE_ID, code, {
            code_verifier: pkce.verifier,
            redirect_uri: redirectUri,
          })
        );
        // Refused before it was spent: the right request still redeems it.
        tokensOf(
          await exchange(NATIVE_ID, code, { code_verifier: pkce.verifier })
        );
      }
    );

    it('takes the challenge request’s own redirect_uri absent or identical, and refuses any other', async () => {
      const grant = { challengeRedirectUri: APP_CALLBACK };
      const absent = pkcePair();
      const absentCode = await mint(
        challengeGrant(NATIVE_ID, absent.challenge, grant)
      );
      const same = pkcePair();
      const sameCode = await mint(
        challengeGrant(NATIVE_ID, same.challenge, grant)
      );
      const other = pkcePair();
      const otherCode = await mint(
        challengeGrant(NATIVE_ID, other.challenge, grant)
      );
      expect(await codeRow(absentCode)).toMatchObject({
        redirect_uri: null,
        challenge_redirect_uri: APP_CALLBACK,
      });

      tokensOf(
        await exchange(NATIVE_ID, absentCode, {
          code_verifier: absent.verifier,
        })
      );
      tokensOf(
        await exchange(NATIVE_ID, sameCode, {
          code_verifier: same.verifier,
          redirect_uri: APP_CALLBACK,
        })
      );
      expectInvalidGrant(
        await exchange(NATIVE_ID, otherCode, {
          code_verifier: other.verifier,
          redirect_uri: CALLBACK,
        })
      );
    });

    it('still refuses a browser code without redirect_uri, and redeems it with its own', async () => {
      const pkce = pkcePair();
      const code = await mint({
        ...challengeGrant(NATIVE_ID, pkce.challenge),
        issuedVia: 'authorize',
        redirectUri: CALLBACK,
        codeChallengeMethod: 'S256',
      } as AuthorizationCodeGrant);

      const refused = await exchange(NATIVE_ID, code, {
        code_verifier: pkce.verifier,
      });
      expect(refused.statusCode, refused.body).toBe(400);
      expect(refused.json()).toEqual({
        error: 'invalid_grant',
        error_description: 'redirect_uri is required for this code',
      });

      tokensOf(
        await exchange(NATIVE_ID, code, {
          code_verifier: pkce.verifier,
          redirect_uri: CALLBACK,
        })
      );
    });
  });

  describe('amr and auth_time (Decision 10; RFC 8176, RFC 9068 §2.2.1)', () => {
    it('puts amr ["pwd"] and auth_time of a password challenge on both tokens, and keeps them after refreshes', async () => {
      const pkce = pkcePair();
      const code = await mint(challengeGrant(NATIVE_ID, pkce.challenge));

      const issued = tokensOf(
        await exchange(NATIVE_ID, code, { code_verifier: pkce.verifier })
      );

      const claims = { sub: userId, auth_time: AUTH_TIME_CLAIM, amr: ['pwd'] };
      expect(issued.id).toMatchObject(claims);
      expect(issued.access).toMatchObject(claims);
      expect(issued.refreshToken).toBeDefined();
      const first = await refresh(NATIVE_ID, issued.refreshToken as string);
      expect(first.access).toMatchObject(claims);
      const second = await refresh(NATIVE_ID, first.refreshToken as string);
      expect(second.access).toMatchObject(claims);
    });

    it.each(['registration', 'reset'] as const)(
      'gives the tokens of a %s neither amr nor auth_time, after refreshes too',
      async (logoutOnly) => {
        const pkce = pkcePair();
        const sessionEnd = Date.now() + 24 * 60 * 60_000;
        const code = await mint(
          challengeGrant(NATIVE_ID, pkce.challenge, {
            authTime: null,
            amr: null,
            sessionExpiresAt: sessionEnd,
            session: {
              realmId,
              logoutOnly,
              expiresAt: sessionEnd,
              ipAddress: null,
              userAgent: null,
            },
          })
        );
        expect(await codeRow(code)).toMatchObject({
          auth_time: null,
          amr: null,
        });

        const issued = tokensOf(
          await exchange(NATIVE_ID, code, { code_verifier: pkce.verifier })
        );

        for (const token of [issued.id, issued.access]) {
          expect(token).toMatchObject({ sub: userId });
          expect(token).not.toHaveProperty('amr');
          expect(token).not.toHaveProperty('auth_time');
        }
        const refreshed = await refresh(
          NATIVE_ID,
          issued.refreshToken as string
        );
        expect(refreshed.access).not.toHaveProperty('amr');
        expect(refreshed.access).not.toHaveProperty('auth_time');
      }
    );
  });

  describe('a client whose operator set pkce_required false (Decision 2, question 11)', () => {
    it('gets a code bound only to the client: redeemed without a code_verifier, by that client alone', async () => {
      const code = await mint(challengeGrant(PKCE_OFF_ID, null));
      expect(await codeRow(code)).toMatchObject({
        issued_via: 'authorization_challenge',
        code_challenge: null,
      });

      // Another client holding the code gets nothing for it.
      expectInvalidGrant(await exchange(NATIVE_ID, code));
      // A verifier against a code with no challenge is a downgrade.
      expectInvalidGrant(
        await exchange(PKCE_OFF_ID, code, {
          code_verifier: pkcePair().verifier,
        })
      );

      const issued = tokensOf(await exchange(PKCE_OFF_ID, code));
      expect(issued.access).toMatchObject({ sub: userId, amr: ['pwd'] });
      // Once: a second redemption is refused.
      expectInvalidGrant(await exchange(PKCE_OFF_ID, code));
    });

    it('gets no code without PKCE for a client that keeps it, and nothing is written', async () => {
      const count = async () =>
        (
          await server().dbPool.query(
            'SELECT count(*)::int AS n FROM authorization_codes'
          )
        ).rows[0] as { n: number };
      const before = await count();

      await expect(
        mintAuthorizationCode(server(), challengeGrant(NATIVE_ID, null))
      ).rejects.toBeInstanceOf(PkceChallengeRequiredError);
      expect(await count()).toEqual(before);
    });

    it('refuses a code once the operator switched PKCE back on', async () => {
      const code = await mint(challengeGrant(PKCE_OFF_ID, null));
      await server().dbPool.query(
        `UPDATE oauth_clients SET first_party_policy = jsonb_set(first_party_policy, '{pkce_required}', 'true')
          WHERE id = $1`,
        [rowOf(PKCE_OFF_ID)]
      );

      expectInvalidGrant(await exchange(PKCE_OFF_ID, code));
    });

    it('answers a browser code or a PKCE-bound challenge code presented without a code_verifier as the schema always did', async () => {
      const browser = await mint({
        ...challengeGrant(PKCE_OFF_ID, pkcePair().challenge),
        issuedVia: 'authorize',
        redirectUri: CALLBACK,
        codeChallengeMethod: 'S256',
      } as AuthorizationCodeGrant);
      const challenge = await mint(
        challengeGrant(PKCE_OFF_ID, pkcePair().challenge)
      );

      for (const [code, extra] of [
        [browser, { redirect_uri: CALLBACK }],
        [challenge, {}],
        ['no-such-code', {}],
      ] as const) {
        const refused = await exchange(PKCE_OFF_ID, code, extra);
        expect(refused.statusCode, refused.body).toBe(400);
        const body = refused.json() as {
          error: string;
          error_description?: string;
        };
        expect(body.error).toBe('invalid_request');
        expect(body.error_description).toContain('code_verifier');
      }
    });

    it('is named by a warning at boot, and a client that keeps PKCE is not', async () => {
      if (!infra || !jwt) throw new Error('infrastructure not started');
      const lines: string[] = [];
      await booted?.close();
      booted = undefined;
      booted = await bootAuthServer(baseEnvironment(infra, jwt), {
        logStream: { write: (line: string) => void lines.push(line) },
      });

      const warnings = lines
        .map(
          (line) =>
            JSON.parse(line) as {
              level: number;
              msg: string;
              clientId?: string;
            }
        )
        .filter((entry) => entry.msg.includes('pkce_required false'));
      expect(warnings).toEqual([
        expect.objectContaining({
          level: 40,
          clientId: PKCE_OFF_ID,
          realm: E2E_REALM_NAME,
          msg: expect.stringContaining(`the client "${PKCE_OFF_ID}"`),
        }),
      ]);
      // DPOP_ENABLED is off here, so the DPoP warning names both clients (#716).
      const others = lines.filter(
        (line) => !line.includes('is not DPoP-bound')
      );
      expect(others.join('\n')).not.toContain(`"${NATIVE_ID}"`);
    });
  });
});
