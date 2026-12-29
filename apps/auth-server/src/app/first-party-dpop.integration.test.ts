import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../testing/admin-dpop';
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
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * DPOP AT THE AUTHORIZATION CHALLENGE ENDPOINT (ADR-017 Decisions 10 and 14,
 * phase F3; FiPA draft-04 §9.5.1 and §9.6.1, RFC 9449; #716), end to end
 * against real Postgres and Redis. It proves the issue's integration criteria:
 *
 * - A code bound to one key is not redeemed with a proof of another, and
 *   stays good for its own.
 * - An `auth_session` bound to a key needs a proof of it on every round.
 * - The access token carries `cnf.jkt` and `token_type` is `DPoP`; the refresh
 *   token stays bound to the client.
 * - A proof without a nonce is `use_dpop_nonce` with `DPoP-Nonce`, at the
 *   challenge endpoint and at the token endpoint, and spends nothing.
 * - A client whose operator switched DPoP off keeps Bearer tokens, and the
 *   boot names it; with `DPOP_ENABLED` off the boot names every
 *   `native_backend` client.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CHALLENGE = '/oauth/authorize-challenge';
const TOKEN = '/oauth/token';
const EMAIL = 'dpop-app-user@example.test';
const SCOPES = ['openid', 'email'];
const PASSWORD = stepUrn('password');
const END_USER_IP = '198.51.100.23';

/** A `native_backend` client with DPoP, the profile's default. */
const BOUND_ID = 'notes-backend';
/** A `native_backend` client whose operator switched DPoP off. */
const BEARER_ID = 'cli-backend';

/** pino's numeric level for `warn`. */
const PINO_WARN_LEVEL = 40;

interface LogLine {
  readonly level: number;
  readonly msg: string;
  readonly clientId?: string;
}

interface TokenAnswer {
  readonly access_token: string;
  readonly token_type: string;
  readonly refresh_token?: string;
}

describe('DPoP for native_backend clients (#716, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let clientKey: ClientAssertionKey;
  /** The `aud` of a client assertion and the base of a proof's `htu`: the realm's issuer. */
  let issuer = '';
  let log: LogLine[] = [];

  beforeAll(async () => {
    clientKey = await clientAssertionKey('native-key');
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    delete process.env['FIRST_PARTY_LOGIN_ENABLED'];
    delete process.env['DPOP_ENABLED'];
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  /** Boot the server afresh, recording what it logs from its first line on. */
  async function boot(dpopEnabled: boolean): Promise<void> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    await booted?.close();
    booted = undefined;
    const lines: LogLine[] = [];
    log = lines;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        FIRST_PARTY_LOGIN_ENABLED: 'true',
        DPOP_ENABLED: String(dpopEnabled),
      },
      {
        logStream: {
          write: (line) => void lines.push(JSON.parse(line) as LogLine),
        },
      }
    );
  }

  function server(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** The account, and the two operator-flagged `native_backend` clients. */
  async function seed(): Promise<void> {
    const app = server();
    await resetE2eState(app);
    await registerPasswordAccount(app, EMAIL);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    issuer = realm.issuer;
    for (const [clientId, dpopBoundAccessTokens] of [
      [BOUND_ID, true],
      [BEARER_ID, false],
    ] as const) {
      await app.repositories.oauthClients.create({
        realmId: realm.id,
        clientId,
        name: clientId,
        clientSecretHash: 'unused',
        redirectUris: ['https://notes.example.com/callback'],
        scopes: SCOPES,
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: clientJwks(clientKey),
        provisionedByOperator: true,
        dpopBoundAccessTokens,
      });
      // The operator flags it, as the seed manifest does: the repository
      // never writes a profile.
      await app.dbPool.query(
        `UPDATE oauth_clients
            SET first_party_profile = 'native_backend', first_party_reason = 'Our own app.',
                first_party_policy = '{"flows":["login"],"email_code_after_password":false,"pkce_required":true}'
          WHERE client_id = $1`,
        [clientId]
      );
    }
  }

  /** What a request proves: a key and the nonce its proof carries, or nothing. */
  interface Proving {
    readonly key: DpopTestKey;
    readonly nonce?: string;
  }

  /**
   * A form POST of `clientId`, with a fresh client assertion and, when it
   * proves a key, a fresh proof: the `jti` of each is good for one request.
   */
  async function post(
    path: string,
    clientId: string,
    form: Record<string, string>,
    proving?: Proving
  ): Promise<LightMyRequestResponse> {
    const assertion = await clientAssertionFields(clientKey, clientId, issuer, {
      ...(path === CHALLENGE
        ? { extra: { qauth_end_user_ip: END_USER_IP } }
        : {}),
    });
    const dpop =
      proving === undefined
        ? undefined
        : await dpopProof(proving.key, {
            method: 'POST',
            url: `${issuer}${path}`,
            claims: { nonce: proving.nonce },
          });
    return server().inject({
      method: 'POST',
      url: path,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...(dpop === undefined ? {} : { dpop }),
      },
      payload: new URLSearchParams({ ...assertion, ...form }).toString(),
    });
  }

  /** The authorization request of round 0, listing the password step, with `extra`. */
  function roundZero(challenge: string, extra: Record<string, string> = {}) {
    return {
      response_type: 'code',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      scope: SCOPES.join(' '),
      interaction_types_supported: PASSWORD,
      login_hint: EMAIL,
      ...extra,
    };
  }

  /** The eager password that makes round 0 a whole sign-in. */
  const EAGER = { qauth_interaction_type: PASSWORD, password: E2E_PASSWORD };

  function expectRefusal(
    response: LightMyRequestResponse,
    error: string
  ): void {
    expect(response.statusCode, response.body).toBe(400);
    expect((response.json() as { error: string }).error).toBe(error);
    expect(response.headers['cache-control']).toBe('no-store');
  }

  /** The nonce an answer hands on. */
  function nonceOf(response: LightMyRequestResponse): string {
    const nonce = response.headers['dpop-nonce'];
    expect(nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
    return nonce as string;
  }

  /** The nonce the server gives a proof that carries none. */
  async function freshNonce(key: DpopTestKey): Promise<string> {
    const asked = await post(
      CHALLENGE,
      BOUND_ID,
      roundZero(pkcePair().challenge),
      { key }
    );
    expectRefusal(asked, 'use_dpop_nonce');
    return nonceOf(asked);
  }

  /** A code of a whole sign-in in one round, and the PKCE verifier it is bound to. */
  async function signIn(
    clientId: string,
    proving?: Proving
  ): Promise<{ readonly code: string; readonly verifier: string }> {
    const pkce = pkcePair();
    const answer = await post(
      CHALLENGE,
      clientId,
      roundZero(pkce.challenge, EAGER),
      proving
    );
    expect(answer.statusCode, answer.body).toBe(200);
    const { authorization_code: code } = answer.json() as {
      authorization_code: string;
    };
    return { code, verifier: pkce.verifier };
  }

  function redeem(
    clientId: string,
    grant: { readonly code: string; readonly verifier: string },
    proving?: Proving
  ): Promise<LightMyRequestResponse> {
    return post(
      TOKEN,
      clientId,
      {
        grant_type: 'authorization_code',
        code: grant.code,
        code_verifier: grant.verifier,
      },
      proving
    );
  }

  function refresh(
    clientId: string,
    refreshToken: string | undefined,
    proving?: Proving
  ): Promise<LightMyRequestResponse> {
    if (refreshToken === undefined)
      throw new Error('the grant gave no refresh token');
    return post(
      TOKEN,
      clientId,
      { grant_type: 'refresh_token', refresh_token: refreshToken },
      proving
    );
  }

  async function reasons(event: string): Promise<unknown[]> {
    const { rows } = await server().dbPool.query<{ data: { reason?: string } }>(
      'SELECT data FROM events WHERE type = $1 ORDER BY seq',
      [`urn:qauth:event:${event}:v1-rc.0`]
    );
    return rows.map((row) => row.data.reason);
  }

  /** The clients the boot warned are not DPoP-bound, in no order. */
  function namedAtBoot(): string[] {
    return log
      .filter((line) => line.msg.includes('is not DPoP-bound'))
      .map((line) => {
        expect(line.level).toBe(PINO_WARN_LEVEL);
        expect(line.msg).toContain(`"${line.clientId}"`);
        return line.clientId as string;
      })
      .sort();
  }

  describe('with DPOP_ENABLED on', () => {
    beforeAll(async () => {
      if (dockerUp) await boot(true);
    }, 120_000);

    beforeEach(async () => {
      if (dockerUp) await seed();
    }, 120_000);

    it('redeems a code only with a proof of the key it is bound to, and binds the access token to it', async () => {
      const [keyA, keyB] = await Promise.all([dpopTestKey(), dpopTestKey()]);
      const nonce = await freshNonce(keyA);
      const grant = await signIn(BOUND_ID, { key: keyA, nonce });

      expectRefusal(
        await redeem(BOUND_ID, grant, { key: keyB, nonce }),
        'invalid_dpop_proof'
      );
      expectRefusal(await redeem(BOUND_ID, grant), 'invalid_dpop_proof');

      // Neither spent the code: its own key redeems it.
      const redeemed = await redeem(BOUND_ID, grant, { key: keyA, nonce });
      expect(redeemed.statusCode, redeemed.body).toBe(200);
      const tokens = redeemed.json() as TokenAnswer;
      expect(tokens.token_type).toBe('DPoP');
      expect(decodeJwtClaims(tokens.access_token)['cnf']).toEqual({
        jkt: keyA.thumbprint,
      });

      // The refresh token is the client's, not the key's (RFC 9449 §5): the
      // backend may move to another key, and still needs a proof.
      expectRefusal(
        await refresh(BOUND_ID, tokens.refresh_token),
        'invalid_dpop_proof'
      );
      const rotated = await refresh(BOUND_ID, tokens.refresh_token, {
        key: keyB,
        nonce,
      });
      expect(rotated.statusCode, rotated.body).toBe(200);
      const next = rotated.json() as TokenAnswer;
      expect(next.token_type).toBe('DPoP');
      expect(decodeJwtClaims(next.access_token)['cnf']).toEqual({
        jkt: keyB.thumbprint,
      });
    });

    it('needs a proof of the auth_session’s key on every round, and a refused one takes nothing', async () => {
      const [keyA, keyB] = await Promise.all([dpopTestKey(), dpopTestKey()]);
      const nonce = await freshNonce(keyA);
      const pkce = pkcePair();
      const first = await post(CHALLENGE, BOUND_ID, roundZero(pkce.challenge), {
        key: keyA,
        nonce,
      });
      expect(first.statusCode, first.body).toBe(403);
      const { auth_session: handle } = first.json() as { auth_session: string };
      const answer = { auth_session: handle, ...EAGER };

      expectRefusal(
        await post(CHALLENGE, BOUND_ID, answer),
        'invalid_dpop_proof'
      );
      expectRefusal(
        await post(CHALLENGE, BOUND_ID, answer, { key: keyB, nonce }),
        'invalid_dpop_proof'
      );
      expect(await reasons('authorize_challenge.request_rejected')).toEqual([
        'dpop_nonce_required',
        'dpop_missing_proof',
        'dpop_key_mismatch',
      ]);

      // The same handle still goes on with the key round 0 proved.
      const last = await post(CHALLENGE, BOUND_ID, answer, {
        key: keyA,
        nonce,
      });
      expect(last.statusCode, last.body).toBe(200);
      const { authorization_code: code } = last.json() as {
        authorization_code: string;
      };
      const redeemed = await redeem(
        BOUND_ID,
        { code, verifier: pkce.verifier },
        { key: keyA, nonce }
      );
      expect(redeemed.statusCode, redeemed.body).toBe(200);
    });

    it('answers a proof without a nonce use_dpop_nonce with DPoP-Nonce at both endpoints, and spends nothing', async () => {
      const key = await dpopTestKey();
      const pkce = pkcePair();
      const asked = await post(
        CHALLENGE,
        BOUND_ID,
        roundZero(pkce.challenge, EAGER),
        { key }
      );
      expectRefusal(asked, 'use_dpop_nonce');

      // The nonce it gave is good, and the answer hands the next one on.
      const answered = await post(
        CHALLENGE,
        BOUND_ID,
        roundZero(pkce.challenge, EAGER),
        {
          key,
          nonce: nonceOf(asked),
        }
      );
      expect(answered.statusCode, answered.body).toBe(200);
      const nonce = nonceOf(answered);
      const { authorization_code: code } = answered.json() as {
        authorization_code: string;
      };
      const grant = { code, verifier: pkce.verifier };

      const atToken = await redeem(BOUND_ID, grant, { key });
      expectRefusal(atToken, 'use_dpop_nonce');
      expect(nonceOf(atToken)).toEqual(expect.any(String));
      const stale = await redeem(BOUND_ID, grant, {
        key,
        nonce: 'n'.repeat(43),
      });
      expectRefusal(stale, 'use_dpop_nonce');

      const redeemed = await redeem(BOUND_ID, grant, { key, nonce });
      expect(redeemed.statusCode, redeemed.body).toBe(200);
      nonceOf(redeemed);
    });

    it('leaves a client switched off on Bearer tokens, and names it alone at boot', async () => {
      const grant = await signIn(BEARER_ID);
      const redeemed = await redeem(BEARER_ID, grant);
      expect(redeemed.statusCode, redeemed.body).toBe(200);
      const tokens = redeemed.json() as TokenAnswer;
      expect(tokens.token_type).toBe('Bearer');
      expect(decodeJwtClaims(tokens.access_token)).not.toHaveProperty('cnf');

      // The clients are stored now: the next boot reads them.
      await boot(true);
      expect(namedAtBoot()).toEqual([BEARER_ID]);
    }, 120_000);
  });

  describe('with DPOP_ENABLED off', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await boot(false);
      await seed();
      await boot(false);
    }, 240_000);

    it('names every native_backend client at boot', () => {
      expect(namedAtBoot()).toEqual([BEARER_ID, BOUND_ID].sort());
    });

    it('refuses a DPoP header at the endpoint, and issues Bearer tokens', async () => {
      const key = await dpopTestKey();
      const refused = await post(
        CHALLENGE,
        BOUND_ID,
        roundZero(pkcePair().challenge, EAGER),
        {
          key,
        }
      );
      expectRefusal(refused, 'invalid_request');
      expect(await reasons('authorize_challenge.request_rejected')).toEqual([
        'unsupported_header',
      ]);

      const redeemed = await redeem(BOUND_ID, await signIn(BOUND_ID));
      expect(redeemed.statusCode, redeemed.body).toBe(200);
      expect((redeemed.json() as TokenAnswer).token_type).toBe('Bearer');
    });
  });
});
