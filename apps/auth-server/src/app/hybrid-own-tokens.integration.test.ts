import { jwsSigningInputDigest } from '@qauth-labs/core-crypto';
import { createRealmKey } from '@qauth-labs/fastify-plugin-signer';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
  truncateDomainTablesStatement,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { decodeProtectedHeader } from 'jose';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  ensureTokenClient,
  signTestAccessToken,
} from '../testing/access-tokens';
import {
  allowConsentStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  leadsToCeremonyPage,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  API_FAMILY_AUDIENCES,
  API_FAMILY_PREFIXES,
  API_FAMILY_SCOPES,
} from './api-conventions/families';
import { REDIS_KEYS } from './constants/redis-keys';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE SERVER CHECKS THE ML-DSA-87 HALF OF ITS OWN TOKENS (ADR-005, issue
 * #1187), against a real Postgres and Redis.
 *
 * With HYBRID_SIGNING_ENABLED on, every place where the server checks an
 * access token it issued requires the token's ML-DSA-87 half: introspection,
 * revocation, the developer API, token exchange (`subject_token` and
 * `actor_token`) and the admin API's authority check. A token that verifies under its classical
 * key alone is refused on each of them, in each of the four forms a downgrade
 * takes:
 *
 * - minted with the realm's classical key alone: no `pqc_alg`, no stored
 *   signature. A token issued while the realm was classical, before the
 *   switch, looks exactly like this one;
 * - a real hybrid token whose stored signature is gone;
 * - a real hybrid token with another token's stored signature under its
 *   digest (ADR-022 §2, #1232);
 * - a real hybrid token whose stored signature was tampered with.
 *
 * A real hybrid token, as the token endpoint issues it, works on every one of
 * them. With hybrid signing off, the same classical-only token is accepted
 * everywhere, as before.
 *
 * A plain ML-DSA token (#1241) has no second signature to require. The server
 * takes one only where every audience of it is a registered resource in force
 * that asks for its algorithm (#1850): anywhere else, the realm's plain ML-DSA
 * key alone would make a token for every API of the server.
 *
 * No admin operation is needed to reach the authority check, so the suite
 * adds the probe route of `admin-authority.integration.test.ts`: the admin
 * family's guard with the admin issuer rule, then `resolveAdminAuthority`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
// The default (#1195): the realm's generated set is P-384, ML-DSA-87 and
// SLH-DSA-SHA2-128f.
const HYBRID = { HYBRID_SIGNING_ENABLED: 'true' };
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const MACHINE_ID = 'own-token-machine';
const MACHINE_SECRET = 'own-token-machine-secret-of-sufficient-length';
const AGENT_ID = 'own-token-agent';
const AGENT_SECRET = 'own-token-agent-secret-of-sufficient-length-42';
const AGENT_REDIRECT_URI = 'https://agent.example.com/callback';
const AGENT_SCOPES = ['openid', 'notes:read'];
const ADMIN = API_FAMILY_AUDIENCES.admin;
const PROBE_PATH = '/admin/v1-rc.0/realms/:realmId/probe';
const ACCOUNT = API_FAMILY_AUDIENCES.account;
// An agent whose id is a registered resource too, so that a token for the
// resource is one the agent may exchange. No https URL: that would name a
// client metadata document (CIMD).
const PQ_AGENT_ID = 'urn:example:own-token-pq-agent';
const PQ_AGENT_SECRET = 'own-token-pq-agent-secret-of-sufficient-length';

/** The claims an access token is minted with, as `signAccessToken` takes them. */
type AccessTokenClaims = Parameters<
  FastifyInstance['jwtUtils']['signAccessToken']
>[1];

/** A token that verifies under its classical key, and the downgrade it stands for. */
interface Downgrade {
  readonly name: string;
  readonly token: string;
}

/** The claims of `token` to mint a twin with: same subject, client, audience and scope. */
function claimsOf(token: string): AccessTokenClaims {
  const claims = decodeJwtClaims(token);
  return {
    sub: String(claims['sub']),
    clientId: String(claims['client_id']),
    ...(claims['aud'] === undefined
      ? {}
      : { aud: claims['aud'] as string | string[] }),
    ...(typeof claims['scope'] === 'string' ? { scope: claims['scope'] } : {}),
  };
}

function jtiOf(token: string): string {
  return String(decodeJwtClaims(token)['jti']);
}

/** Where issuance keeps `token`'s ML-DSA-87 signature: under its digest (ADR-022 §2, #1232). */
function pqcSignatureKey(token: string): string {
  return REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(token));
}

describe('the server checks the ML-DSA-87 half of its own tokens (#1187)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  /** The variables of a deployment with no key variable (the store holds the keys), plus `extra`. */
  function noKeyVariables(
    extra: Record<string, string> = {}
  ): Record<string, string> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    const environment = { ...baseEnvironment(infra, jwt), ...extra };
    delete environment['JWT_PRIVATE_KEY'];
    delete environment['JWT_PUBLIC_KEY'];
    return environment;
  }

  /**
   * Boot a first deployment with `extra`, on an empty database: with hybrid
   * signing on, the key boot step generates the realm's hybrid pair. Seeds the
   * clients every test uses.
   */
  async function bootFresh(extra: Record<string, string>): Promise<void> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    await booted?.close();
    booted = undefined;
    const throwaway = await bootAuthServer(baseEnvironment(infra, jwt));
    await throwaway.app.dbPool.query(truncateDomainTablesStatement());
    await throwaway.app.redis.flushdb();
    await throwaway.close();

    await boot(extra);
    await seedClients();
  }

  /** Boot with `extra` and the admin probe route, on the databases as they are. */
  async function boot(extra: Record<string, string>): Promise<void> {
    await booted?.close();
    booted = undefined;
    booted = await bootAuthServer(noKeyVariables(extra), {
      // Imported from the module registry the booted app loaded (the harness
      // resets it per boot), so the errors are the classes its handler knows.
      routes: async (scope) => {
        const { requireFamilyToken } = await import('./helpers/family-token');
        const {
          adminAuthorityError,
          adminIssuerResolver,
          resolveAdminAuthority,
        } = await import('./helpers/admin-authority');
        scope.get<{ Params: { realmId: string } }>(
          PROBE_PATH,
          {
            preHandler: requireFamilyToken('admin', {
              issuerResolver: adminIssuerResolver(),
              subjects: ['user'],
            }),
            config: { surface: 'api' },
          },
          async (request) => {
            const claims = request.jwtPayload;
            if (claims?.iss === undefined)
              throw new Error('the guard set no claims');
            const authority = await resolveAdminAuthority(request.server, {
              iss: claims.iss,
              sub: claims.sub,
              scopes: claims.scope,
              targetRealmId: request.params.realmId,
            });
            if (!authority.allowed)
              throw adminAuthorityError(
                authority.refusal,
                request.params.realmId
              );
            return { realm: authority.targetRealm.id };
          }
        );
      },
    });
  }

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function realm(): Promise<{ id: string }> {
    const found = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found) throw new Error(`no realm ${E2E_REALM_NAME}`);
    return { id: found.id };
  }

  /** A machine client (client credentials) and an agent client (code flow and token exchange). */
  async function seedClients(): Promise<void> {
    const realmId = (await realm()).id;
    await app().repositories.oauthClients.create({
      realmId,
      clientId: MACHINE_ID,
      clientSecretHash: await app().passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Own-token test machine',
      redirectUris: [],
      scopes: ['reports:read'],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
    await app().repositories.oauthClients.create({
      realmId,
      clientId: AGENT_ID,
      clientSecretHash: await app().passwordHasher.hashPassword(AGENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Own-token test agent',
      redirectUris: [AGENT_REDIRECT_URI],
      scopes: AGENT_SCOPES,
      grantTypes: ['authorization_code', TOKEN_EXCHANGE],
      isAgent: true,
      enabled: true,
      requirePkce: true,
    });
  }

  /** A token of the machine client, from the token endpoint. */
  async function machineToken(): Promise<string> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
        scope: 'reports:read',
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{ access_token: string }>().access_token;
  }

  /**
   * The access token of a signed-in user for the agent, which has their
   * consent, from the code flow: a `subject_token` the agent may exchange.
   */
  async function agentTokenOf(email: string): Promise<string> {
    const userId = await registerPasswordAccount(app(), email);
    const jar = await signInWithPassword(app(), email, E2E_PASSWORD);
    const realmId = (await realm()).id;
    const agent = await app().repositories.oauthClients.findByClientId(
      realmId,
      AGENT_ID
    );
    if (!agent) throw new Error('agent client missing');
    await app().repositories.oauthConsents.upsertGrant(
      realmId,
      userId,
      agent.id,
      AGENT_SCOPES
    );

    const pkce = pkcePair();
    const authorize = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: AGENT_ID,
        redirect_uri: AGENT_REDIRECT_URI,
        scope: AGENT_SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'own-token-state',
      }).toString()}`,
      headers: { cookie: jar.header() as string },
    });
    expect(authorize.statusCode, authorize.body).toBe(302);
    let location = String(authorize.headers['location']);
    if (leadsToCeremonyPage(authorize)) {
      location = await allowConsentStep(
        app(),
        jar.header() as string,
        authorize
      );
    }
    const code = new URL(location).searchParams.get('code');
    if (code === null)
      throw new Error(`authorize returned no code: ${location}`);
    const exchanged = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: AGENT_REDIRECT_URI,
        client_id: AGENT_ID,
        client_secret: AGENT_SECRET,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(exchanged.statusCode, exchanged.body).toBe(200);
    return exchanged.json<{ access_token: string }>().access_token;
  }

  /** The claims of the developer portal's token of a new account. */
  async function portalClaims(email: string): Promise<AccessTokenClaims> {
    const { read, write } = API_FAMILY_SCOPES.developer;
    return {
      sub: await registerPasswordAccount(app(), email),
      clientId: 'system',
      aud: API_FAMILY_AUDIENCES.developer,
      scope: `${read} ${write}`,
    };
  }

  /** An account of the operator realm with a viewer grant on every realm, and its admin claims. */
  async function adminClaims(): Promise<AccessTokenClaims> {
    const realmId = (await realm()).id;
    const admin = await app().repositories.users.create(
      { realmId },
      testPrimaryCredential()
    );
    await app().repositories.adminGrants.create({
      userId: admin.id,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: null,
      createdBy: null,
    });
    return {
      sub: admin.id,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: ADMIN_SCOPE_LIST.join(' '),
    };
  }

  /** A token with `claims`, issued as the token endpoint issues one: hybrid while hybrid signing is on. */
  async function issued(claims: AccessTokenClaims): Promise<string> {
    // Imported after the boot, so the helper reads the configuration the app
    // was booted with.
    const { issueAccessToken } = await import('./helpers/hybrid-token');
    const issuer = await realm();
    await ensureTokenClient(app(), issuer.id, claims.clientId);
    return issueAccessToken(app(), issuer, claims);
  }

  /** A token with `claims`, signed with the realm's classical key alone. */
  async function ed25519Only(claims: AccessTokenClaims): Promise<string> {
    const token = await signTestAccessToken(app(), await realm(), claims);
    expect(decodeProtectedHeader(token)).not.toHaveProperty('pqc_alg');
    expect(await app().redis.get(pqcSignatureKey(token))).toBeNull();
    return token;
  }

  /** The four downgrades of a token with `claims`, each valid under its classical key. */
  async function downgradesOf(claims: AccessTokenClaims): Promise<Downgrade[]> {
    const unstored = await issued(claims);
    await app().redis.del(pqcSignatureKey(unstored));

    const borrower = await issued(claims);
    const lender = await issued(claims);
    const lent = await app().redis.get(pqcSignatureKey(lender));
    if (lent === null)
      throw new Error('no ML-DSA-87 signature stored for a hybrid token');
    await app().redis.setex(pqcSignatureKey(borrower), 600, lent);

    const tampered = await issued(claims);
    const stored = await app().redis.get(pqcSignatureKey(tampered));
    if (stored === null)
      throw new Error('no ML-DSA-87 signature stored for a hybrid token');
    // The record keeps its hash-based signature (#1195): only the ML-DSA one changes.
    const record = JSON.parse(stored) as { pqcSignature: string };
    const flipped = `${record.pqcSignature.startsWith('A') ? 'B' : 'A'}${record.pqcSignature.slice(1)}`;
    await app().redis.setex(
      pqcSignatureKey(tampered),
      600,
      JSON.stringify({ ...record, pqcSignature: flipped })
    );

    return [
      {
        name: 'classical key alone, no pqc_alg and no stored signature',
        token: await ed25519Only(claims),
      },
      { name: 'no stored signature', token: unstored },
      { name: "another token's stored signature", token: borrower },
      { name: 'a tampered stored signature', token: tampered },
    ];
  }

  /** RFC 7662 introspection by the machine client. */
  async function introspect(
    token: string,
    client: { id: string; secret: string } = {
      id: MACHINE_ID,
      secret: MACHINE_SECRET,
    }
  ): Promise<Record<string, unknown>> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: new URLSearchParams({
        token,
        client_id: client.id,
        client_secret: client.secret,
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Record<string, unknown>>();
  }

  /** RFC 7009 revocation by the machine client, and whether the token's `jti` is now denylisted. */
  async function revoke(token: string): Promise<boolean> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/revoke',
      headers: FORM,
      payload: new URLSearchParams({
        token,
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    const { isJtiRevoked } = await import('./helpers/token-revocation');
    return isJtiRevoked(app(), jtiOf(token));
  }

  /** The developer API's client list, as the developer portal reads it with `token`. */
  function listClients(token: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'GET',
      url: `${API_FAMILY_PREFIXES.developer}/clients`,
      headers: { authorization: `Bearer ${token}` },
    });
  }

  /** The agent, or `agent`, exchanges `subject`, acting with `actor` when given. */
  function exchange(
    subject: string,
    actor?: string,
    agent: { id: string; secret: string } = {
      id: AGENT_ID,
      secret: AGENT_SECRET,
    }
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: TOKEN_EXCHANGE,
        subject_token: subject,
        subject_token_type: ACCESS_TOKEN_TYPE,
        ...(actor === undefined
          ? {}
          : { actor_token: actor, actor_token_type: ACCESS_TOKEN_TYPE }),
        client_id: agent.id,
        client_secret: agent.secret,
        scope: 'notes:read',
      }).toString(),
    });
  }

  /** Watch the one read of the registered resources a request's checks make. */
  function registrationReads() {
    return vi.spyOn(app().repositories.protectedResources, 'listForRequest');
  }

  async function probe(token: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'GET',
      url: PROBE_PATH.replace(':realmId', (await realm()).id),
      headers: { authorization: `Bearer ${token}` },
    });
  }

  describe('with hybrid signing on', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh(HYBRID);
      expect(app().jwtUtils.isHybridSigningEnabled()).toBe(true);
    }, 120_000);

    it('introspection answers active: false for each downgrade, and active: true for a real hybrid token', async () => {
      const real = await machineToken();
      expect(decodeProtectedHeader(real)).toMatchObject({
        pqc_alg: 'ML-DSA-87',
      });

      for (const { name, token } of await downgradesOf(claimsOf(real))) {
        expect(await introspect(token), name).toEqual({ active: false });
      }
      const answer = await introspect(real);
      expect(answer).toMatchObject({
        active: true,
        client_id: MACHINE_ID,
        pqc_alg: 'ML-DSA-87',
      });
      expect(typeof answer['pqc_signature']).toBe('string');
    }, 60_000);

    it('revocation denylists a real hybrid token and none of the downgrades', async () => {
      const real = await machineToken();
      for (const { name, token } of await downgradesOf(claimsOf(real))) {
        expect(await revoke(token), name).toBe(false);
      }
      expect(await revoke(real)).toBe(true);
      expect(await introspect(real)).toEqual({ active: false });
    }, 60_000);

    it('the developer API refuses each downgrade, and takes a real hybrid portal token', async () => {
      const claims = await portalClaims('own-token-developer@example.test');
      for (const { name, token } of await downgradesOf(claims)) {
        const refused = await listClients(token);
        expect(refused.statusCode, `${name}: ${refused.body}`).toBe(401);
      }
      const real = await issued(claims);
      expect(decodeProtectedHeader(real)).toMatchObject({
        pqc_alg: 'ML-DSA-87',
      });
      const response = await listClients(real);
      expect(response.statusCode, response.body).toBe(200);
    }, 60_000);

    it('token exchange refuses each downgrade as subject_token or actor_token, and takes real hybrid tokens', async () => {
      const agentToken = await agentTokenOf('own-token-exchange@example.test');
      const actor = await machineToken();

      for (const { name, token } of await downgradesOf(claimsOf(agentToken))) {
        const refused = await exchange(token);
        expect(refused.statusCode, `${name}: ${refused.body}`).toBe(400);
        expect(refused.json(), name).toMatchObject({
          error: 'invalid_request',
        });
      }
      for (const { name, token } of await downgradesOf(claimsOf(actor))) {
        const refused = await exchange(agentToken, token);
        expect(refused.statusCode, `${name}: ${refused.body}`).toBe(400);
        expect(refused.json(), name).toMatchObject({
          error: 'invalid_request',
        });
      }

      const delegated = await exchange(agentToken, actor);
      expect(delegated.statusCode, delegated.body).toBe(200);
      // The delegated token is a hybrid token of the server's own, in turn,
      // issued to the agent, which introspects it.
      const token = delegated.json<{ access_token: string }>().access_token;
      expect(decodeProtectedHeader(token)).toMatchObject({
        pqc_alg: 'ML-DSA-87',
      });
      expect(
        await introspect(token, { id: AGENT_ID, secret: AGENT_SECRET })
      ).toMatchObject({
        active: true,
      });
    }, 60_000);

    it('the admin API refuses each downgrade, and takes a real hybrid admin token', async () => {
      const claims = await adminClaims();
      for (const { name, token } of await downgradesOf(claims)) {
        const refused = await probe(token);
        expect(refused.statusCode, `${name}: ${refused.body}`).toBe(401);
      }
      const response = await probe(await issued(claims));
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toEqual({ realm: (await realm()).id });
    }, 60_000);

    it('reads no registered resource to check a hybrid token (#1850)', async () => {
      const token = await machineToken();
      const read = registrationReads();
      try {
        expect(await introspect(token)).toMatchObject({ active: true });
        expect(read).not.toHaveBeenCalled();
      } finally {
        read.mockRestore();
      }
    }, 60_000);
  });

  describe('a token signed with the plain ML-DSA key alone (#1850), with hybrid signing on', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh(HYBRID);
      const { env } = await import('../config/env');
      for (const algorithm of ['ML-DSA-65', 'ML-DSA-87']) {
        await createRealmKey(
          {
            db: app().db,
            kekEnv: process.env,
            warn: () => undefined,
            enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
            hybridSigning: env.HYBRID_SIGNING_ENABLED,
          },
          {
            realmName: E2E_REALM_NAME,
            purpose: 'ml_dsa_token_signing',
            algorithm,
          }
        );
      }
      // A node that starts after the keys were made reads them.
      await boot(HYBRID);
      const realmId = (await realm()).id;
      await register(PQ_AGENT_ID);
      await app().repositories.oauthClients.create({
        realmId,
        clientId: PQ_AGENT_ID,
        clientSecretHash:
          await app().passwordHasher.hashPassword(PQ_AGENT_SECRET),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: 'Own-token test agent of an ML-DSA-65 resource',
        redirectUris: [],
        scopes: ['notes:read'],
        grantTypes: [TOKEN_EXCHANGE],
        audience: [PQ_AGENT_ID],
        isAgent: true,
        enabled: true,
      });
    }, 180_000);

    type Settings = Parameters<
      FastifyInstance['repositories']['protectedResources']['update']
    >[2];

    /** What a resource open to every client registers, asking for `accessTokenSigningAlg`. */
    function settings(
      accessTokenSigningAlg: Settings['accessTokenSigningAlg'],
      status: NonNullable<Settings['status']> = 'approved'
    ): Settings {
      return {
        scopes: [],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg,
        status,
      };
    }

    /** Register `resource` for ML-DSA-65 access tokens. */
    async function register(resource: string) {
      const row = await app().repositories.protectedResources.create(
        (await realm()).id,
        resource,
        settings('ML-DSA-65')
      );
      if (row === undefined) throw new Error(`${resource} is registered`);
      return row;
    }

    /** A token with `claims`, signed with the realm's plain ML-DSA-65 key alone. */
    async function mlDsaOnly(claims: AccessTokenClaims): Promise<string> {
      const issuer = await realm();
      await ensureTokenClient(app(), issuer.id, claims.clientId);
      const token = await app().jwtUtils.signAccessToken(issuer, claims, {
        algorithm: 'ML-DSA-65',
      });
      expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ML-DSA-65' });
      return token;
    }

    /** The machine client's token for `aud`: introspection by it answers `active`. */
    function machineTokenFor(aud: string | string[]): Promise<string> {
      return mlDsaOnly({
        sub: MACHINE_ID,
        clientId: MACHINE_ID,
        aud,
        scope: 'reports:read',
      });
    }

    it('answers 401 at userinfo, where the same claims in a hybrid token are served', async () => {
      const claims: AccessTokenClaims = {
        sub: await registerPasswordAccount(
          app(),
          'own-token-userinfo@example.test'
        ),
        clientId: AGENT_ID,
        aud: AGENT_ID,
        scope: 'openid',
      };
      const userinfo = async (token: string) =>
        app().inject({
          method: 'GET',
          url: '/oauth/userinfo',
          headers: { authorization: `Bearer ${token}` },
        });
      const refused = await userinfo(await mlDsaOnly(claims));
      expect(refused.statusCode, refused.body).toBe(401);
      const served = await userinfo(await issued(claims));
      expect(served.statusCode, served.body).toBe(200);

      // Nor for a resource that asked for such tokens, named as the client too:
      // no client has that name, whatever admin the token says is acting.
      const { resource } = await register(
        'https://own-token-userinfo.example.com'
      );
      const named = await userinfo(
        await app().jwtUtils.signAccessToken(
          await realm(),
          {
            ...claims,
            clientId: resource,
            aud: resource,
            act: { sub: claims.sub, client_id: resource },
          },
          { algorithm: 'ML-DSA-65' }
        )
      );
      expect(named.statusCode, named.body).toBe(401);
    }, 60_000);

    it('answers 401 at the admin API and the account API, and reads no registration for them', async () => {
      const admin = await adminClaims();
      const account: AccessTokenClaims = {
        sub: await registerPasswordAccount(
          app(),
          'own-token-account@example.test'
        ),
        clientId: 'account-console',
        aud: ACCOUNT,
        scope: API_FAMILY_SCOPES.account.read,
      };
      const profile = async (token: string) =>
        app().inject({
          method: 'GET',
          url: `${API_FAMILY_PREFIXES.account}/profile`,
          headers: { authorization: `Bearer ${token}` },
        });
      const forged = {
        admin: await mlDsaOnly(admin),
        account: await mlDsaOnly(account),
      };
      const read = registrationReads();
      try {
        const refusedAdmin = await probe(forged.admin);
        expect(refusedAdmin.statusCode, refusedAdmin.body).toBe(401);
        const refusedAccount = await profile(forged.account);
        expect(refusedAccount.statusCode, refusedAccount.body).toBe(401);
        expect(read).not.toHaveBeenCalled();
      } finally {
        read.mockRestore();
      }
      const takenAdmin = await probe(await issued(admin));
      expect(takenAdmin.statusCode, takenAdmin.body).toBe(200);
      const takenAccount = await profile(await issued(account));
      expect(takenAccount.statusCode, takenAccount.body).toBe(200);
    }, 60_000);

    it('is active at introspection for a resource that asked for it, and is exchanged as its subject token', async () => {
      const subject = await mlDsaOnly({
        sub: await registerPasswordAccount(
          app(),
          'own-token-pq-subject@example.test'
        ),
        clientId: 'own-token-pq-app',
        aud: PQ_AGENT_ID,
        scope: 'notes:read',
      });
      const agent = { id: PQ_AGENT_ID, secret: PQ_AGENT_SECRET };
      expect(await introspect(subject, agent)).toMatchObject({
        active: true,
        client_id: 'own-token-pq-app',
        aud: PQ_AGENT_ID,
      });

      const delegated = await exchange(subject, undefined, agent);
      expect(delegated.statusCode, delegated.body).toBe(200);
      // For the same resource, so signed by the same rule, and taken by it.
      const token = delegated.json<{ access_token: string }>().access_token;
      expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ML-DSA-65' });
      expect(await introspect(token, agent)).toMatchObject({ active: true });
    }, 60_000);

    it('is refused with a second audience that did not ask for it, at introspection and as a subject token', async () => {
      const agent = { id: PQ_AGENT_ID, secret: PQ_AGENT_SECRET };
      const userId = await registerPasswordAccount(
        app(),
        'own-token-pq-second@example.test'
      );
      // The client a token was issued to may introspect it, whatever its audience.
      expect(
        await introspect(await machineTokenFor(PQ_AGENT_ID))
      ).toMatchObject({ active: true });
      for (const second of ['https://unregistered.example.com', ADMIN]) {
        const audiences = [PQ_AGENT_ID, second];
        expect(
          await introspect(await machineTokenFor(audiences)),
          second
        ).toEqual({ active: false });
        const refused = await exchange(
          await mlDsaOnly({
            sub: userId,
            clientId: 'own-token-pq-app',
            aud: audiences,
            scope: 'notes:read',
          }),
          undefined,
          agent
        );
        // As an invalid subject token, not for what it would be exchanged to.
        expect(refused.statusCode, `${second}: ${refused.body}`).toBe(400);
        expect(refused.json(), second).toMatchObject({
          error: 'invalid_request',
        });
      }
    }, 60_000);

    it.each([
      ['asks for another ML-DSA set', settings('ML-DSA-87')],
      ["goes back to the realm's own algorithm", settings(null)],
      ['is disabled', settings('ML-DSA-65', 'disabled')],
    ] as const)(
      'is inactive at introspection once its resource %s',
      async (change, changed) => {
        const resource = await register(
          `https://${change.replaceAll(/[^a-z]+/gi, '-').toLowerCase()}.example.com`
        );
        const token = await machineTokenFor(resource.resource);
        expect(await introspect(token)).toMatchObject({ active: true });
        const updated = await app().repositories.protectedResources.update(
          resource.realmId,
          resource.id,
          changed,
          resource.version
        );
        expect(updated).toBeDefined();
        expect(await introspect(token)).toEqual({ active: false });
      },
      60_000
    );

    it('is refused while the registrations cannot be read', async () => {
      const token = await machineTokenFor(PQ_AGENT_ID);
      const read = registrationReads();
      try {
        read.mockRejectedValue(new Error('the database is gone'));
        expect(await introspect(token)).toEqual({ active: false });
        expect(read).toHaveBeenCalledOnce();
      } finally {
        read.mockRestore();
      }
      expect(await introspect(token)).toMatchObject({ active: true });
    }, 60_000);
  });

  describe('with hybrid signing off', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh({});
      expect(app().jwtUtils.isHybridSigningEnabled()).toBe(false);
    }, 120_000);

    it('accepts a token signed with the realm classical key at every route, as before', async () => {
      const machine = await ed25519Only(claimsOf(await machineToken()));
      expect(await introspect(machine)).toMatchObject({
        active: true,
        client_id: MACHINE_ID,
      });
      expect(await revoke(machine)).toBe(true);

      const agentToken = await agentTokenOf('own-token-classical@example.test');
      const subject = await ed25519Only(claimsOf(agentToken));
      const actor = await ed25519Only(claimsOf(await machineToken()));
      const delegated = await exchange(subject, actor);
      expect(delegated.statusCode, delegated.body).toBe(200);

      const response = await listClients(
        await ed25519Only(await portalClaims('own-token-portal@example.test'))
      );
      expect(response.statusCode, response.body).toBe(200);

      const admin = await probe(await ed25519Only(await adminClaims()));
      expect(admin.statusCode, admin.body).toBe(200);
    }, 60_000);

    it('reads no registered resource to check a classical token (#1850)', async () => {
      const token = await machineToken();
      const read = registrationReads();
      try {
        expect(await introspect(token)).toMatchObject({ active: true });
        expect(read).not.toHaveBeenCalled();
      } finally {
        read.mockRestore();
      }
    }, 60_000);
  });
});
