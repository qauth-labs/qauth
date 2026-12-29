import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  developerPortalToken,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  rotateRealmKeys,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE SEARCH BOX AND THE TOKEN INSPECTOR (#607, ADR-020 §5 criterion 3),
 * against a real Postgres and Redis, through the admin API and the developer
 * API, on the server's own operation registry.
 *
 * Covers the acceptance criteria of #607 that need a server:
 * - an admin search returns only the caller's realm, and a developer search
 *   only the caller's own clients;
 * - a token of another realm gets the generic answer and no claims;
 * - a developer inspecting a token of someone else's client gets 404;
 * - a revoked jti, a revoked session and a retired key each show their state;
 * - the raw token appears in no log line, no event and no audit row.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const DEVELOPER = '/developer/v1-rc.1';
const RESOURCE = 'https://api.example.com';

/** Every line the server logged, at every level. */
const logLines: string[] = [];

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let booted: BootedAuthServer | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  booted = await bootAuthServer(
    {
      ...baseEnvironment(infra, jwt),
      ...ADMIN_LISTENER_ENVIRONMENT,
      TOKEN_INSPECT_RATE_LIMIT: '10000',
    },
    {
      // The server's own operation registry and admin routes.
      adminListener: async () => ({}),
      logStream: { write: (line) => logLines.push(line) },
      logLevel: 'debug',
    }
  );
}, 240_000);

afterAll(async () => {
  await booted?.close();
  await infra?.teardown();
});

interface Inspection {
  issuedByRealm: boolean;
  tokenType?: string;
  key?: { kid: string; state: string };
  client_id?: string | null;
  jti?: string | null;
  sid?: string | null;
  revocation?: { token: boolean | null; session: boolean | null; key: boolean };
}

describe('the search box and the token inspector (#607, real containers)', () => {
  let accounts = 0;

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function defaultRealm(): Promise<{ id: string; name: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return { id: realm.id, name: realm.name };
  }

  /** A realm of the test's own, with its keys. */
  async function tenant(): Promise<{ id: string; name: string }> {
    const name = `tenant-${randomUUID().slice(0, 8)}`;
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id, name };
  }

  /** A realm-local security admin of `realmId`, with every admin scope, signed with that realm's keys. */
  async function realmAdmin(realmId: string): Promise<string> {
    const userId = (
      await app().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realmId,
      createdBy: null,
    });
    return signBoundAccessToken(
      app(),
      { id: realmId },
      {
        sub: userId,
        clientId: 'admin-console',
        aud: ADMIN,
        scope: ADMIN_SCOPE_LIST.join(' '),
      }
    );
  }

  async function adminCall(
    token: string,
    method: 'GET' | 'POST',
    path: string,
    payload?: unknown
  ): Promise<LightMyRequestResponse> {
    const queryAt = path.indexOf('?');
    // A DPoP proof names the URL without its query (RFC 9449 §4.2).
    const proofPath = queryAt === -1 ? path : path.slice(0, queryAt);
    return admin().inject({
      method,
      url: path,
      headers: await adminCallHeaders(token, method, proofPath),
      ...(payload === undefined ? {} : { payload: payload as object }),
    });
  }

  const adminSearch = (realmId: string, token: string, q: string) =>
    adminCall(
      token,
      'GET',
      `/admin/v1-rc.0/realms/${realmId}/search?q=${encodeURIComponent(q)}`
    );

  const adminInspect = (realmId: string, token: string, pasted: string) =>
    adminCall(
      token,
      'POST',
      `/admin/v1-rc.0/realms/${realmId}/tokens/inspect`,
      {
        token: pasted,
      }
    );

  interface Developer {
    readonly userId: string;
    readonly token: string;
  }

  /** A verified account of the default realm, with the token the developer portal holds for it. */
  async function developer(): Promise<Developer> {
    const email = `search-${++accounts}-${Date.now()}@example.com`;
    const userId = await registerPasswordAccount(app(), email);
    return { userId, token: await developerPortalToken(app(), userId) };
  }

  function developerCall(
    method: 'GET' | 'POST',
    url: string,
    token: string,
    payload?: unknown
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url,
      headers: { authorization: `Bearer ${token}` },
      ...(payload === undefined ? {} : { payload: payload as object }),
    });
  }

  interface Client {
    readonly id: string;
    readonly clientId: string;
    readonly secret: string;
  }

  /** A confidential client the developer registers through the developer API. */
  async function registerClient(dev: Developer, name: string): Promise<Client> {
    const response = await developerCall(
      'POST',
      `${DEVELOPER}/clients`,
      dev.token,
      {
        client_name: name,
        redirect_uris: ['https://app.example.com/cb'],
        scopes: ['openid'],
        token_endpoint_auth_method: 'client_secret_post',
      }
    );
    expect(response.statusCode, response.body).toBe(201);
    const body = response.json<{
      id: string;
      client_id: string;
      client_secret: string;
    }>();
    return {
      id: body.id,
      clientId: body.client_id,
      secret: body.client_secret,
    };
  }

  /** An access token of `realmId` issued to `clientId`, as the token endpoint issues one. */
  async function accessToken(
    realmId: string,
    clientId: string,
    claims: { sub?: string; sid?: string } = {}
  ): Promise<string> {
    // Imported after boot, so the helper reads the configuration the app was booted with.
    const { issueAccessToken } = await import('./helpers/hybrid-token');
    return issueAccessToken(
      app(),
      { id: realmId },
      {
        sub: claims.sub ?? randomUUID(),
        clientId,
        aud: RESOURCE,
        scope: 'openid',
        ...(claims.sid === undefined ? {} : { sid: claims.sid }),
      }
    );
  }

  /** The token's claims, read without a check: the test's own token. */
  function claimsOf(token: string): Record<string, unknown> {
    return JSON.parse(
      Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')
    );
  }

  /** A session of the realm's account `userId`. */
  async function session(realmId: string, userId: string): Promise<string> {
    const created = await app().repositories.sessions.create({
      realmId,
      userId,
      authTime: Date.now(),
      amr: ['pwd'],
      expiresAt: Date.now() + 3_600_000,
    });
    return created.id;
  }

  describe('search', () => {
    it('an admin search returns only the realm it names, and the caller holds no other realm', async () => {
      const home = await defaultRealm();
      const other = await tenant();
      const surname = `Searchable${randomUUID().slice(0, 6)}`;
      for (const realmId of [home.id, other.id]) {
        await app().repositories.users.create(
          { realmId, firstName: 'Ada', lastName: surname },
          testPrimaryCredential()
        );
      }
      const token = await realmAdmin(other.id);

      const response = await adminSearch(other.id, token, surname);

      expect(response.statusCode, response.body).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      const body = response.json<{
        users: { id: string }[];
        clients: unknown[];
      }>();
      expect(body.users).toHaveLength(1);
      const found = await app().repositories.users.findById(
        other.id,
        body.users[0]?.id ?? ''
      );
      expect(found?.realmId).toBe(other.id);
      // The realm-local admin of `other` reads nothing of the default realm.
      expect((await adminSearch(home.id, token, surname)).statusCode).toBe(404);
    });

    it("a developer search returns only the caller's own clients", async () => {
      const [mine, theirs] = [await developer(), await developer()];
      const own = await registerClient(mine, 'Orbit dashboard');
      await registerClient(theirs, 'Orbit console');

      const response = await developerCall(
        'GET',
        `${DEVELOPER}/search?q=orbit`,
        mine.token
      );

      expect(response.statusCode, response.body).toBe(200);
      const body = response.json<{ clients: { client_id: string }[] }>();
      expect(body.clients.map((client) => client.client_id)).toEqual([
        own.clientId,
      ]);
    });

    it('refuses a query that is a token, which the inspector reads instead', async () => {
      const dev = await developer();
      const pasted = await accessToken((await defaultRealm()).id, 'anything');

      const response = await developerCall(
        'GET',
        `${DEVELOPER}/search?q=${encodeURIComponent(pasted)}`,
        dev.token
      );

      expect(response.statusCode).toBe(400);
      expect(response.body).not.toContain(pasted);
    });
  });

  describe('inspection', () => {
    it('a token of another realm gets the generic answer and no claims', async () => {
      const home = await defaultRealm();
      const other = await tenant();
      const foreign = await accessToken(other.id, 'foreign-app', {
        sub: randomUUID(),
      });
      const adminToken = await realmAdmin(home.id);
      const dev = await developer();

      const byAdmin = await adminInspect(home.id, adminToken, foreign);
      const byDeveloper = await developerCall(
        'POST',
        `${DEVELOPER}/tokens/inspect`,
        dev.token,
        {
          token: foreign,
        }
      );

      expect(byAdmin.statusCode, byAdmin.body).toBe(200);
      expect(byAdmin.json()).toEqual({ issuedByRealm: false });
      expect(byDeveloper.statusCode, byDeveloper.body).toBe(404);
      for (const response of [byAdmin, byDeveloper]) {
        expect(response.body).not.toContain('foreign-app');
        expect(response.body).not.toContain(String(claimsOf(foreign)['jti']));
      }
    });

    it("a developer inspecting a token of someone else's client gets 404, and the owner reads it", async () => {
      const realm = await defaultRealm();
      const [mine, theirs] = [await developer(), await developer()];
      const own = await registerClient(mine, 'Mine');
      const others = await registerClient(theirs, 'Theirs');
      const ownToken = await accessToken(realm.id, own.clientId);
      const othersToken = await accessToken(realm.id, others.clientId);

      const refused = await developerCall(
        'POST',
        `${DEVELOPER}/tokens/inspect`,
        mine.token,
        {
          token: othersToken,
        }
      );
      const read = await developerCall(
        'POST',
        `${DEVELOPER}/tokens/inspect`,
        mine.token,
        {
          token: ownToken,
        }
      );

      expect(refused.statusCode, refused.body).toBe(404);
      expect(refused.body).not.toContain(others.clientId);
      expect(read.statusCode, read.body).toBe(200);
      expect(read.json<Inspection>()).toMatchObject({
        issuedByRealm: true,
        tokenType: 'access_token',
        client_id: own.clientId,
        revocation: { token: false, key: false },
      });
    });

    it('a revoked jti shows as revoked, and the search box finds it for the realm and the owner only', async () => {
      const realm = await defaultRealm();
      const [mine, theirs] = [await developer(), await developer()];
      const own = await registerClient(mine, 'Revoking');
      const token = await accessToken(realm.id, own.clientId);
      const jti = String(claimsOf(token)['jti']);

      const revoked = await app().inject({
        method: 'POST',
        url: '/oauth/revoke',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({
          token,
          client_id: own.clientId,
          client_secret: own.secret,
        }).toString(),
      });
      expect(revoked.statusCode, revoked.body).toBe(200);

      const inspected = await developerCall(
        'POST',
        `${DEVELOPER}/tokens/inspect`,
        mine.token,
        {
          token,
        }
      );
      expect(inspected.json<Inspection>().revocation?.token).toBe(true);

      const adminToken = await realmAdmin(realm.id);
      const byAdmin = await adminSearch(realm.id, adminToken, jti);
      expect(byAdmin.json<{ tokens: unknown[] }>().tokens).toEqual([
        { jti, client_id: own.clientId, revoked: true },
      ]);
      const byOwner = await developerCall(
        'GET',
        `${DEVELOPER}/search?q=${jti}`,
        mine.token
      );
      expect(byOwner.json<{ tokens: unknown[] }>().tokens).toHaveLength(1);
      const byOther = await developerCall(
        'GET',
        `${DEVELOPER}/search?q=${jti}`,
        theirs.token
      );
      expect(byOther.json<{ tokens: unknown[] }>().tokens).toEqual([]);
    });

    it('a revoked session shows as revoked', async () => {
      const realm = await defaultRealm();
      const dev = await developer();
      const sid = await session(realm.id, dev.userId);
      const token = await accessToken(realm.id, 'session-app', {
        sub: dev.userId,
        sid,
      });
      const adminToken = await realmAdmin(realm.id);

      const live = await adminInspect(realm.id, adminToken, token);
      expect(live.json<Inspection>()).toMatchObject({
        sid,
        revocation: { session: false },
      });

      await app().repositories.sessions.revoke(realm.id, sid, 'admin');

      const ended = await adminInspect(realm.id, adminToken, token);
      expect(ended.json<Inspection>()).toMatchObject({
        sid,
        revocation: { session: true },
      });
      const found = await adminSearch(realm.id, adminToken, sid);
      expect(
        found.json<{ sessions: { sid: string; state: string }[] }>().sessions
      ).toEqual([expect.objectContaining({ sid, state: 'revoked' })]);
    });

    it('a key retired in a rotation shows as retired, verifying until its window ends', async () => {
      const realm = await tenant();
      const adminToken = await realmAdmin(realm.id);
      const token = await accessToken(realm.id, 'rotated-app');
      const signedWith = (
        await adminInspect(realm.id, adminToken, token)
      ).json<Inspection>();
      expect(signedWith.key?.state).toBe('active');

      // The algorithm the realm signed it with: EdDSA, or ES384 under hybrid signing.
      const header = JSON.parse(
        Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
      ) as { alg: 'EdDSA' | 'ES384' | 'RS256' };
      await rotateRealmKeys(app(), realm.name, { algorithm: header.alg });

      const after = await adminInspect(realm.id, adminToken, token);
      expect(after.statusCode, after.body).toBe(200);
      expect(after.json<Inspection>()).toMatchObject({
        issuedByRealm: true,
        key: { kid: signedWith.key?.kid, state: 'retired' },
        revocation: { key: false },
      });
    });

    it('a key retired past its window shows as retired, and as one that verifies nothing', async () => {
      const realm = await tenant();
      const adminToken = await realmAdmin(realm.id);
      const token = await accessToken(realm.id, 'rotated-out-app');
      const signedWith = (
        await adminInspect(realm.id, adminToken, token)
      ).json<Inspection>();

      const header = JSON.parse(
        Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
      ) as { alg: 'EdDSA' | 'ES384' | 'RS256' };
      // No retention: the window ends with the rotation.
      await rotateRealmKeys(app(), realm.name, {
        algorithm: header.alg,
        retiredRetentionMs: 0,
      });

      const after = await adminInspect(realm.id, adminToken, token);
      expect(after.statusCode, after.body).toBe(200);
      expect(after.json<Inspection>()).toMatchObject({
        issuedByRealm: true,
        key: { kid: signedWith.key?.kid, state: 'retired' },
        revocation: { key: true },
      });
    });
  });

  it('the raw token appears in no log line, no event and no audit row', async () => {
    const realm = await defaultRealm();
    const dev = await developer();
    const own = await registerClient(dev, 'Logged');
    const token = await accessToken(realm.id, own.clientId);
    const adminToken = await realmAdmin(realm.id);
    const signature = token.split('.')[2] ?? '';
    const logStart = logLines.length;

    expect((await adminInspect(realm.id, adminToken, token)).statusCode).toBe(
      200
    );
    expect(
      (
        await developerCall('POST', `${DEVELOPER}/tokens/inspect`, dev.token, {
          token,
        })
      ).statusCode
    ).toBe(200);
    // A refused inspection logs no more of it.
    expect(
      (
        await developerCall('POST', `${DEVELOPER}/tokens/inspect`, dev.token, {
          token: `${token}x`,
        })
      ).statusCode
    ).toBe(404);

    const logged = logLines.slice(logStart).join('\n');
    expect(logged.length).toBeGreaterThan(0);
    expect(logged).not.toContain(signature);
    const events = await app().dbPool.query<{ row: string }>(
      'SELECT row_to_json(events)::text AS row FROM events'
    );
    const audit = await app().dbPool.query<{ row: string }>(
      'SELECT row_to_json(admin_audit_log)::text AS row FROM admin_audit_log'
    );
    expect(audit.rows.length).toBeGreaterThan(0);
    for (const { row } of [...events.rows, ...audit.rows]) {
      expect(row).not.toContain(signature);
    }
  });
});
