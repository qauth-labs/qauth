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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE SERVER-INFO OPERATION (#677, ADR-020 §3), against a real Postgres and
 * Redis: `GET /admin/v1-rc.0/realms/{realmId}/server-info` answers an
 * operator-realm admin the release, the deployment switches and the
 * experimental features; it needs `qauth:admin:read`; and a realm-local
 * admin, even one who holds every permission of their own realm, gets
 * nothing deployment-wide: 403 on their own realm, 404 on any other.
 *
 * The suite boots the real app with the admin listener and the server's own
 * operation registry, as `admin-events.integration.test.ts` does. In simple
 * mode the default realm is the operator realm.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
});

interface ServerInfoBody {
  version: string;
  switches: Array<{
    name: string;
    enabled: boolean;
    enabledByDefault: boolean;
  }>;
  experimental: Array<{ feature: string; docs: string }>;
}

describe('the server-info operation (#677, real containers)', () => {
  let booted: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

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

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** A realm of the test's own, with its keys. */
  async function tenant(name: string): Promise<{ id: string }> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id };
  }

  /** An operator-realm admin with `role` on the operator realm, whose token holds `scope`. */
  async function operatorAdmin(
    role: 'viewer' | 'security-admin',
    scope: string
  ): Promise<string> {
    const operator = await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: operator.id,
      createdBy: null,
    });
    return signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
  }

  /** A realm-local security admin of `realmId`, with every admin scope, signed with that realm's keys. */
  async function realmLocalAdmin(realmId: string): Promise<string> {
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

  const serverInfoPath = (realmId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/server-info`;

  async function readServerInfo(
    realmId: string,
    token: string
  ): Promise<LightMyRequestResponse> {
    const path = serverInfoPath(realmId);
    return admin().inject({
      method: 'GET',
      url: path,
      headers: await adminCallHeaders(token, 'GET', path),
    });
  }

  it('answers an operator-realm viewer the release, the switches and the experimental features', async () => {
    const operator = await operatorRealm();
    const token = await operatorAdmin('viewer', 'qauth:admin:read');

    const response = await readServerInfo(operator.id, token);

    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    const body = response.json<ServerInfoBody>();
    expect(body.version).toMatch(/^\d+\.\d+\.\d+/);
    // The admin listener is on in this boot, so its switch says so.
    expect(body.switches).toContainEqual(
      expect.objectContaining({ name: 'ADMIN_API_ENABLED', enabled: true })
    );
    expect(Array.isArray(body.experimental)).toBe(true);
    // No value of a setting is answered: a switch is on or off, and nothing else.
    for (const entry of body.switches) {
      expect(Object.keys(entry).sort()).toEqual([
        'description',
        'enabled',
        'enabledByDefault',
        'name',
      ]);
    }
  });

  it('needs qauth:admin:read: a token without it is refused, naming the scope', async () => {
    const operator = await operatorRealm();
    const token = await operatorAdmin(
      'security-admin',
      'qauth:admin:write qauth:admin:security'
    );

    const response = await readServerInfo(operator.id, token);

    expect(response.statusCode, response.body).toBe(403);
    expect(response.headers['www-authenticate']).toContain(
      'insufficient_scope'
    );
    expect(response.headers['www-authenticate']).toContain('qauth:admin:read');
    expect(response.body).not.toContain('switches');
  });

  it('gives a realm-local admin nothing deployment-wide, even with every permission of their realm', async () => {
    const operator = await operatorRealm();
    const realm = await tenant(`info-${crypto.randomUUID().slice(0, 8)}`);
    const token = await realmLocalAdmin(realm.id);

    // On their own realm: the permission is operator-realm only, so their grant gives none of it.
    const own = await readServerInfo(realm.id, token);
    expect(own.statusCode, own.body).toBe(403);
    expect(own.headers['content-type']).toContain('application/problem+json');
    expect(own.body).not.toContain('switches');
    expect(own.body).not.toContain('version');

    // The operator realm is out of their reach: 404, as any realm outside their grants.
    const other = await readServerInfo(operator.id, token);
    expect(other.statusCode, other.body).toBe(404);
    expect(other.body).not.toContain('switches');
  });
});
