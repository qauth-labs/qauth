import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE IDENTITY-PROVIDER MAPPER OPERATIONS OF THE ADMIN API (#713, ADR-020
 * §2 E, ADR-019 Decision 7), end to end against a real Postgres and Redis.
 *
 * - `qauth:admin:write` adds, changes and removes no mapper, whatever role
 *   its holder has, a custom role that lists the security permission
 *   included: every write needs `qauth:admin:security` and an approval.
 * - A mapper to an identifier, a role, a group or a verified flag is refused
 *   by the server itself, whoever calls it: before an approval is filed, at
 *   the write, and by the repository.
 * - A mapper to an attribute outside the realm's user profile schema is
 *   refused at the write, and before an update is filed.
 * - A provider or a mapper of another realm, and a mapper named under
 *   another provider, answer 404.
 * - Each write leaves its audit row and its `admin.change_applied` event.
 *
 * What a mapper does at a sign-in is in `upstream-sign-in.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const MERGE_PATCH = 'application/merge-patch+json';
const PROVIDER = 'oidc_corp';
const OTHER_PROVIDER = 'oidc_partner';
const PERMISSIONS = [
  'upstreamProviders.mappers.read',
  'upstreamProviders.mappers.security',
];

/** The fields of the realm's user profile schema. */
const FIELDS = ['department', 'team'];
const profileField = (name: string) => ({
  name,
  label: name,
  help: null,
  type: 'text' as const,
  required: false,
  editor: 'user' as const,
  validators: [],
});

const DEPARTMENT = {
  claim: ['org', 'unit'],
  attribute: 'department',
  transform: 'trim',
};
const BODY = { name: 'Department', definition: DEPARTMENT };

interface AdminUpstreamMapperBody {
  id: string;
  provider: string;
  name: string;
  definition: Record<string, unknown>;
  version: number;
}

describe("an upstream provider's mappers through the admin API (#713, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let test: TestApprovalFactor;
  let realm: { id: string; issuer: string };

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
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
    await resetE2eState(booted.app);
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
    const row = await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!row?.issuer) throw new Error('default realm missing');
    realm = { id: row.id, issuer: row.issuer };
    await addProvider(realm.id);
    const policies = await booted.app.policyStore.get(realm.id);
    if (policies === undefined) throw new Error('no policies for the realm');
    await booted.app.policyStore.update(
      realm.id,
      { userProfile: { fields: FIELDS.map(profileField) } },
      { expectedVersion: policies.version }
    );
  }, 120_000);

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin' | { roleId: string },
    scope = ALL_ADMIN_SCOPES
  ) {
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role:
        typeof role === 'string'
          ? { kind: 'built-in', name: role }
          : { kind: 'custom', ...role },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  /** A second realm, which the admins of the default realm hold nothing on. */
  async function otherRealm(): Promise<string> {
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm: created } =
      await app().repositories.realms.createWithPrimaryHost(
        {
          name: `other-${randomUUID()}`,
          issuer: `https://${host}`,
          enabled: true,
        },
        host
      );
    return created.id;
  }

  const mappersPath = (provider = PROVIDER) =>
    `/admin/v1-rc.0/realms/${realm.id}/upstream-providers/${provider}/mappers`;
  const mapperPath = (id: string, provider = PROVIDER) =>
    `${mappersPath(provider)}/${id}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const path = defined(url.split('?')[0]);
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, path)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  /** A merge patch of the mapper, naming `etag` in If-Match. */
  const patchMapper = (
    id: string,
    by: Admin,
    body: Record<string, unknown>,
    etag: string,
    headers: Record<string, string> = {}
  ) =>
    send('PATCH', mapperPath(id), by.token, JSON.stringify(body), {
      'content-type': MERGE_PATCH,
      'if-match': etag,
      ...headers,
    });

  /** File an approval for `operation` and approve it with the test factor. */
  async function fileAndApprove(
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await fileApproval(requester, operation, params, body);
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId: realm.id,
      approvalId,
      approver: requester.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, requester.approver),
    });
    return approvalId;
  }

  function fileApproval(
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<LightMyRequestResponse> {
    return send(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-713.',
      }
    );
  }

  /** The generic provider `type` of `realmId`. */
  async function addProvider(realmId: string, type = PROVIDER): Promise<void> {
    await app().repositories.realmUpstreamProviders.create({
      realmId,
      type,
      displayName: 'Corp',
      config: {},
    });
  }

  /** A mapper stored as the admin API stores one, its row. */
  async function storedMapper(realmId = realm.id, name = 'Department') {
    const created = await app().repositories.upstreamProviderMappers.create(
      realmId,
      { providerType: PROVIDER },
      { name, definition: DEPARTMENT },
      new Set(FIELDS)
    );
    if (!created.ok) throw new Error(JSON.stringify(created));
    return created.mapper;
  }

  /** The names of the provider's mappers in the realm, in the order they apply. */
  async function mapperNames(realmId = realm.id): Promise<string[]> {
    const rows =
      await app().repositories.upstreamProviderMappers.listByProvider(realmId, {
        providerType: PROVIDER,
      });
    return rows.map((row) => row.name);
  }

  /** A deletion of the mapper, naming `etag` in If-Match. */
  const deleteMapper = (id: string, by: Admin, etag: string, headers = {}) =>
    send('DELETE', mapperPath(id), by.token, undefined, {
      'if-match': etag,
      ...headers,
    });

  // -------------------------------------------------------------------------

  // Acceptance criterion: changing a mapper needs qauth:admin:security.
  it('refuses qauth:admin:write every mapper change, through a custom role that lists the security permission too', async () => {
    const stored = await storedMapper();
    const custom = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'provider-mapper-manager',
      permissionIds: PERMISSIONS,
    });
    const writers = [
      // A security admin's role holds every permission; its token's scopes stop at write.
      await adminWith('security-admin', WRITE_SCOPES),
      await adminWith({ roleId: custom.id }, WRITE_SCOPES),
    ];
    const params = { provider: PROVIDER };
    for (const writer of writers) {
      const listed = await send('GET', mappersPath(), writer.token);
      expect(listed.statusCode, listed.body).toBe(200);
      const refused = [
        await send('POST', mappersPath(), writer.token, {
          ...BODY,
          name: 'Unit',
        }),
        await patchMapper(stored.id, writer, { name: 'Unit' }, '"1"'),
        await deleteMapper(stored.id, writer, '"1"'),
        await fileApproval(
          writer,
          'upstreamProviders.mappers.create',
          params,
          BODY
        ),
      ];
      for (const response of refused) {
        expect(response.statusCode, response.body).toBe(403);
        expect(response.headers['www-authenticate']).toContain(
          'error="insufficient_scope"'
        );
        expect(response.headers['www-authenticate']).toContain(
          'qauth:admin:security'
        );
      }
    }
    expect(
      await app().repositories.upstreamProviderMappers.listByProvider(
        realm.id,
        {
          providerType: PROVIDER,
        }
      )
    ).toEqual([stored]);
  });

  it('refuses an identifier, a role, a group and a verified flag itself, before an approval is filed and at the write', async () => {
    const stored = await storedMapper();
    const securityAdmin = await adminWith('security-admin');
    const params = { provider: PROVIDER };
    for (const attribute of [
      'sub',
      'email',
      'roles',
      'groups',
      'emailVerified',
    ]) {
      const definition = { claim: ['x'], attribute };
      const answers = [
        await send('POST', mappersPath(), securityAdmin.token, {
          name: 'Refused',
          definition,
        }),
        await fileApproval(
          securityAdmin,
          'upstreamProviders.mappers.create',
          params,
          {
            name: 'Refused',
            definition,
          }
        ),
        await patchMapper(stored.id, securityAdmin, { definition }, '"1"'),
      ];
      for (const response of answers) {
        expect(response.statusCode, `${attribute} ${response.body}`).toBe(400);
        expect(response.body).toContain('reserved_attribute');
      }
      // And the repository refuses it too, whoever calls it.
      expect(
        await app().repositories.upstreamProviderMappers.create(
          realm.id,
          { providerType: PROVIDER },
          { name: 'Direct', definition },
          new Set([attribute])
        )
      ).toMatchObject({ ok: false, reason: 'invalid' });
    }
    expect(await mapperNames()).toEqual(['Department']);
  });

  // Acceptance criterion: a mapped attribute outside the profile schema is refused.
  it("refuses an attribute outside the realm's profile schema", async () => {
    const stored = await storedMapper();
    const securityAdmin = await adminWith('security-admin');
    const definition = { claim: ['cost_centre'], attribute: 'costCentre' };
    const body = { name: 'Cost centre', definition };

    const created = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      body,
      {
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'upstreamProviders.mappers.create',
          { provider: PROVIDER },
          body
        ),
      }
    );
    expect(created.statusCode, created.body).toBe(422);
    expect(created.body).toContain('/definition/attribute');

    const filed = await fileApproval(
      securityAdmin,
      'upstreamProviders.mappers.update',
      { provider: PROVIDER, mapperId: stored.id },
      { definition }
    );
    expect(filed.statusCode, filed.body).toBe(422);
    expect(await mapperNames()).toEqual(['Department']);
  });

  it('answers 404 for a provider and a mapper of another realm, and a mapper of another provider', async () => {
    const elsewhere = await otherRealm();
    await addProvider(elsewhere);
    const foreign = await storedMapper(elsewhere, 'Foreign');
    await addProvider(realm.id, OTHER_PROVIDER);
    const own = await storedMapper();
    const securityAdmin = await adminWith('security-admin');

    const answers = [
      await send('GET', mapperPath(foreign.id), securityAdmin.token),
      await patchMapper(
        foreign.id,
        securityAdmin,
        { name: 'Taken over' },
        '"1"'
      ),
      await deleteMapper(foreign.id, securityAdmin, '"1"'),
      await send(
        'GET',
        mapperPath(own.id, OTHER_PROVIDER),
        securityAdmin.token
      ),
      await send('GET', mappersPath('oidc_unknown'), securityAdmin.token),
      await send('GET', mappersPath('password'), securityAdmin.token),
      await fileApproval(securityAdmin, 'upstreamProviders.mappers.delete', {
        provider: OTHER_PROVIDER,
        mapperId: own.id,
      }),
    ];
    for (const response of answers) {
      expect(response.statusCode, response.body).toBe(404);
    }
    expect(await mapperNames(elsewhere)).toEqual(['Foreign']);
    expect(await mapperNames()).toEqual(['Department']);
  });

  it('adds, changes and removes a mapper with an approval each, and records each change', async () => {
    const securityAdmin = await adminWith('security-admin');
    const approved = async (
      operation: 'create' | 'update' | 'delete',
      params: Record<string, string>,
      body?: unknown
    ) => ({
      'qauth-approval': await fileAndApprove(
        securityAdmin,
        `upstreamProviders.mappers.${operation}`,
        { provider: PROVIDER, ...params },
        body
      ),
    });

    const unapproved = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      BODY
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    const created = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      BODY,
      await approved('create', {}, BODY)
    );
    expect(created.statusCode, created.body).toBe(201);
    const mapper = created.json<AdminUpstreamMapperBody>();
    expect(mapper).toMatchObject({ ...BODY, provider: PROVIDER, version: 1 });
    expect(created.headers['etag']).toBe('"1"');
    expect(created.headers['location']).toBe(mapperPath(mapper.id));

    const taken = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      BODY,
      await approved('create', {}, BODY)
    );
    expect(taken.statusCode, taken.body).toBe(409);

    const listed = await send('GET', mappersPath(), securityAdmin.token);
    expect(listed.json<{ items: AdminUpstreamMapperBody[] }>().items).toEqual([
      mapper,
    ]);

    const patch = {
      name: 'Team',
      definition: { claim: ['team'], attribute: 'team' },
    };
    const named = { mapperId: mapper.id };
    const stale = await patchMapper(mapper.id, securityAdmin, patch, '"7"');
    expect(stale.statusCode, stale.body).toBe(412);
    const changed = await patchMapper(
      mapper.id,
      securityAdmin,
      patch,
      '"1"',
      await approved('update', named, patch)
    );
    expect(changed.statusCode, changed.body).toBe(200);
    expect(changed.json()).toMatchObject({
      ...patch,
      id: mapper.id,
      version: 2,
    });

    const removed = await deleteMapper(
      mapper.id,
      securityAdmin,
      '"2"',
      await approved('delete', named)
    );
    expect(removed.statusCode, removed.body).toBe(204);
    expect(await mapperNames()).toEqual([]);

    const operations = ['create', 'update', 'delete'].map(
      (id) => `upstreamProviders.mappers.${id}`
    );
    const audited = await app().dbPool.query<{ operation_id: string }>(
      `SELECT operation_id FROM admin_audit_log
        WHERE realm_id = $1 AND operation_class = 'security' AND outcome = 'succeeded'
          AND operation_id LIKE 'upstreamProviders.%'
        ORDER BY seq`,
      [realm.id]
    );
    expect(audited.rows.map((row) => row.operation_id)).toEqual(operations);
    const events = await app().dbPool.query<{
      data: { operation: string; target: unknown };
    }>(
      `SELECT data FROM events WHERE realm_id = $1 AND type = $2 ORDER BY seq`,
      [realm.id, 'urn:qauth:event:admin.change_applied:v1-rc.0']
    );
    const changes = events.rows
      .map((row) => row.data)
      .filter((data) => data.operation.startsWith('upstreamProviders.'));
    expect(changes.map((data) => data.operation)).toEqual(operations);
    expect(changes[0]?.target).toEqual({
      type: 'upstream_provider_mapper',
      id: mapper.id,
    });
  });
});
