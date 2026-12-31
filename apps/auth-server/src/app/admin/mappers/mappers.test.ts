import { RESERVED_CLAIMS } from '@qauth-labs/shared-claim-mappers';
import { NotFoundError } from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  classifyRequest,
  OPERATION_REGISTRY,
} from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import {
  BUILT_IN_ROLES,
  effectivePermissions,
} from '../../helpers/admin-roles';
import type { AdminRateLimitCheck } from '../pipeline';
import {
  mapperChangeLines,
  mapperCreateLines,
  mapperDeleteLines,
} from './approval-lines';
import {
  applyMapperPatch,
  assertMapperDefinition,
  assertMapperUpdate,
  MAPPER_OPERATION_IDS,
  mapperPatchProblems,
} from './operations';
import {
  type AdminTokenMapper,
  adminTokenMapperOf,
  adminTokenMapperSchema,
  adminTokenMapperVersion,
  type TokenMapperRecord,
} from './representation';
import {
  mapperCreateBodySchema,
  mapperDryRunBodySchema,
  mapperPatchBodySchema,
} from './routes';

/**
 * The token mapper operations of the admin API (#704), without a listener:
 * their classification and permissions, the representation, the patch and
 * its refusals, the reserved claims a body never reaches the handler with,
 * what an approver is shown (every value whole, or the change is refused),
 * and the routes in the admin document. The routes behind the pipeline,
 * their approvals, their writes and the dry run are exercised against real
 * containers in `token-mappers-admin.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const MAPPER_ID = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const CLIENT_ROW_ID = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e72';
const RESOURCE = 'https://api.example.com/orders';

const GROUPS = {
  type: 'group',
  claim: ['groups'],
  tokens: ['access_token', 'id_token'],
};

/** A stored mapper, as the repository returns it. */
function row(overrides: Partial<TokenMapperRecord> = {}): TokenMapperRecord {
  return {
    id: MAPPER_ID,
    realmId: REALM,
    oauthClientId: CLIENT_ROW_ID,
    realmScopeId: null,
    name: 'Groups',
    definition: GROUPS,
    version: 4,
    createdAt: Date.UTC(2026, 11, 1),
    updatedAt: Date.UTC(2026, 11, 2),
    ...overrides,
  } as TokenMapperRecord;
}

const mapper = (overrides: Partial<TokenMapperRecord> = {}): AdminTokenMapper =>
  adminTokenMapperOf(row(overrides), { client_id: 'orders-app', scope: null });

const patch = (body: unknown) => ({
  method: 'PATCH',
  params: { realmId: REALM, mapperId: MAPPER_ID },
  query: {},
  body,
});

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

/** A request behind the pipeline whose repositories answer `found`. */
function pipelineRequest(
  found: TokenMapperRecord | undefined,
  registered: string[] = []
) {
  const findById = vi.fn(async () => found);
  const request = {
    adminPipeline: {
      authority: { targetRealm: { id: REALM } },
      transaction: 'tx',
    },
    server: {
      repositories: {
        tokenMappers: {
          findById,
          registeredResources: vi.fn(async () => new Set(registered)),
        },
        oauthClients: {
          findById: vi.fn(async () => ({
            id: CLIENT_ROW_ID,
            clientId: 'orders-app',
          })),
        },
        realmScopes: { findById: vi.fn(async () => undefined) },
      },
    },
  } as unknown as FastifyRequest;
  return { request, findById };
}

describe('the token mapper operations in the registry (#704)', () => {
  it('reads with mappers.read, dry-runs with what reading an account needs beside it, and writes as security operations with token-content', () => {
    const shape = Object.values(MAPPER_OPERATION_IDS).map((id) => {
      const entry = operation(id);
      return [entry.id, entry.class, entry.effects, entry.permissions];
    });
    expect(shape).toEqual([
      ['mappers.list', 'read', [], ['mappers.read']],
      ['mappers.get', 'read', [], ['mappers.read']],
      ['mappers.create', 'security', ['token-content'], ['mappers.security']],
      ['mappers.update', 'security', ['token-content'], ['mappers.security']],
      ['mappers.delete', 'security', ['token-content'], ['mappers.security']],
      [
        'mappers.dryRun',
        'read',
        [],
        ['mappers.read', 'users.read', 'roles.read', 'groups.read'],
      ],
    ]);
    expect(OPERATION_REGISTRY.permissions.get('mappers.read')?.class).toBe(
      'read'
    );
    expect(OPERATION_REGISTRY.permissions.get('mappers.security')?.class).toBe(
      'security'
    );
  });

  it('takes the reserved ids, none classifying: every request needs its declaration', () => {
    for (const id of ['mappers.create', 'mappers.update', 'mappers.delete']) {
      const entry = RESERVED_OPERATIONS.find(
        (candidate) => candidate.id === id
      );
      expect(entry, id).toMatchObject({ effects: ['token-content'] });
      expect(entry?.requestDependent, id).toBeUndefined();
      expect(entry?.source, id).toContain('#704');
    }
    const classifying = Object.values(MAPPER_OPERATION_IDS).filter(
      (id) => operation(id).classify !== undefined
    );
    expect(classifying).toEqual([]);
  });

  it('gives the permissions to the built-in roles that hold the client ones', () => {
    for (const role of Object.values(BUILT_IN_ROLES)) {
      const held = new Set(role.permissionIds);
      expect(held.has('mappers.read'), role.name).toBe(
        held.has('clients.read')
      );
      expect(held.has('mappers.security'), role.name).toBe(
        held.has('clients.security')
      );
    }
  });

  it('keeps every mapper change from qauth:admin:write, through a custom role too', () => {
    const all = BUILT_IN_ROLES['security-admin'].permissionIds;
    expect([...effectivePermissions(all, ['qauth:admin:write'])]).not.toContain(
      'mappers.security'
    );
    expect([...effectivePermissions(all, ['qauth:admin:read'])]).not.toContain(
      'mappers.security'
    );
    expect([...effectivePermissions(all, ['qauth:admin:security'])]).toContain(
      'mappers.security'
    );
    // A custom role that holds mappers.security reaches it only through a
    // token with qauth:admin:security.
    const custom = ['mappers.read', 'mappers.security'];
    expect([
      ...effectivePermissions(custom, [
        'qauth:admin:read',
        'qauth:admin:write',
      ]),
    ]).toEqual(['mappers.read']);
  });

  it('classifies every update and deletion as a security change bound to the version', () => {
    const state = mapper();
    for (const body of [{}, { name: 'Teams' }, { definition: GROUPS }]) {
      expect(
        classifyRequest(
          OPERATION_REGISTRY,
          operation(MAPPER_OPERATION_IDS.update),
          patch(body),
          state,
          adminTokenMapperVersion(state)
        ),
        JSON.stringify(body)
      ).toMatchObject({
        class: 'security',
        effects: ['token-content'],
        permissions: ['mappers.security'],
        stateVersion: '4',
        failedClosed: null,
      });
    }
    expect(
      classifyRequest(
        OPERATION_REGISTRY,
        operation(MAPPER_OPERATION_IDS.delete),
        { ...patch(null), method: 'DELETE' },
        state,
        adminTokenMapperVersion(state)
      )
    ).toMatchObject({ class: 'security', stateVersion: '4' });
  });
});

describe('the token mapper representation (#704)', () => {
  it('shows what it is attached to by its natural key, its name, its document, the version and the times', () => {
    const shown = mapper();
    expect(adminTokenMapperSchema.parse(shown)).toEqual({
      id: MAPPER_ID,
      client_id: 'orders-app',
      scope: null,
      name: 'Groups',
      definition: GROUPS,
      version: 4,
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-02T00:00:00.000Z',
    });
    const onScope = adminTokenMapperOf(row({ oauthClientId: null }), {
      client_id: null,
      scope: 'orders:read',
    });
    expect(onScope).toMatchObject({ client_id: null, scope: 'orders:read' });
  });

  it('copies the document, so a change of the representation never reaches the row', () => {
    const stored = row();
    const shown = adminTokenMapperOf(stored, {
      client_id: 'orders-app',
      scope: null,
    });
    (shown.definition as { claim: string[] }).claim.push('more');
    expect((stored.definition as { claim: string[] }).claim).toEqual([
      'groups',
    ]);
  });
});

describe('a merge patch of a token mapper (#704)', () => {
  it('replaces the name and the document whole, and keeps what it leaves out', () => {
    const state = mapper();
    expect(applyMapperPatch(state, { name: 'Teams' })).toEqual({
      name: 'Teams',
      definition: GROUPS,
    });
    const roles = { type: 'role', claim: ['roles'], tokens: ['access_token'] };
    expect(applyMapperPatch(state, { definition: roles })).toEqual({
      name: 'Groups',
      definition: roles,
    });
    expect(applyMapperPatch(state, {})).toEqual({
      name: 'Groups',
      definition: GROUPS,
    });
  });

  it('never moves a mapper, and refuses a null name or document, with 422', () => {
    const state = mapper();
    expect(mapperPatchProblems(state, { client_id: 'orders-app' })).toEqual([]);
    expect(mapperPatchProblems(state, { scope: null })).toEqual([]);
    expect(
      mapperPatchProblems(state, { client_id: 'billing-app' }).map(
        (p) => p.pointer
      )
    ).toEqual(['/client_id']);
    expect(
      mapperPatchProblems(state, { scope: 'orders:read' }).map((p) => p.pointer)
    ).toEqual(['/scope']);
    expect(
      mapperPatchProblems(state, { client_id: null }).map((p) => p.pointer)
    ).toEqual(['/client_id']);
    expect(
      mapperPatchProblems(state, { name: null, definition: null }).map(
        (p) => p.pointer
      )
    ).toEqual(['/name', '/definition']);
    expect(() =>
      assertMapperUpdate(state, { client_id: 'billing-app' }, new Set())
    ).toThrow(expect.objectContaining({ statusCode: 422 }));
  });

  it('refuses a reserved claim and an unregistered audience against the realm, with 422', () => {
    const state = mapper();
    for (const claim of [
      'sub',
      'Iss',
      'client-id',
      'qauth_tier',
      'urn:qauth:x',
    ]) {
      expect(
        () =>
          assertMapperUpdate(
            state,
            {
              definition: {
                type: 'group',
                claim: [claim],
                tokens: ['access_token'],
              },
            },
            new Set()
          ),
        claim
      ).toThrow(expect.objectContaining({ statusCode: 422 }));
    }
    const audience = { definition: { type: 'audience', resource: RESOURCE } };
    expect(() => assertMapperUpdate(state, audience, new Set())).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
    expect(assertMapperUpdate(state, audience, new Set([RESOURCE]))).toEqual({
      name: 'Groups',
      definition: { type: 'audience', resource: RESOURCE },
    });
    expect(() => assertMapperDefinition(GROUPS, new Set())).not.toThrow();
  });
});

describe('the bodies a reserved claim never passes, whoever calls (#704)', () => {
  const create = (
    definition: unknown,
    attachment: object = { client_id: 'orders-app' }
  ) =>
    mapperCreateBodySchema.safeParse({
      ...attachment,
      name: 'Mapper',
      definition,
    });

  it('refuses every reserved claim, in any case or spelling of _ and -, and the qauth namespace', () => {
    for (const claim of [
      ...RESERVED_CLAIMS,
      'SUB',
      'client-id',
      'Auth_Time',
      'qauth',
      'urn:qauth:tier',
    ]) {
      const parsed = create({
        type: 'group',
        claim: [claim],
        tokens: ['id_token'],
      });
      expect(parsed.success, claim).toBe(false);
      expect(JSON.stringify(parsed.error?.issues), claim).toContain(
        'reserved_claim'
      );
    }
    expect(create(GROUPS).success).toBe(true);
    expect(
      mapperPatchBodySchema.safeParse({
        definition: { type: 'role', claim: ['aud'], tokens: ['access_token'] },
      }).success
    ).toBe(false);
    expect(
      mapperDryRunBodySchema.safeParse({
        userId: MAPPER_ID,
        definition: {
          type: 'constant',
          claim: ['exp'],
          tokens: ['access_token'],
          value: 1,
        },
      }).success
    ).toBe(false);
  });

  it('names exactly one of a client and a scope, and no other member', () => {
    expect(create(GROUPS, { scope: 'orders:read' }).success).toBe(true);
    expect(create(GROUPS, {}).success).toBe(false);
    expect(
      create(GROUPS, { client_id: 'orders-app', scope: 'orders:read' }).success
    ).toBe(false);
    expect(
      create(GROUPS, { client_id: 'orders-app', realmId: REALM }).success
    ).toBe(false);
    expect(
      mapperCreateBodySchema.safeParse({
        client_id: 'orders-app',
        name: ' Padded ',
        definition: GROUPS,
      }).success
    ).toBe(false);
    expect(
      mapperCreateBodySchema.safeParse({
        client_id: 'orders-app',
        name: 'Two\nlines',
        definition: GROUPS,
      }).success
    ).toBe(false);
  });

  it('leaves whether an audience is registered to the realm, which only the handler reads', () => {
    expect(create({ type: 'audience', resource: RESOURCE }).success).toBe(true);
    expect(
      create({ type: 'audience', resource: 'urn:qauth:admin' }).success
    ).toBe(false);
  });
});

describe('what an approver is shown of a token mapper change (#704)', () => {
  it('shows an addition whole: what it is attached to, its name and each member of its document', () => {
    const lines = mapperCreateLines({
      scope: 'orders:read',
      name: 'Tier',
      definition: {
        type: 'constant',
        claim: ['org', 'tier'],
        tokens: ['access_token', 'userinfo'],
        value: { level: 'gold' },
      },
    });
    expect(lines.problems).toEqual([]);
    expect(lines.fields).toEqual([
      {
        label: 'attached to',
        value:
          'the scope orders:read: every token the scope is granted to, of any client',
      },
      { label: 'name', value: 'Tier' },
      { label: 'type', value: 'constant' },
      { label: 'claim', value: '["org","tier"]' },
      { label: 'written to', value: 'access_token, userinfo' },
      { label: 'value', value: '{"level":"gold"}' },
    ]);
  });

  it('shows a change as each line beside the one it replaces, the attachment kept', () => {
    const state = mapper();
    const lines = mapperChangeLines(state, {
      name: 'Roles',
      definition: {
        type: 'role',
        claim: ['roles'],
        tokens: ['access_token'],
        client: 'orders-app',
      },
    });
    expect(lines.problems).toEqual([]);
    expect(lines.fields).toEqual([
      {
        label: 'attached to',
        value:
          'the client orders-app: every token of the client that names an account',
        before:
          'the client orders-app: every token of the client that names an account',
      },
      { label: 'name', value: 'Roles', before: 'Groups' },
      { label: 'type', value: 'role', before: 'group' },
      { label: 'claim', value: '["roles"]', before: '["groups"]' },
      {
        label: 'written to',
        value: 'access_token',
        before: 'access_token, id_token',
      },
      { label: 'roles of', value: 'the client orders-app', before: 'none' },
    ]);
    expect(mapperDeleteLines(state).map((field) => field.label)).toEqual([
      'attached to',
      'name',
      'type',
      'claim',
      'written to',
    ]);
  });

  it('refuses a change an approver could not be shown whole: a long constant, before it is filed', () => {
    const long = {
      type: 'constant',
      claim: ['note'],
      tokens: ['id_token'],
      value: 'x'.repeat(1010),
    };
    expect(
      mapperCreateLines({
        client_id: 'orders-app',
        name: 'Note',
        definition: long,
      }).problems
    ).toHaveLength(1);
    expect(
      mapperCreateBodySchema.safeParse({
        client_id: 'orders-app',
        name: 'Note',
        definition: long,
      }).success
    ).toBe(false);
    expect(() =>
      assertMapperUpdate(mapper(), { definition: long }, new Set())
    ).toThrow(expect.objectContaining({ statusCode: 422 }));
  });

  it('renders an update and a deletion against the mapper they were filed against, and nothing without it', () => {
    const state = mapper();
    const update = operation(MAPPER_OPERATION_IDS.update).render;
    const remove = operation(MAPPER_OPERATION_IDS.delete).render;
    if (update === undefined || remove === undefined)
      throw new Error('no renderer');
    const rendered = update({ ...patch({ name: 'Teams' }), state } as never);
    expect(rendered.fields).toContainEqual({
      label: 'name',
      value: 'Teams',
      before: 'Groups',
    });
    expect(() => update({ ...patch({ name: 'Teams' }) } as never)).toThrow();
    expect(remove({ ...patch(null), state } as never).fields).toContainEqual({
      label: 'name',
      value: 'Groups',
    });
    expect(() => remove({ ...patch(null) } as never)).toThrow();
  });
});

describe('the state of a token mapper operation (#704)', () => {
  const loadState = (id: string) => {
    const found = operation(id).loadState;
    if (found === undefined) throw new Error(`${id} reads no state`);
    return found;
  };

  it('is 404 for a mapper the realm does not have, one of another realm included', async () => {
    const { request, findById } = pipelineRequest(undefined);
    await expect(
      loadState(MAPPER_OPERATION_IDS.delete)(request, patch(null))
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(findById).toHaveBeenCalledWith(REALM, MAPPER_ID, 'tx');
  });

  it('reads the mapper with its client, and refuses a reserved claim before an update is filed', async () => {
    const { request } = pipelineRequest(row());
    await expect(
      loadState(MAPPER_OPERATION_IDS.delete)(request, patch(null))
    ).resolves.toMatchObject({ id: MAPPER_ID, client_id: 'orders-app' });
    await expect(
      loadState(MAPPER_OPERATION_IDS.update)(
        pipelineRequest(row()).request,
        patch({
          definition: { type: 'group', claim: ['email'], tokens: ['id_token'] },
        })
      )
    ).rejects.toMatchObject({ statusCode: 422 });
    await expect(
      loadState(MAPPER_OPERATION_IDS.update)(
        pipelineRequest(row(), [RESOURCE]).request,
        patch({ definition: { type: 'audience', resource: RESOURCE } })
      )
    ).resolves.toMatchObject({ id: MAPPER_ID });
  });
});

describe('the token mapper routes in the admin OpenAPI document (#704)', () => {
  it("pass the API conventions against the server's own registry", async () => {
    const [
      { default: Fastify },
      { default: swagger },
      zod,
      { adminOpenapiOptions },
      pipeline,
    ] = await Promise.all([
      import('fastify'),
      import('@fastify/swagger'),
      import('fastify-type-provider-zod'),
      import('../openapi-options'),
      import('../pipeline'),
    ]);
    const { checkApiConventions } =
      await import('../../api-conventions/openapi-conventions');
    const { mapperRoutes } = await import('./routes');

    const app = Fastify({ logger: false });
    try {
      app.setValidatorCompiler(zod.validatorCompiler);
      app.setSerializerCompiler(zod.serializerCompiler);
      await app.register(swagger, adminOpenapiOptions);
      const uncounted: AdminRateLimitCheck = async () => ({
        isAllowed: true,
        key: 'uncounted',
      });
      await app.register(pipeline.adminPipeline, {
        registry: OPERATION_REGISTRY,
        refusalsByAddress: uncounted,
        tokenRefusalsByAddress: uncounted,
        callsBySubject: uncounted,
        routes: async (scope) => {
          await scope.register(mapperRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
      };
      expect(Object.keys(document.paths)).toEqual([
        '/admin/v1-rc.0/realms/{realmId}/mappers',
        '/admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}',
        '/admin/v1-rc.0/realms/{realmId}/mappers/dry-run',
      ]);
      const one = defined(
        document.paths['/admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}']
      );
      expect(one['patch']).toMatchObject({
        operationId: 'mappers.update',
        'x-qauth-class': 'security',
        'x-qauth-effects': ['token-content'],
      });
      expect(JSON.stringify(defined(one['patch'])['requestBody'])).toContain(
        'AdminTokenMapperPatch'
      );
      expect(JSON.stringify(defined(one['get'])['responses'])).toContain(
        'AdminTokenMapper'
      );
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(6);
    } finally {
      await app.close();
    }
  });

  it('skips a test registry without its operations', async () => {
    const { mapperRoutes } = await import('./routes');
    const get = vi.fn();
    const fastify = {
      withTypeProvider: () => ({ get, post: get, patch: get, delete: get }),
      adminApi: { registry: { get: () => undefined } },
    };
    await mapperRoutes(fastify as never, {});
    expect(get).not.toHaveBeenCalled();
    const partial = {
      ...fastify,
      adminApi: {
        registry: {
          get: (id: string) =>
            id === MAPPER_OPERATION_IDS.list ? operation(id) : undefined,
        },
      },
    };
    await expect(mapperRoutes(partial as never, {})).rejects.toThrow(
      /only some/
    );
  });
});
