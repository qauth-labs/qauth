import { NotFoundError } from '@qauth-labs/shared-errors';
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
  upstreamMapperChangeLines,
  upstreamMapperCreateLines,
} from './approval-lines';
import {
  applyUpstreamMapperPatch,
  assertUpstreamMapperUpdate,
  resolveUpstreamProvider,
  UPSTREAM_MAPPER_OPERATION_IDS,
} from './operations';
import {
  type AdminUpstreamMapper,
  adminUpstreamMapperOf,
  adminUpstreamMapperSchema,
  adminUpstreamMapperVersion,
} from './representation';
import {
  upstreamMapperCreateBodySchema,
  upstreamMapperPatchBodySchema,
} from './routes';

/**
 * The identity-provider mapper operations of the admin API (#713), without a
 * listener: their classification and permissions, the provider a path names,
 * the patch and its refusals, the attributes a body never reaches the
 * handler with, what an approver is shown, and the routes in the admin
 * document. The routes behind the pipeline, their approvals and their writes
 * are exercised against real containers in
 * `admin-upstream-mappers.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const MAPPER_ID = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const PROVIDER = 'oidc_corp';
const DEPARTMENT = {
  claim: ['org', 'unit'],
  attribute: 'department',
  transform: 'trim',
} as const;
const FIELDS = new Set(['department', 'team']);
const SECURITY = 'upstreamProviders.mappers.security';
const READ = 'upstreamProviders.mappers.read';

/** A stored mapper of the generic provider, as the repository returns it. */
const row = () => ({
  id: MAPPER_ID,
  realmId: REALM,
  providerType: PROVIDER,
  pluginId: null,
  name: 'Department',
  definition: { ...DEPARTMENT, claim: [...DEPARTMENT.claim] },
  version: 4,
  createdAt: Date.UTC(2026, 11, 1),
  updatedAt: Date.UTC(2026, 11, 2),
});

const mapper = (): AdminUpstreamMapper =>
  adminUpstreamMapperOf(row(), PROVIDER);

const patch = (body: unknown, params: Record<string, string> = {}) => ({
  method: 'PATCH',
  params: {
    realmId: REALM,
    provider: PROVIDER,
    mapperId: MAPPER_ID,
    ...params,
  },
  query: {},
  body,
});

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

const PLUGIN = {
  id: 'corp-sso',
  type: 'corp_sso',
  package: '@example/qauth-plugin-corp-sso',
};
const PLUGIN_STATE = {
  pluginPackage: PLUGIN.package,
  pluginType: PLUGIN.type,
  enabled: false,
};

/** A server with the generic provider, the plugin and `pluginState`, and the mapper. */
function server(pluginState: unknown = PLUGIN_STATE) {
  const findMapper = vi.fn(
    async (_realmId: string, provider: { providerType?: string }, id: string) =>
      provider.providerType === PROVIDER && id === MAPPER_ID ? row() : undefined
  );
  return {
    findMapper,
    value: {
      authMethodPluginDescriptions: { installed: [PLUGIN] },
      policyStore: {
        get: vi.fn(async () => ({
          policies: {
            userProfile: { fields: [...FIELDS].map((name) => ({ name })) },
          },
        })),
      },
      repositories: {
        realmUpstreamProviders: {
          // Switched off: its mappers are managed all the same.
          find: vi.fn(async (_realmId: string, type: string) =>
            type === PROVIDER ? { type, enabled: false } : undefined
          ),
        },
        realmAuthMethodPlugins: { find: vi.fn(async () => pluginState) },
        upstreamProviderMappers: { findById: findMapper },
      },
    },
  };
}

function pipelineRequest() {
  const made = server();
  const request = {
    adminPipeline: {
      authority: { targetRealm: { id: REALM } },
      transaction: 'tx',
    },
    server: made.value,
  } as unknown as FastifyRequest;
  return { request, findMapper: made.findMapper };
}

describe('the identity-provider mapper operations in the registry (#713)', () => {
  it('reads with its own read permission, and writes as security operations with credential-path', () => {
    expect(
      Object.values(UPSTREAM_MAPPER_OPERATION_IDS).map((id) => {
        const entry = operation(id);
        return [
          entry.id,
          entry.class,
          entry.effects,
          entry.permissions,
          entry.classify,
        ];
      })
    ).toEqual([
      ['upstreamProviders.mappers.list', 'read', [], [READ], undefined],
      ['upstreamProviders.mappers.get', 'read', [], [READ], undefined],
      [
        'upstreamProviders.mappers.create',
        'security',
        ['credential-path'],
        [SECURITY],
        undefined,
      ],
      [
        'upstreamProviders.mappers.update',
        'security',
        ['credential-path'],
        [SECURITY],
        undefined,
      ],
      [
        'upstreamProviders.mappers.delete',
        'security',
        ['credential-path'],
        [SECURITY],
        undefined,
      ],
    ]);
    for (const id of ['create', 'update', 'delete']) {
      expect(
        RESERVED_OPERATIONS.find(
          (entry) => entry.id === `upstreamProviders.mappers.${id}`
        )
      ).toMatchObject({
        effects: ['credential-path'],
        source: expect.stringContaining('#713'),
      });
    }
  });

  it('is reached with qauth:admin:security alone, never with qauth:admin:write', () => {
    const roles = [
      BUILT_IN_ROLES['security-admin'].permissionIds,
      [READ, SECURITY],
    ];
    for (const held of roles) {
      expect([
        ...effectivePermissions(held, [
          'qauth:admin:read',
          'qauth:admin:write',
        ]),
      ]).not.toContain(SECURITY);
      expect([
        ...effectivePermissions(held, ['qauth:admin:security']),
      ]).toContain(SECURITY);
    }
    expect(BUILT_IN_ROLES.editor.permissionIds).not.toContain(SECURITY);
    expect(BUILT_IN_ROLES.viewer.permissionIds).toContain(READ);
  });

  it('classifies every update and deletion as a security change bound to the version', () => {
    const state = mapper();
    for (const [id, request] of [
      [UPSTREAM_MAPPER_OPERATION_IDS.update, patch({})],
      [UPSTREAM_MAPPER_OPERATION_IDS.update, patch({ name: 'Unit' })],
      [
        UPSTREAM_MAPPER_OPERATION_IDS.delete,
        { ...patch(null), method: 'DELETE' },
      ],
    ] as const) {
      expect(
        classifyRequest(
          OPERATION_REGISTRY,
          operation(id),
          request,
          state,
          adminUpstreamMapperVersion(state)
        )
      ).toMatchObject({
        class: 'security',
        effects: ['credential-path'],
        permissions: [SECURITY],
        stateVersion: '4',
        failedClosed: null,
      });
    }
  });
});

describe('the provider a path names (#713)', () => {
  const resolve = (type: string, pluginState?: unknown) =>
    resolveUpstreamProvider(
      server(pluginState === undefined ? PLUGIN_STATE : pluginState)
        .value as never,
      REALM,
      type
    );

  it('is a generic provider by its type, or an installed plugin with its own state, on or off', async () => {
    expect(await resolve(PROVIDER)).toEqual({ providerType: PROVIDER });
    expect(await resolve('corp_sso')).toEqual({ pluginId: 'corp-sso' });
  });

  it('is 404 for a type the realm does not have, and for a plugin state another package wrote', async () => {
    await expect(resolve('oidc_other')).rejects.toBeInstanceOf(NotFoundError);
    await expect(resolve('other')).rejects.toBeInstanceOf(NotFoundError);
    // The password method and the plugin's id are no provider types.
    await expect(resolve('password')).rejects.toBeInstanceOf(NotFoundError);
    await expect(
      resolve('corp_sso', {
        ...PLUGIN_STATE,
        pluginPackage: '@example/another',
      })
    ).rejects.toBeInstanceOf(NotFoundError);
  });
});

describe('the identity-provider mapper representation and its patch (#713)', () => {
  it('shows the provider by its type, the name, the document, the version and the times', () => {
    expect(adminUpstreamMapperSchema.parse(mapper())).toEqual({
      id: MAPPER_ID,
      provider: PROVIDER,
      name: 'Department',
      definition: DEPARTMENT,
      version: 4,
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-02T00:00:00.000Z',
    });
  });

  it('replaces the name and the document whole, and keeps what the patch leaves out', () => {
    const team = { claim: ['team'], attribute: 'team' };
    expect(applyUpstreamMapperPatch(mapper(), { name: 'Unit' })).toEqual({
      name: 'Unit',
      definition: DEPARTMENT,
    });
    expect(
      assertUpstreamMapperUpdate(mapper(), { definition: team }, FIELDS)
    ).toEqual({
      name: 'Department',
      definition: team,
    });
  });

  it('refuses, with 422, a member set to null and an attribute no upstream claim writes', () => {
    const refuse = (body: unknown) =>
      expect(
        () => assertUpstreamMapperUpdate(mapper(), body, FIELDS),
        JSON.stringify(body)
      );
    refuse({ name: null }).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
    refuse({ definition: null }).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
    for (const attribute of ['sub', 'groups', 'phoneVerified', 'costCentre']) {
      refuse({ definition: { claim: ['x'], attribute } }).toThrow(
        expect.objectContaining({ statusCode: 422 })
      );
    }
  });
});

describe('the bodies an attribute no upstream claim writes never passes (#713)', () => {
  const create = (attribute: string) =>
    upstreamMapperCreateBodySchema.safeParse({
      name: 'Mapper',
      definition: { claim: ['x'], attribute },
    });

  // Acceptance criterion: `sub`, a role, a group and a verified flag are refused at save.
  it.each([
    'sub',
    'email',
    'role',
    'roles',
    'realmRoles',
    'resourceAccess',
    'group',
    'groups',
    'verified',
    'emailVerified',
    'phoneNumberVerified',
  ])('refuses %s', (attribute) => {
    const parsed = create(attribute);
    expect(parsed.success).toBe(false);
    expect(JSON.stringify(parsed.error?.issues)).toContain(
      'reserved_attribute'
    );
    expect(
      upstreamMapperPatchBodySchema.safeParse({
        definition: { claim: ['x'], attribute },
      }).success
    ).toBe(false);
  });

  it('leaves whether the schema holds the attribute to the realm, which only the handler reads', () => {
    expect(create('department').success).toBe(true);
    expect(create('costCentre').success).toBe(true);
  });

  it('takes a name of one line and no other member', () => {
    const body = { name: 'Department', definition: DEPARTMENT };
    expect(upstreamMapperCreateBodySchema.safeParse(body).success).toBe(true);
    for (const wrong of [
      { ...body, name: ' Padded ' },
      { ...body, name: 'Two\nlines' },
      { ...body, provider: 'oidc_other' },
      { ...body, definition: { ...DEPARTMENT, verified: true } },
      { ...body, definition: { ...DEPARTMENT, transform: 'reverse' } },
    ]) {
      expect(
        upstreamMapperCreateBodySchema.safeParse(wrong).success,
        JSON.stringify(wrong)
      ).toBe(false);
    }
  });
});

describe('what an approver is shown of an identity-provider mapper change (#713)', () => {
  const render = (id: string, input: Record<string, unknown>) => {
    const renderer = operation(id).render;
    if (renderer === undefined) throw new Error(`${id} shows nothing`);
    return renderer(input as never);
  };

  it('shows an addition whole: the provider, the name and each member of the document', () => {
    const body = { name: 'Department', definition: DEPARTMENT };
    const shown = render(UPSTREAM_MAPPER_OPERATION_IDS.create, {
      ...patch(body),
      method: 'POST',
    });
    expect(shown.fields?.slice(1)).toEqual([
      { label: 'provider', value: 'oidc_corp: every sign-in through it' },
      { label: 'name', value: 'Department' },
      { label: 'claim', value: '["org","unit"]' },
      { label: 'attribute', value: 'department' },
      { label: 'transform', value: 'trim' },
    ]);
  });

  it('shows a change beside what it replaces, and nothing without the state it was filed against', () => {
    const body = { definition: { claim: ['team'], attribute: 'team' } };
    const shown = render(UPSTREAM_MAPPER_OPERATION_IDS.update, {
      ...patch(body),
      state: mapper(),
    });
    expect(shown.fields?.slice(2)).toEqual([
      { label: 'name', value: 'Department', before: 'Department' },
      { label: 'claim', value: '["team"]', before: '["org","unit"]' },
      { label: 'attribute', value: 'team', before: 'department' },
      { label: 'transform', value: 'none', before: 'trim' },
    ]);
    const removal = render(UPSTREAM_MAPPER_OPERATION_IDS.delete, {
      ...patch(null),
      state: mapper(),
    });
    expect(removal.fields).toContainEqual({
      label: 'attribute',
      value: 'department',
    });
    for (const id of ['update', 'delete'] as const) {
      expect(() =>
        render(UPSTREAM_MAPPER_OPERATION_IDS[id], patch({}))
      ).toThrow();
    }
  });

  it('takes no claim path too long for its approval line, on a create and a change alike', () => {
    const claim = Array.from({ length: 8 }, () => 'x'.repeat(200));
    const definition = { claim, attribute: 'department' };
    const { problems } = upstreamMapperCreateLines({
      name: 'Long',
      definition,
    });
    expect(
      upstreamMapperChangeLines(mapper(), { name: 'Long', definition }).problems
    ).toEqual(problems);
    // The body refuses it before its line is written, so no approver sees a path cut short.
    expect(
      upstreamMapperCreateBodySchema.safeParse({ name: 'Long', definition })
        .success
    ).toBe(false);
  });
});

describe('the state of an identity-provider mapper operation (#713)', () => {
  const loadState = (id: string) => {
    const found = operation(id).loadState;
    if (found === undefined) throw new Error(`${id} reads no state`);
    return found;
  };

  it('reads the mapper through its provider, in the handler’s transaction', async () => {
    const { request, findMapper } = pipelineRequest();
    await expect(
      loadState(UPSTREAM_MAPPER_OPERATION_IDS.delete)(request, patch(null))
    ).resolves.toEqual(mapper());
    expect(findMapper).toHaveBeenCalledExactlyOnceWith(
      REALM,
      { providerType: PROVIDER },
      MAPPER_ID,
      'tx'
    );
  });

  it('is 404 for a mapper named under another provider, and for an unknown provider', async () => {
    for (const provider of ['corp_sso', 'oidc_other']) {
      await expect(
        loadState(UPSTREAM_MAPPER_OPERATION_IDS.delete)(
          pipelineRequest().request,
          patch(null, { provider })
        )
      ).rejects.toBeInstanceOf(NotFoundError);
    }
  });

  it('refuses an attribute outside the profile schema before an update is filed', async () => {
    const update = loadState(UPSTREAM_MAPPER_OPERATION_IDS.update);
    await expect(
      update(
        pipelineRequest().request,
        patch({ definition: { claim: ['x'], attribute: 'costCentre' } })
      )
    ).rejects.toMatchObject({ statusCode: 422 });
    await expect(
      update(pipelineRequest().request, patch({ name: 'Unit' }))
    ).resolves.toMatchObject({ id: MAPPER_ID });
  });
});

describe('the identity-provider mapper routes in the admin OpenAPI document (#713)', () => {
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
    const { upstreamProviderMapperRoutes } = await import('./routes');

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
          await scope.register(upstreamProviderMapperRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
      };
      const base =
        '/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers';
      expect(Object.keys(document.paths)).toEqual([base, `${base}/{mapperId}`]);
      expect(document.paths[`${base}/{mapperId}`]?.['patch']).toMatchObject({
        operationId: 'upstreamProviders.mappers.update',
        'x-qauth-class': 'security',
        'x-qauth-effects': ['credential-path'],
      });
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(5);
    } finally {
      await app.close();
    }
  });
});
