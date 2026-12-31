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
import { ANY_CLIENT_LINE } from '../resource-servers/approval-lines';
import {
  scopeChangeLines,
  scopeCreateLines,
  UPDATE_HEADER_LINES,
} from './approval-lines';
import {
  applyScopePatch,
  assertScopeDeletable,
  assertScopeUpdate,
  SCOPE_OPERATION_IDS,
  scopePatchProblems,
} from './operations';
import { previewScopePatch } from './preview';
import {
  type AdminScope,
  adminScopeOf,
  adminScopeSchema,
  adminScopeVersion,
  type RealmScopeRecord,
} from './representation';
import { scopeCreateBodySchema, scopePatchBodySchema } from './routes';

/**
 * The scope catalog operations of the admin API (#702), without a listener:
 * their classification and permissions, the representation, the patch and
 * its refusals, a system scope's meaning, what an approver is shown (every
 * value whole, or the change is refused), the preview, and the routes in the
 * admin document. The routes behind the pipeline, their approvals and their
 * writes are exercised against real containers in
 * `scope-catalog.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const SCOPE_ID = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e91';

/** A stored catalog entry, as the repository returns it. */
function row(overrides: Partial<RealmScopeRecord> = {}): RealmScopeRecord {
  return {
    id: SCOPE_ID,
    realmId: REALM,
    scope: 'notes:read',
    text: { en: 'Read your notes', de: 'Deine Notizen lesen' },
    sensitive: false,
    anyClient: false,
    clientIds: ['notes-app', 'https://agent.example.com/client.json'],
    system: false,
    version: 3,
    createdAt: Date.UTC(2026, 10, 1),
    updatedAt: Date.UTC(2026, 10, 2),
    ...overrides,
  };
}

const scope = (overrides: Partial<RealmScopeRecord> = {}): AdminScope =>
  adminScopeOf(row(overrides));

const OPENID = (): AdminScope =>
  scope({
    scope: 'openid',
    text: { en: 'Verify your identity' },
    anyClient: true,
    clientIds: [],
    system: true,
  });

const patch = (body: unknown) => ({
  method: 'PATCH',
  params: { realmId: REALM, scopeId: SCOPE_ID },
  query: {},
  body,
});

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

/** A request behind the pipeline whose repository answers `found`. */
function pipelineRequest(found: RealmScopeRecord | undefined) {
  const findById = vi.fn(async () => found);
  const request = {
    adminPipeline: {
      authority: { targetRealm: { id: REALM } },
      transaction: 'tx',
    },
    server: { repositories: { realmScopes: { findById } } },
  } as unknown as FastifyRequest;
  return { request, findById };
}

describe('the scope catalog operations in the registry (#702)', () => {
  it('reads with scopes.read, and writes as security operations with token-content', () => {
    const shape = Object.values(SCOPE_OPERATION_IDS).map((id) => {
      const entry = operation(id);
      return [entry.id, entry.class, entry.effects, entry.permissions];
    });
    expect(shape).toEqual([
      ['scopes.list', 'read', [], ['scopes.read']],
      ['scopes.get', 'read', [], ['scopes.read']],
      ['scopes.create', 'security', ['token-content'], ['scopes.security']],
      ['scopes.update', 'security', ['token-content'], ['scopes.security']],
      ['scopes.preview', 'read', [], ['scopes.read']],
      ['scopes.delete', 'security', ['token-content'], ['scopes.security']],
    ]);
    expect(OPERATION_REGISTRY.permissions.get('scopes.read')?.class).toBe(
      'read'
    );
    expect(OPERATION_REGISTRY.permissions.get('scopes.security')?.class).toBe(
      'security'
    );
  });

  it('takes the reserved ids, none classifying: every request needs its declaration', () => {
    for (const id of ['scopes.create', 'scopes.update', 'scopes.delete']) {
      const entry = RESERVED_OPERATIONS.find(
        (candidate) => candidate.id === id
      );
      expect(entry, id).toMatchObject({ effects: ['token-content'] });
      expect(entry?.requestDependent, id).toBeUndefined();
      expect(entry?.source, id).toContain('#702');
    }
    const classifying = Object.values(SCOPE_OPERATION_IDS).filter(
      (id) => operation(id).classify !== undefined
    );
    expect(classifying).toEqual([]);
  });

  it('gives the permissions to the built-in roles that hold the client ones', () => {
    for (const role of Object.values(BUILT_IN_ROLES)) {
      const held = new Set(role.permissionIds);
      expect(held.has('scopes.read'), role.name).toBe(held.has('clients.read'));
      expect(held.has('scopes.security'), role.name).toBe(
        held.has('clients.security')
      );
    }
  });

  it('keeps every change of the catalog from qauth:admin:write: only qauth:admin:security reaches it', () => {
    const all = BUILT_IN_ROLES['security-admin'].permissionIds;
    expect([...effectivePermissions(all, ['qauth:admin:write'])]).not.toContain(
      'scopes.security'
    );
    expect([...effectivePermissions(all, ['qauth:admin:read'])]).not.toContain(
      'scopes.security'
    );
    expect([...effectivePermissions(all, ['qauth:admin:security'])]).toContain(
      'scopes.security'
    );
  });

  it('classifies an update as a security change on every request, a narrowing too, bound to the version', () => {
    const state = scope();
    for (const body of [
      {},
      { text: { en: 'Read notes' } },
      { clients: ['notes-app'] },
    ]) {
      expect(
        classifyRequest(
          OPERATION_REGISTRY,
          operation(SCOPE_OPERATION_IDS.update),
          patch(body),
          state,
          adminScopeVersion(state)
        ),
        JSON.stringify(body)
      ).toMatchObject({
        class: 'security',
        effects: ['token-content'],
        permissions: ['scopes.security'],
        stateVersion: '3',
        failedClosed: null,
      });
    }
  });
});

describe('the scope representation (#702)', () => {
  it('shows the value, each text, the flag, the clients, whether it is a system scope, the version and the times', () => {
    const shown = scope();
    expect(shown).toEqual({
      id: SCOPE_ID,
      scope: 'notes:read',
      text: { en: 'Read your notes', de: 'Deine Notizen lesen' },
      sensitive: false,
      clients: ['notes-app', 'https://agent.example.com/client.json'],
      system: false,
      version: 3,
      createdAt: '2026-11-01T00:00:00.000Z',
      updatedAt: '2026-11-02T00:00:00.000Z',
    });
    expect(adminScopeSchema.parse(shown)).toEqual(shown);
    expect(scope({ anyClient: true, clientIds: [] }).clients).toBe(
      'any_client'
    );
    expect(OPENID()).toMatchObject({ system: true, clients: 'any_client' });
  });

  it('copies the row, so a change of the representation never reaches it', () => {
    const stored = row();
    const shown = adminScopeOf(stored);
    (shown.text as Record<string, string>)['en'] = 'Changed';
    (shown.clients as string[]).push('other');
    expect(stored.text['en']).toBe('Read your notes');
    expect(stored.clientIds).toHaveLength(2);
  });
});

describe('a merge patch of a scope (#702)', () => {
  it('replaces the text and the clients whole, sets the flag, and keeps what it leaves out', () => {
    const state = scope();
    expect(applyScopePatch(state, { text: { en: 'Read notes' } })).toEqual({
      text: { en: 'Read notes' },
      sensitive: false,
      clients: state.clients,
    });
    expect(
      applyScopePatch(state, { clients: 'any_client', sensitive: true })
    ).toEqual({
      text: state.text,
      sensitive: true,
      clients: 'any_client',
    });
    expect(
      applyScopePatch(scope({ sensitive: true }), { sensitive: null }).sensitive
    ).toBe(false);
    expect(applyScopePatch(state, {})).toEqual({
      text: state.text,
      sensitive: false,
      clients: state.clients,
    });
  });

  it('refuses a change of the value and a null text or clients, with 422', () => {
    const state = scope();
    expect(scopePatchProblems(state, { scope: 'notes:write' })).toEqual([
      expect.objectContaining({ pointer: '/scope' }),
    ]);
    expect(scopePatchProblems(state, { scope: 'notes:read' })).toEqual([]);
    expect(scopePatchProblems(state, { text: null, clients: null })).toEqual([
      expect.objectContaining({ pointer: '/text' }),
      expect.objectContaining({ pointer: '/clients' }),
    ]);
    expect(() => assertScopeUpdate(state, { scope: 'other' })).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
  });

  it('keeps a system scope’s meaning: its text alone changes', () => {
    const state = OPENID();
    expect(
      scopePatchProblems(state, { text: { en: 'Prove who you are' } })
    ).toEqual([]);
    expect(
      scopePatchProblems(state, { clients: 'any_client', sensitive: false })
    ).toEqual([]);
    expect(
      scopePatchProblems(state, { sensitive: true, clients: ['notes-app'] })
    ).toEqual([
      expect.objectContaining({ pointer: '/sensitive' }),
      expect.objectContaining({ pointer: '/clients' }),
    ]);
    expect(() => assertScopeUpdate(state, { clients: ['notes-app'] })).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
  });

  it('never deletes a system scope, with 422, and deletes any other', () => {
    expect(() => assertScopeDeletable(OPENID())).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
    expect(() => assertScopeDeletable(scope())).not.toThrow();
  });

  it('takes the shared rules in its bodies: no QAuth scope, no pattern, English always', () => {
    const ok = {
      scope: 'notes:write',
      text: { en: 'Change your notes' },
      clients: 'any_client',
    };
    expect(scopeCreateBodySchema.safeParse(ok).success).toBe(true);
    for (const name of [
      'openid',
      'agent:readonly',
      'qauth:admin:write',
      'QAuth:admin:read',
      'notes:*',
      'notes:{id}',
      'two words',
      'x'.repeat(129),
    ]) {
      expect(
        scopeCreateBodySchema.safeParse({ ...ok, scope: name }).success,
        name
      ).toBe(false);
    }
    expect(
      scopeCreateBodySchema.safeParse({ ...ok, text: { de: 'Notizen' } })
        .success
    ).toBe(false);
    expect(
      scopeCreateBodySchema.safeParse({
        ...ok,
        text: { en: 'Read <b>notes</b>' },
      }).success
    ).toBe(false);
    expect(
      scopeCreateBodySchema.safeParse({ ...ok, clients: [] }).success
    ).toBe(false);
    expect(
      scopeCreateBodySchema.safeParse({ ...ok, system: true }).success
    ).toBe(false);
    expect(scopePatchBodySchema.safeParse({ system: false }).success).toBe(
      false
    );
    expect(
      scopePatchBodySchema.safeParse({ sensitive: null, clients: ['a'] })
        .success
    ).toBe(true);
  });
});

describe('the state of a scope operation (#702)', () => {
  const loadState = (id: string) => {
    const found = operation(id).loadState;
    if (found === undefined) throw new Error(`${id} reads no state`);
    return found;
  };

  it('is 404 for a scope the realm does not have, one of another realm included', async () => {
    const { request, findById } = pipelineRequest(undefined);
    await expect(
      loadState(SCOPE_OPERATION_IDS.delete)(request, patch(null))
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(findById).toHaveBeenCalledWith(REALM, SCOPE_ID, 'tx');
  });

  it('refuses a system scope’s deletion and a change of its meaning before either is filed', async () => {
    const system = row({
      scope: 'openid',
      text: { en: 'Verify your identity' },
      anyClient: true,
      clientIds: [],
      system: true,
    });
    await expect(
      loadState(SCOPE_OPERATION_IDS.delete)(
        pipelineRequest(system).request,
        patch(null)
      )
    ).rejects.toMatchObject({ statusCode: 422 });
    await expect(
      loadState(SCOPE_OPERATION_IDS.update)(
        pipelineRequest(system).request,
        patch({ sensitive: true })
      )
    ).rejects.toMatchObject({ statusCode: 422 });
    await expect(
      loadState(SCOPE_OPERATION_IDS.update)(
        pipelineRequest(system).request,
        patch({ text: { en: 'Prove who you are' } })
      )
    ).resolves.toMatchObject({ scope: 'openid', version: 3 });
  });
});

describe('what an approver is shown of a scope operation (#702)', () => {
  const render = (id: string, body: unknown, state?: AdminScope) => {
    const entry = operation(id);
    if (entry.render === undefined) throw new Error(`${id} renders nothing`);
    return entry.render({
      operationId: id,
      method: 'POST',
      params: { realmId: REALM, scopeId: SCOPE_ID },
      query: {},
      body,
      ...(state === undefined ? {} : { state }),
    });
  };

  it('shows an addition whole: the scope with its flag, every locale’s text, every client', () => {
    const shown = render(SCOPE_OPERATION_IDS.create, {
      scope: 'notes:delete',
      text: { en: 'Delete your notes', de: 'Deine Notizen löschen' },
      sensitive: true,
      clients: ['notes-app', 'cli'],
    });
    expect(shown.title).toBe('Add a scope to the catalog');
    expect(shown.fields?.slice(1)).toEqual([
      { label: 'scope, sensitive', value: 'notes:delete' },
      { label: 'consent text (en)', value: 'notes:delete — Delete your notes' },
      {
        label: 'consent text (de)',
        value: 'notes:delete — Deine Notizen löschen',
      },
      { label: 'open to client', value: 'notes-app' },
      { label: 'open to client', value: 'cli' },
    ]);
  });

  it('shows an update as each text and flag beside the one it replaces, and each client removed and added', () => {
    const state = scope();
    const shown = render(
      SCOPE_OPERATION_IDS.update,
      {
        text: { en: 'Read all your notes', fr: 'Lire vos notes' },
        sensitive: true,
        clients: ['notes-app', 'cli'],
      },
      state
    );
    expect(shown.fields).toEqual([
      { label: 'scope', value: 'notes:read' },
      { label: 'sensitive', before: 'no', value: 'yes' },
      {
        label: 'consent text removed (de)',
        value: 'notes:read — Deine Notizen lesen',
      },
      {
        label: 'consent text (en)',
        before: 'notes:read — Read your notes',
        value: 'notes:read — Read all your notes',
      },
      {
        label: 'consent text added (fr)',
        value: 'notes:read — Lire vos notes',
      },
      {
        label: 'client removed',
        value: 'https://agent.example.com/client.json',
      },
      { label: 'client added', value: 'cli' },
    ]);
    expect(
      render(
        SCOPE_OPERATION_IDS.update,
        { clients: 'any_client' },
        state
      ).fields?.slice(1)
    ).toEqual([
      {
        label: 'open to',
        before: 'only the clients listed',
        value: ANY_CLIENT_LINE,
      },
    ]);
    expect(
      render(
        SCOPE_OPERATION_IDS.update,
        { clients: ['cli'] },
        scope({ anyClient: true, clientIds: [] })
      ).fields?.slice(1)
    ).toEqual([
      {
        label: 'open to',
        before: ANY_CLIENT_LINE,
        value: 'only the clients listed below',
      },
      { label: 'open to client', value: 'cli' },
    ]);
  });

  it('shows a deletion as the scope stood, and refuses an update or a deletion without it', () => {
    expect(
      render(SCOPE_OPERATION_IDS.delete, null, scope()).fields?.slice(0, 2)
    ).toEqual([
      { label: 'scope', value: 'notes:read' },
      {
        label: 'open to',
        value: 'notes-app https://agent.example.com/client.json',
      },
    ]);
    expect(() => render(SCOPE_OPERATION_IDS.delete, null)).toThrow();
    expect(() => render(SCOPE_OPERATION_IDS.update, {})).toThrow();
  });

  it('refuses a change an approver could not be shown whole', () => {
    const many = Array.from({ length: 60 }, (_, index) => `client-${index}`);
    expect(
      scopeChangeLines(
        scope(),
        { ...scope(), clients: many },
        UPDATE_HEADER_LINES
      ).problems
    ).toEqual([expect.objectContaining({ pointer: '' })]);
    expect(() => assertScopeUpdate(scope(), { clients: many })).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
    expect(
      scopeCreateLines(
        { scope: 'notes:read', text: { en: 'a' }, clients: many },
        1
      ).problems
    ).toHaveLength(1);
    expect(
      scopeCreateBodySchema.safeParse({
        scope: 'notes:read',
        text: { en: 'a' },
        clients: many,
      }).success
    ).toBe(false);
  });
});

describe('the preview of a scope update (#702)', () => {
  it('lists the text, the flag and the clients it changes, each with its direction, all needing approval', () => {
    const state = scope();
    const preview = previewScopePatch(
      OPERATION_REGISTRY,
      { realmId: REALM, scopeId: SCOPE_ID },
      { text: { en: 'Read notes' }, sensitive: true, clients: ['notes-app'] },
      state
    );
    expect(preview.classification).toMatchObject({
      class: 'security',
      stateVersion: '3',
    });
    expect(
      preview.changes.map((change) => [change.path, change.direction])
    ).toEqual([
      ['text', 'loosening'],
      ['sensitive', 'tightening'],
      ['clients', 'tightening'],
    ]);
    for (const change of preview.changes) {
      expect(change.classification).toEqual({
        class: 'security',
        effects: ['token-content'],
        permissions: ['scopes.security'],
      });
    }
    expect(
      previewScopePatch(
        OPERATION_REGISTRY,
        { realmId: REALM, scopeId: SCOPE_ID },
        { sensitive: false, clients: 'any_client' },
        scope({ sensitive: true })
      ).changes.map((change) => [change.path, change.direction])
    ).toEqual([
      ['sensitive', 'loosening'],
      ['clients', 'loosening'],
    ]);
    expect(
      previewScopePatch(
        OPERATION_REGISTRY,
        { realmId: REALM, scopeId: SCOPE_ID },
        {},
        state
      ).changes
    ).toEqual([]);
  });
});

describe('the scope routes in the admin OpenAPI document (#702)', () => {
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
    const { scopeRoutes } = await import('./routes');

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
          await scope.register(scopeRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
      };
      expect(Object.keys(document.paths)).toEqual([
        '/admin/v1-rc.0/realms/{realmId}/scopes',
        '/admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}',
        '/admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}/preview',
      ]);
      const one = defined(
        document.paths['/admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}']
      );
      expect(one['patch']).toMatchObject({
        operationId: 'scopes.update',
        'x-qauth-class': 'security',
        'x-qauth-effects': ['token-content'],
      });
      expect(JSON.stringify(defined(one['patch'])['requestBody'])).toContain(
        'AdminScopePatch'
      );
      expect(JSON.stringify(defined(one['get'])['responses'])).toContain(
        'AdminScope'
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
    const { scopeRoutes } = await import('./routes');
    const get = vi.fn();
    const fastify = {
      withTypeProvider: () => ({ get, post: get, patch: get, delete: get }),
      adminApi: { registry: { get: () => undefined } },
    };
    await scopeRoutes(fastify as never, {});
    expect(get).not.toHaveBeenCalled();
    const partial = {
      ...fastify,
      adminApi: {
        registry: {
          get: (id: string) =>
            id === SCOPE_OPERATION_IDS.list ? operation(id) : undefined,
        },
      },
    };
    await expect(scopeRoutes(partial as never, {})).rejects.toThrow(
      /only some/
    );
  });
});
