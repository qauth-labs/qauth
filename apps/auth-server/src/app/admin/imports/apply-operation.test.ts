import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import { parseRealmFile, realmFileClientSchema } from '@qauth-labs/realm-file';
import { ForbiddenError } from '@qauth-labs/shared-errors';
import {
  ADMIN_DIFF_MAX_CHANGES,
  shortenedAdminDiff,
} from '@qauth-labs/shared-events';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it } from 'vitest';

import {
  classifyRequest,
  OPERATION_REGISTRY,
} from '../../helpers/admin-operations';
import { changeEventSides } from '../applied-change';
import { importApprovalFields } from './approval-fields';
import {
  UNWRITABLE_CLIENT_MEMBERS,
  unwritableMemberProblems,
} from './client-checks';
import {
  classifyImportApply,
  IMPORT_OPERATION_IDS,
  renderImportApply,
} from './operations';
import { type ImportPlan, planImport } from './plan';
import { auditedImport, importedFields } from './routes';
import type { ImportState } from './section';

/**
 * The operation that applies an import (#531), without a listener: each
 * request needs the dry run's permissions and every change's, a plan with a
 * security change is a security operation with the effect `import`, an
 * approver is shown every line of the plan or the import is refused, and the
 * audit row holds the plan without a secret.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';

const APP = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code', 'refresh_token'],
  redirect_uris: ['https://app.example.com/callback'],
  scopes: ['openid', 'profile'],
};

function stateOf(
  clients: readonly Record<string, unknown>[] = [APP]
): ImportState {
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 4,
    policies: structuredClone(defaultsFromEnv({})) as unknown as Record<
      string,
      unknown
    >,
    setSecrets: [],
    clients: clients.map((entry) => realmFileClientSchema.parse(entry)),
    unmanagedClients: new Map(),
    agentTypes: new Set(),
    scopes: [],
    roles: [],
    groups: [],
    resources: [],
    unmanagedResources: new Map(),
    approvedResources: new Set(),
    mappers: [],
    identityProviders: [],
    unmanagedIdentityProviders: new Map(),
    reservedClientId: () => undefined,
  };
}

const planOf = (file: Record<string, unknown>, state = stateOf()): ImportPlan =>
  planImport(state, parseRealmFile({ realm: 'acme', ...file }), {
    prune: false,
  });

/** The request of an apply of `plan`. */
const requestOf = (plan: ImportPlan) => ({
  method: 'POST',
  params: { realmId: REALM },
  query: {},
  body: { mode: 'apply', file: {}, planDigest: plan.digest },
});

const operation = OPERATION_REGISTRY.get(IMPORT_OPERATION_IDS.apply);

describe('realms.imports.apply (#531)', () => {
  it('is a self-protecting security operation that binds to the plan digest', () => {
    expect(operation).toMatchObject({
      class: 'security',
      selfProtecting: true,
      permissions: [
        'realms.import.plan',
        'realms.read',
        'clients.read',
        'resourceServers.read',
        'scopes.read',
        'roles.read',
        'groups.read',
        'mappers.read',
        'upstreamProviders.read',
        'upstreamProviders.mappers.read',
        'realms.policies.write',
        'realms.policies.security',
        'clients.write',
        'clients.security',
        'admins.security',
        'resourceServers.security',
        'scopes.security',
        'roles.write',
        'roles.security',
        'groups.security',
        'mappers.security',
        'upstreamProviders.security',
        'upstreamProviders.mappers.security',
      ],
    });
    expect(operation?.effects).toEqual(
      expect.arrayContaining(['import', 'credential-path'])
    );
    const plan = planOf({ clients: [APP] });
    expect(operation?.stateVersion?.(plan)).toBe(plan.digest);
  });

  it('classifies each request by the changes of its plan', () => {
    const empty = planOf({ clients: [APP] });
    const write = planOf({ clients: [{ ...APP, name: 'Renamed' }] });
    const security = planOf({
      policies: { password: { minLength: 8 } },
      clients: [
        {
          ...APP,
          redirect_uris: [...APP.redirect_uris, 'https://app.example.com/b'],
        },
      ],
    });
    const classify = (plan: ImportPlan) => {
      const classified = classifyRequest(
        OPERATION_REGISTRY,
        defined(operation),
        requestOf(plan),
        plan,
        plan.digest
      );
      return { ...classified, permissions: [...classified.permissions].sort() };
    };

    expect(classify(empty)).toMatchObject({
      class: 'read',
      effects: [],
      permissions: [
        'clients.read',
        'groups.read',
        'mappers.read',
        'realms.import.plan',
        'realms.read',
        'resourceServers.read',
        'roles.read',
        'scopes.read',
        'upstreamProviders.mappers.read',
        'upstreamProviders.read',
      ],
      failedClosed: null,
    });
    expect(classify(write)).toMatchObject({
      class: 'write',
      effects: [],
      permissions: [
        'clients.read',
        'clients.write',
        'groups.read',
        'mappers.read',
        'realms.import.plan',
        'realms.read',
        'resourceServers.read',
        'roles.read',
        'scopes.read',
        'upstreamProviders.mappers.read',
        'upstreamProviders.read',
      ],
      failedClosed: null,
    });
    expect(security.class).toBe('security');
    expect(classify(security)).toMatchObject({
      class: 'security',
      effects: ['credential-path', 'token-content', 'import'],
      permissions: [
        'clients.read',
        'clients.security',
        'groups.read',
        'mappers.read',
        'realms.import.plan',
        'realms.policies.security',
        'realms.read',
        'resourceServers.read',
        'roles.read',
        'scopes.read',
        'upstreamProviders.mappers.read',
        'upstreamProviders.read',
      ],
      failedClosed: null,
      stateVersion: security.digest,
    });
  });

  it('fails closed on a request that names another plan than its state', () => {
    const plan = planOf({ clients: [{ ...APP, name: 'Renamed' }] });
    expect(() =>
      classifyImportApply(
        { ...requestOf(plan), body: { planDigest: 'other' } },
        plan
      )
    ).toThrow('another plan');
    const classified = classifyRequest(
      OPERATION_REGISTRY,
      defined(operation),
      {
        ...requestOf(plan),
        body: { mode: 'apply', file: {}, planDigest: 'x'.repeat(43) },
      },
      plan,
      plan.digest
    );
    expect(classified.class).toBe('security');
    expect(classified.failedClosed).not.toBeNull();
  });
});

describe('what an import through the admin API refuses (#531)', () => {
  it('refuses a caller that cannot read the realm and its clients before reading anything', async () => {
    const request = {
      adminPipeline: {
        authority: {
          permissions: new Set([
            'realms.read',
            'clients.write',
            'clients.security',
          ]),
          targetRealm: { id: REALM, name: 'acme' },
        },
      },
      // Reading the realm would go through here: it must not be reached.
      server: new Proxy(
        {},
        { get: () => expect.unreachable('the realm was read') }
      ),
    } as unknown as FastifyRequest;
    const plan = planOf({ clients: [{ ...APP, name: 'Renamed' }] });

    await expect(
      operation?.loadState?.(request, requestOf(plan))
    ).rejects.toBeInstanceOf(ForbiddenError);
  });

  it('refuses a change of a member no admin operation writes, and a created client holding one', () => {
    expect(UNWRITABLE_CLIENT_MEMBERS).toEqual([
      'audience',
      'spawn_allowlist',
      'registered_rights',
      'event_audiences',
      'id_jag_targets',
      'webauthn_allowed_origins',
      'hosted_flows',
      'registration_challenge',
      'management_api_access',
    ]);
    const billing = {
      client_id: 'billing',
      name: 'Billing',
      grant_types: ['client_credentials'],
    };
    const file = {
      clients: [
        { ...APP, audience: ['https://api.example.com'] },
        {
          ...billing,
          webauthn_allowed_origins: ['https://billing.example.com'],
        },
      ],
    };
    const plan = planOf(file);
    expect(
      unwritableMemberProblems(parseRealmFile({ realm: 'acme', ...file }), plan)
    ).toEqual([
      {
        pointer: '/file/clients/0/audience',
        message: expect.stringContaining('seed manifest'),
      },
      {
        pointer: '/file/clients/1/webauthn_allowed_origins',
        message: expect.stringContaining(
          'no admin operation sets webauthn_allowed_origins'
        ),
      },
    ]);

    // A created client at the defaults, a rename and a deletion are the single operations'.
    const plain = { clients: [{ ...APP, name: 'Renamed' }, billing] };
    expect(
      unwritableMemberProblems(
        parseRealmFile({ realm: 'acme', ...plain }),
        planOf(plain)
      )
    ).toEqual([]);
    const state = stateOf([
      APP,
      { ...billing, audience: ['https://api.example.com'] },
    ]);
    const pruned = planImport(
      state,
      parseRealmFile({ realm: 'acme', clients: [APP] }),
      {
        prune: true,
      }
    );
    expect(pruned.changes.map(({ key, op }) => [key, op])).toEqual([
      ['billing', 'delete'],
    ]);
    expect(
      unwritableMemberProblems(
        parseRealmFile({ realm: 'acme', clients: [APP] }),
        pruned
      )
    ).toEqual([]);
  });
});

describe("an import's approval display (#531)", () => {
  it('shows every line of the plan, a created client packed into whole lines', () => {
    const created = {
      client_id: 'billing',
      name: 'Billing',
      grant_types: ['client_credentials'],
    };
    const plan = planOf({ clients: [APP, created] });
    const rendered = renderImportApply({
      operationId: IMPORT_OPERATION_IDS.apply,
      ...requestOf(plan),
      state: plan,
    });

    expect(rendered.title).toBe(
      `Apply a realm-file import to realm ${REALM}: 1 change`
    );
    const labels = rendered.fields?.map(({ label }) => label);
    expect(labels).toEqual([
      'plan',
      'plan',
      'plan',
      'plan',
      'plan',
      'clients',
      'fields',
    ]);
    const values = rendered.fields?.map(({ value }) => value) ?? [];
    expect(values).toContain(`Digest: ${plan.digest}`);
    expect(values[5]).toContain('billing');
    expect(values[6]).toContain('name: "Billing"');
    expect(values[6]).toContain('grant_types: ["client_credentials"]');
  });

  it('refuses a value an approver could not read whole, and more lines than the page holds', () => {
    const long = planOf({
      clients: [
        {
          ...APP,
          redirect_uris: Array.from(
            { length: 40 },
            (_, index) =>
              `https://app.example.com/callback/${index}/${'x'.repeat(20)}`
          ),
        },
      ],
    });
    expect(importApprovalFields(long).problems).toEqual([
      {
        pointer: '/file',
        message: expect.stringContaining(
          'the change of app holds a value too long'
        ),
      },
    ]);

    const many = planOf({
      clients: Array.from({ length: 30 }, (_, index) => ({
        ...APP,
        client_id: `app-${String(index).padStart(2, '0')}`,
      })),
    });
    expect(importApprovalFields(many).problems).toEqual([
      { pointer: '/file', message: expect.stringContaining('more than 50') },
    ]);
    expect(() =>
      renderImportApply({
        operationId: IMPORT_OPERATION_IDS.apply,
        ...requestOf(many),
        state: many,
      })
    ).toThrow('never filed');
  });
});

describe("an import's audit row (#531)", () => {
  it('holds the plan and every change, and which clients got a secret, never the secret', () => {
    const plan = planOf({
      policies: { password: { minLength: 8 } },
      clients: [
        APP,
        {
          client_id: 'billing',
          name: 'Billing',
          grant_types: ['client_credentials'],
        },
      ],
    });
    const secret = 'f'.repeat(64);
    const audited = auditedImport(plan, {
      createdClientSecrets: [
        { id: REALM, clientId: 'billing', clientSecret: secret },
      ],
    });

    expect(JSON.stringify(audited)).not.toContain(secret);
    expect(audited.change.before).toEqual({ policiesVersion: 4 });
    const after = audited.change.after as {
      policiesVersion: number;
      import: {
        digest: string;
        changes: unknown[];
        clientsGivenASecret: string[];
      };
    };
    expect(after.policiesVersion).toBe(5);
    expect(after.import.digest).toBe(plan.digest);
    expect(after.import.clientsGivenASecret).toEqual(['billing']);
    expect(after.import.changes).toEqual(
      plan.changes.map((change) =>
        expect.objectContaining({
          section: change.section,
          key: change.key,
          path: change.path,
          op: change.op,
          before: change.before,
          after: change.after,
        })
      )
    );
  });
});

describe("an import's event (#1841)", () => {
  /** The diff of the event of `plan`, applied. */
  const eventDiff = (plan: ImportPlan) => {
    const sides = changeEventSides({
      change: auditedImport(plan, { createdClientSecrets: [] }),
      fields: importedFields(plan),
    });
    return shortenedAdminDiff(sides.before, sides.after, {
      secretFields: sides.secretFields,
    });
  };

  it('lists each change as the plan has it, at a path of its own, with the digest the approval bound', () => {
    // An item named after a secret is shown as any other.
    const portal = { ...APP, client_id: 'auth-portal' };
    const plan = planOf(
      {
        policies: { password: { minLength: 8 } },
        clients: [{ ...portal, name: 'Portal' }],
        roles: [{ role: 'token-reader', description: 'Reads tokens' }],
      },
      stateOf([portal])
    );
    const { changes, omitted } = eventDiff(plan);
    expect(omitted).toBe(0);
    expect(changes).toEqual([
      {
        path: '/import',
        after: {
          digest: plan.digest,
          source: { type: 'file', realmId: null, select: [] },
          prune: false,
          withheldCount: 0,
        },
      },
      ...plan.changes.map((change, index) => ({
        path: `/plan/000${index}`,
        after: {
          section: change.section,
          item: change.key,
          field: change.path === '' ? null : change.path,
          op: change.op,
          before: change.before,
          after: change.after,
        },
      })),
      { path: '/policiesVersion', before: 4, after: 5 },
    ]);
    expect(changes).toContainEqual(
      expect.objectContaining({
        after: expect.objectContaining({
          item: 'auth-portal',
          field: 'name',
          before: 'App',
          after: 'Portal',
        }),
      })
    );
  });

  it('shortens an import of more changes than one diff holds, and says how many it leaves out', () => {
    const plan = planOf({
      roles: Array.from({ length: 1100 }, (_, index) => ({
        role: `role-${String(index).padStart(4, '0')}`,
      })),
    });
    expect(plan.changes).toHaveLength(1100);
    const { changes, omitted } = eventDiff(plan);
    expect(changes).toHaveLength(ADMIN_DIFF_MAX_CHANGES);
    // What the import was is never what is left out.
    expect(changes[0]?.path).toBe('/import');
    expect(changes[1]?.path).toBe('/plan/0000');
    expect(omitted).toBe(1101 - ADMIN_DIFF_MAX_CHANGES);
  });
});
