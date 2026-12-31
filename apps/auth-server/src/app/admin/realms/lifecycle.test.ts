import {
  NotFoundError,
  SandboxPairingError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import { describe, expect, it, vi } from 'vitest';

import {
  OPERATION_REGISTRY,
  type RenderedOperation,
} from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import { PERMISSION_REGISTRY } from '../../helpers/admin-permissions';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { RealmLifecycleConflictError } from '../../helpers/realm-lifecycle-errors';
import {
  issuerHostOf,
  readDeletionState,
  REALM_LIFECYCLE_OPERATION_IDS,
  type RealmDeletionState,
} from './lifecycle-operations';

/**
 * The realm lifecycle operations of the admin API (#694), without a listener:
 * their classification and permissions, who may hold those, the state a
 * deletion is judged against and its refusals, and what an approver is shown.
 * The routes behind the pipeline, their approvals and the writes are
 * exercised against real containers in
 * `admin-realm-lifecycle.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const LIVE = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e70';
const TX = { name: 'handler-tx' };

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

describe('the realm lifecycle operations in the registry (#694)', () => {
  it('reads with realms.read, writes with realms.write, and creates and deletes as security operations', () => {
    const shape = Object.values(REALM_LIFECYCLE_OPERATION_IDS).map((id) => {
      const entry = operation(id);
      return [entry.id, entry.class, entry.effects, entry.permissions];
    });
    expect(shape).toEqual([
      ['realms.list', 'read', [], ['realms.read']],
      ['realms.create', 'security', ['realm-lifecycle'], ['realms.security']],
      ['realms.disable', 'write', [], ['realms.write']],
      ['realms.enable', 'write', [], ['realms.write']],
      ['realms.delete', 'security', ['realm-lifecycle'], ['realms.security']],
      ['realms.hosts.add', 'write', [], ['realms.write']],
      ['realms.hosts.remove', 'write', [], ['realms.write']],
      [
        'realms.sandbox.create',
        'security',
        ['realm-lifecycle'],
        ['realms.security'],
      ],
      ['realms.sandbox.get', 'read', [], ['realms.read']],
      [
        'realms.operator.split',
        'security',
        ['realm-lifecycle', 'administration'],
        ['realms.security'],
      ],
    ]);
  });

  it('marks the operator-realm split self-protecting: it creates an admin', () => {
    expect(
      operation(REALM_LIFECYCLE_OPERATION_IDS.splitOperator).selfProtecting
    ).toBe(true);
    for (const id of Object.values(REALM_LIFECYCLE_OPERATION_IDS)) {
      if (id === REALM_LIFECYCLE_OPERATION_IDS.splitOperator) continue;
      expect(operation(id).selfProtecting, id).toBeUndefined();
    }
  });

  it('registers realms.delete as the reserved id requires, bound to the realm it reads', () => {
    const reserved = RESERVED_OPERATIONS.find(
      (entry) => entry.id === 'realms.delete'
    );
    expect(reserved).toMatchObject({ effects: ['realm-lifecycle'] });
    const deletion = operation(REALM_LIFECYCLE_OPERATION_IDS.delete);
    expect(deletion.loadState).toBeTypeOf('function');
    expect(deletion.render).toBeTypeOf('function');
    for (const id of [
      REALM_LIFECYCLE_OPERATION_IDS.create,
      REALM_LIFECYCLE_OPERATION_IDS.createSandbox,
      REALM_LIFECYCLE_OPERATION_IDS.splitOperator,
    ]) {
      expect(operation(id).render, id).toBeTypeOf('function');
      expect(operation(id).classify, id).toBeUndefined();
    }
  });

  it('takes the provisioning lock before the approval where a deletion may wait for that approval (#1836)', async () => {
    const lockProvisioning = vi.fn(async (): Promise<void> => undefined);
    const request = {
      server: { repositories: { realms: { lockProvisioning } } },
    };
    for (const id of [
      REALM_LIFECYCLE_OPERATION_IDS.delete,
      REALM_LIFECYCLE_OPERATION_IDS.createSandbox,
    ]) {
      lockProvisioning.mockClear();
      await operation(id).lockFirst?.(request as never, TX as never);
      expect(lockProvisioning.mock.calls, id).toEqual([[TX]]);

      // A wait the database gave up, for the lock or for the statement, asks
      // the caller to come back, as drizzle wraps what Postgres answered.
      for (const code of ['55P03', '57014']) {
        lockProvisioning.mockRejectedValueOnce(
          new Error('Failed query', { cause: { code } })
        );
        const refusal = await operation(id)
          .lockFirst?.(request as never, TX as never)
          .catch((error: unknown) => error);
        expect(refusal, `${id} ${code}`).toBeInstanceOf(
          TemporarilyUnavailableError
        );
        expect(refusal).toMatchObject({
          statusCode: 503,
          details: { reason: 'realm_change_in_progress', operation: id },
        });
      }
      // Any other failure stays what it is.
      const broken = new Error('Failed query', { cause: { code: '40P01' } });
      lockProvisioning.mockRejectedValueOnce(broken);
      await expect(
        operation(id).lockFirst?.(request as never, TX as never)
      ).rejects.toBe(broken);
    }
    // Their approvals are the operator realm's, which is never deleted.
    for (const id of [
      REALM_LIFECYCLE_OPERATION_IDS.create,
      REALM_LIFECYCLE_OPERATION_IDS.splitOperator,
    ]) {
      expect(operation(id).lockFirst, id).toBeUndefined();
    }
  });

  it('keeps realms.write and realms.security to operator-realm admins, in the roles of their class', () => {
    expect(PERMISSION_REGISTRY.isOperatorRealmOnly('realms.write')).toBe(true);
    expect(PERMISSION_REGISTRY.isOperatorRealmOnly('realms.security')).toBe(
      true
    );
    expect(PERMISSION_REGISTRY.isOperatorRealmOnly('realms.read')).toBe(false);
    expect(BUILT_IN_ROLES.viewer.permissionIds).not.toContain('realms.write');
    expect(BUILT_IN_ROLES.editor.permissionIds).toContain('realms.write');
    expect(BUILT_IN_ROLES.editor.permissionIds).not.toContain(
      'realms.security'
    );
    expect(BUILT_IN_ROLES['security-admin'].permissionIds).toContain(
      'realms.security'
    );
  });
});

describe('the state a realm deletion is judged against (#694)', () => {
  const OPERATOR_ROW = {
    id: '01900000-0000-7000-8000-0000000000aa',
    isOperator: true,
  };
  const OTHER_ROW = {
    id: '01900000-0000-7000-8000-0000000000bb',
    isOperator: false,
  };

  function realms(
    realm: Record<string, unknown> | undefined,
    sandbox?: Record<string, unknown>,
    all: Record<string, unknown>[] = [
      OPERATOR_ROW,
      ...(realm ? [realm] : []),
      OTHER_ROW,
    ]
  ) {
    return {
      findById: vi.fn(async () => realm),
      findSandboxOf: vi.fn(async () => sandbox),
      pageAll: vi.fn(async () => all.slice(0, 3)),
      listHosts: vi.fn(async () => [
        { realmId: REALM, host: 'acme.example.com', kind: 'primary' },
        { realmId: REALM, host: 'api.acme.internal', kind: 'endpoint' },
      ]),
    } as unknown as Parameters<typeof readDeletionState>[0];
  }

  const ROW = {
    id: REALM,
    name: 'acme',
    enabled: true,
    isOperator: false,
    issuer: 'https://acme.example.com',
    sandboxOfRealmId: null,
    policiesVersion: 7,
  };

  it('is the realm as it stands, versioned by its policies, read in the transaction', async () => {
    const repository = realms(ROW);
    await expect(
      readDeletionState(repository, REALM, null, TX as never)
    ).resolves.toEqual({
      version: 7,
      id: REALM,
      name: 'acme',
      enabled: true,
      issuer: 'https://acme.example.com',
      hosts: [
        { host: 'acme.example.com', kind: 'primary' },
        { host: 'api.acme.internal', kind: 'endpoint' },
      ],
      sandboxOf: null,
    } satisfies RealmDeletionState);
    expect(repository.findById).toHaveBeenCalledWith(REALM, TX);
    expect(repository.findSandboxOf).toHaveBeenCalledWith(REALM, TX);
    expect(repository.listHosts).toHaveBeenCalledWith(REALM, TX);
    expect(repository.pageAll).toHaveBeenCalledWith({ limit: 3 }, {}, TX);
  });

  it('refuses the only realm beside the operator realm: the split is never undone', async () => {
    const alone = await readDeletionState(
      realms(ROW, undefined, [OPERATOR_ROW, ROW]),
      REALM,
      null
    ).catch((error: unknown) => error);
    expect(alone).toBeInstanceOf(RealmLifecycleConflictError);
    expect((alone as Error).message).toMatch(
      /only realm beside the operator realm/
    );
    // With another realm beside the operator realm, it goes; and with no
    // operator realm, there is nothing to keep it for.
    await expect(
      readDeletionState(
        realms(ROW, undefined, [ROW, OTHER_ROW, OPERATOR_ROW]),
        REALM,
        null
      )
    ).resolves.toMatchObject({ id: REALM });
    await expect(
      readDeletionState(realms(ROW, undefined, [ROW]), REALM, null)
    ).resolves.toMatchObject({
      id: REALM,
    });
  });

  it('refuses the operator realm, and a live realm whose sandbox exists', async () => {
    await expect(
      readDeletionState(realms({ ...ROW, isOperator: true }), REALM, null)
    ).rejects.toThrow(RealmLifecycleConflictError);
    const refusal = await readDeletionState(
      realms(ROW, { id: LIVE }),
      REALM,
      null
    ).catch((error: unknown) => error);
    expect(refusal).toBeInstanceOf(SandboxPairingError);
    expect(refusal).toMatchObject({ rule: 'live_realm_has_sandbox' });
  });

  it('takes a sandbox realm, without asking for a sandbox of its own', async () => {
    const repository = realms({ ...ROW, sandboxOfRealmId: LIVE });
    await expect(
      readDeletionState(repository, REALM, null)
    ).resolves.toMatchObject({
      sandboxOf: LIVE,
    });
    expect(repository.findSandboxOf).not.toHaveBeenCalled();
  });

  it('answers a realm that is gone with 404', async () => {
    await expect(
      readDeletionState(realms(undefined), REALM, null)
    ).rejects.toThrow(NotFoundError);
  });

  it('refuses the realm the server creates at start, whatever else holds it, and names the setting to change (#1836)', async () => {
    const refusalOf = (
      repository: Parameters<typeof readDeletionState>[0]
    ): Promise<unknown> =>
      readDeletionState(repository, REALM, REALM, TX as never).catch(
        (error: unknown) => error
      );
    // First of the refusals but the operator realm's: with its sandbox gone,
    // or another realm beside it, it would still not be deleted.
    for (const repository of [
      realms(ROW),
      realms(ROW, { id: LIVE }),
      realms(ROW, undefined, [OPERATOR_ROW, ROW]),
    ]) {
      const refusal = await refusalOf(repository);
      expect(refusal).toBeInstanceOf(RealmLifecycleConflictError);
      expect(refusal).toMatchObject({
        refusal: 'default_realm',
        statusCode: 409,
      });
      expect((refusal as Error).message).toContain('DEFAULT_REALM_NAME');
      expect((refusal as Error).message).toContain('JWT_ISSUER');
    }
    // In simple mode it is the operator realm, which no setting lets go.
    expect(await refusalOf(realms({ ...ROW, isOperator: true }))).toMatchObject(
      { refusal: 'operator_realm' }
    );
    // Another realm goes, the default realm beside it.
    await expect(
      readDeletionState(realms(ROW), REALM, OTHER_ROW.id)
    ).resolves.toMatchObject({ id: REALM });
  });

  it('answers a realm added before the split, and a second split, with 409 and fixed reasons', () => {
    const notSplit = new RealmLifecycleConflictError(
      'operator_realm_not_split'
    );
    expect(notSplit.statusCode).toBe(409);
    expect(notSplit.message).toMatch(/split the operator realm from it first/);
    expect(notSplit.message).toMatch(/realms\.operator\.split/);
    const split = new RealmLifecycleConflictError('operator_realm_split');
    expect(split.statusCode).toBe(409);
    expect(split.message).toMatch(/already a realm of its own/);
  });

  it('answers the operator realm with 409 and a fixed reason', () => {
    const error = new RealmLifecycleConflictError('operator_realm');
    expect(error).toMatchObject({
      statusCode: 409,
      code: 'CONFLICT',
      refusal: 'operator_realm',
    });
    expect(
      new RealmLifecycleConflictError('issuer_host_permanent').message
    ).toMatch(/permanent/);
  });
});

describe('what an approver is shown (#694)', () => {
  const render = (id: string, input: Record<string, unknown>) => {
    const renderer = operation(id).render;
    if (renderer === undefined) throw new Error(`${id} has no renderer`);
    return renderer({
      operationId: id,
      method: 'POST',
      params: {},
      query: {},
      body: null,
      ...input,
    });
  };
  const fields = (rendered: RenderedOperation) =>
    Object.fromEntries(
      (rendered.fields ?? []).map(({ label, value }) => [label, value])
    );

  it("shows a new realm's name, issuer and permanent issuer host", () => {
    const shown = fields(
      render(REALM_LIFECYCLE_OPERATION_IDS.create, {
        body: { name: 'acme', issuer: 'https://acme.example.com' },
      })
    );
    expect(shown).toMatchObject({
      name: 'acme',
      issuer: 'https://acme.example.com',
      'issuer host': 'acme.example.com',
    });
    expect(shown['permanent']).toMatch(/never change/);
    expect(shown['permanent']).toMatch(/DNS/);
    expect(shown['permanent']).toMatch(/TLS/);
    // An issuer that is no URL is shown as having no host: the request is refused.
    expect(
      fields(
        render(REALM_LIFECYCLE_OPERATION_IDS.create, {
          body: { name: 'x', issuer: 'nope' },
        })
      )['issuer host']
    ).toMatch(/^none/);
  });

  it("shows a sandbox's live realm beside its identity", () => {
    const shown = fields(
      render(REALM_LIFECYCLE_OPERATION_IDS.createSandbox, {
        params: { realmId: LIVE },
        body: {
          name: 'acme-sandbox',
          issuer: 'https://sandbox.acme.example.com',
        },
      })
    );
    expect(shown).toMatchObject({
      'live realm': LIVE,
      name: 'acme-sandbox',
      'issuer host': 'sandbox.acme.example.com',
    });
    expect(shown['effect']).toMatch(/staging/);
  });

  it('shows a deletion against the realm it was filed against, and nothing without it', () => {
    const state: RealmDeletionState = {
      version: 3,
      id: REALM,
      name: 'acme-sandbox',
      enabled: false,
      issuer: 'https://sandbox.acme.example.com',
      hosts: [{ host: 'sandbox.acme.example.com', kind: 'primary' }],
      sandboxOf: LIVE,
    };
    const shown = fields(
      render(REALM_LIFECYCLE_OPERATION_IDS.delete, { method: 'DELETE', state })
    );
    expect(shown).toMatchObject({
      realm: 'acme-sandbox',
      id: REALM,
      issuer: 'https://sandbox.acme.example.com',
      hosts: 'sandbox.acme.example.com (primary)',
      enabled: 'no',
      'sandbox of': LIVE,
    });
    expect(shown['effect']).toMatch(/cannot be undone/);
    expect(() =>
      render(REALM_LIFECYCLE_OPERATION_IDS.delete, { method: 'DELETE' })
    ).toThrow();
    expect(
      operation(REALM_LIFECYCLE_OPERATION_IDS.delete).stateVersion?.(state)
    ).toBe('3');
  });

  it('shows the operator-realm split: the new operator realm, what moves, and its first admin', () => {
    const shown = fields(
      render(REALM_LIFECYCLE_OPERATION_IDS.splitOperator, {
        params: { realmId: REALM },
        body: {
          name: 'operator',
          issuer: 'https://admin.example.com',
          enrolmentExpiresInMinutes: 30,
        },
      })
    );
    expect(shown).toMatchObject({
      'operator realm now': REALM,
      name: 'operator',
      issuer: 'https://admin.example.com',
      'issuer host': 'admin.example.com',
    });
    expect(shown['effect']).toMatch(/becomes the operator realm/);
    expect(shown['effect']).toMatch(/keeps its host, issuer/);
    expect(shown['effect']).toMatch(/grants on every realm are revoked/);
    expect(shown['effect']).toMatch(/service accounts are refused/);
    expect(shown['first admin']).toMatch(/security-admin role on every realm/);
    expect(shown['first admin']).toMatch(/valid for 30 minutes/);
    expect(shown['permanent']).toMatch(/DNS/);
    // Without a lifetime the URL's default is shown.
    expect(
      fields(
        render(REALM_LIFECYCLE_OPERATION_IDS.splitOperator, {
          body: { name: 'operator', issuer: 'https://admin.example.com' },
        })
      )['first admin']
    ).toMatch(/valid for 60 minutes/);
  });

  it("reads an issuer's host, or none", () => {
    expect(issuerHostOf('https://acme.example.com/path')).toBe(
      'acme.example.com'
    );
    // The host the realm claims, as it is stored: no port, no trailing dot.
    expect(issuerHostOf('https://Acme.Example.com.:8443/')).toBe(
      'acme.example.com'
    );
    // One that cannot be a realm's is shown as written; the handler refuses it.
    expect(issuerHostOf('https://*.example.com')).toBe('*.example.com');
    expect(issuerHostOf('not a url')).toBeUndefined();
    expect(issuerHostOf(42)).toBeUndefined();
  });
});
