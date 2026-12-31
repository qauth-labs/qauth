import {
  buildAdminDiff,
  type JsonObject,
  parseEvent,
} from '@qauth-labs/shared-events';
import { describe, expect, it } from 'vitest';

import {
  createRecordedRealmKey,
  keyCreatedEvent,
  KEYS_CREATE_USAGE,
  keysCreatedAuditEntry,
  type KeysCreateDependencies,
  KeysCreateRecordError,
  KeysCreateUsageError,
  parseKeysCreateArguments,
} from './keys-create';

describe('parseKeysCreateArguments', () => {
  it('reads the purpose and algorithm, and takes the default realm', () => {
    expect(
      parseKeysCreateArguments(
        ['--purpose=token_signing', '--algorithm', 'RS256'],
        'master'
      )
    ).toEqual({
      realmName: 'master',
      purpose: 'token_signing',
      algorithm: 'RS256',
    });
  });

  it('reads the realm, status and scope', () => {
    expect(
      parseKeysCreateArguments(
        [
          '--purpose=webhook_signing',
          '--realm=acme',
          '--status=next',
          '--scope=subscription-1',
        ],
        'master'
      )
    ).toEqual({
      realmName: 'acme',
      purpose: 'webhook_signing',
      status: 'next',
      scopeId: 'subscription-1',
    });
  });

  it('reads the post-quantum partner of a hybrid pair (#1198)', () => {
    expect(
      parseKeysCreateArguments(
        ['--purpose=token_signing', '--status=next', '--companion=ML-DSA-87'],
        'master'
      )
    ).toEqual({
      realmName: 'master',
      purpose: 'token_signing',
      status: 'next',
      companion: 'ML-DSA-87',
    });
    expect(KEYS_CREATE_USAGE).toContain('--companion');
  });

  it.each([
    [[], '--purpose is required.'],
    [
      ['--purpose=token_signing', '--status=retired'],
      '--status is active or next',
    ],
    [['--purpose=token_signing', '--kid=mine'], "Unknown option '--kid'"],
    [['--purpose=token_signing', 'extra'], 'extra'],
  ])('refuses %j with the usage', (argv, problem) => {
    let error: unknown;
    try {
      parseKeysCreateArguments(argv, 'master');
    } catch (caught) {
      error = caught;
    }

    expect(error).toBeInstanceOf(KeysCreateUsageError);
    expect((error as Error).message).toContain(problem);
    expect((error as Error).message).toContain(KEYS_CREATE_USAGE);
  });
});

const REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const OPERATOR = 'qauth-ops';
/** Stands for the transaction that stores the keys. */
const TX = Object.freeze({ transaction: 'keys' });

type Created = Awaited<
  ReturnType<KeysCreateDependencies['createRealmKey']>
>[number];

/** A stored key as the key library returns it; its `kid` has a thumbprint's shape. */
const created = (overrides: Partial<Created> = {}): Created => ({
  realmId: REALM,
  purpose: 'token_signing',
  scopeId: null,
  algorithm: 'ES384',
  kid: 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs',
  status: 'active',
  pairId: '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e0a',
  publishAt: 1,
  activateAt: 1,
  createdAt: 1,
  publicJwk: { kty: 'EC', crv: 'P-384', x: 'public-x', y: 'public-y' },
  ...overrides,
});

const PAIR = [
  created(),
  created({
    algorithm: 'ML-DSA-87',
    kid: 'T4KPhs8a4kWvW5Vw4sYBZ7v8bB3C6i2mN1oQ0rS9uXy',
    publicJwk: { kty: 'AKP', alg: 'ML-DSA-87', pub: 'public-ml-dsa' },
  }),
];

/** The command's dependencies over fakes that list every write in order. */
function recording(
  keys: readonly Created[],
  fail?: 'event' | 'audit'
): { deps: KeysCreateDependencies; writes: [string, unknown][] } {
  const writes: [string, unknown][] = [];
  const deps: KeysCreateDependencies = {
    // As the key library runs it: the step first, then the commit.
    createRealmKey: async (input, { onCreated }) => {
      writes.push(['store', input]);
      await onCreated?.({ realmId: REALM, keys }, TX as never);
      writes.push(['commit', null]);
      return keys;
    },
    events: {
      emitAdminEvent: async (tx, event) => {
        expect(tx).toBe(TX);
        if (fail === 'event') throw new Error('no event');
        writes.push(['event', event]);
        return 'event-id';
      },
    },
    adminAuditLog: {
      appendAdminAudit: async (tx, entry) => {
        expect(tx).toBe(TX);
        if (fail === 'audit') {
          throw Object.assign(new Error('Failed query: insert … params: …'), {
            params: ['a parameter'],
            cause: new Error('permission denied for table admin_audit_log'),
          });
        }
        writes.push(['audit', entry]);
        return {} as never;
      },
    },
    operatingSystemUser: OPERATOR,
  };
  return { deps, writes };
}

const INPUT = { realmName: 'master', purpose: 'token_signing' };

describe('createRecordedRealmKey (#1842)', () => {
  it('writes one event per key, then one audit row that names each, before the keys commit', async () => {
    const { deps, writes } = recording(PAIR);
    await expect(createRecordedRealmKey(deps, INPUT)).resolves.toBe(PAIR);

    const recorded = PAIR.map(({ kid, purpose, algorithm, status }) => ({
      kid,
      purpose,
      algorithm,
      status,
    }));
    expect(writes).toEqual([
      ['store', INPUT],
      ...recorded.map((key) => [
        'event',
        {
          realm: REALM,
          actor: { type: 'operator_cli', id: OPERATOR },
          operation: 'keys.create',
          target: { type: 'key', id: key.kid },
          before: null,
          after: key,
        },
      ]),
      [
        'audit',
        expect.objectContaining({
          realmId: REALM,
          actorKind: 'host_operator',
          actorId: OPERATOR,
          actorRealmId: null,
          operationId: 'keys.create',
          operationClass: 'security',
          effects: ['key-custody'],
          outcome: 'succeeded',
          diff: {
            change: { before: null, after: { keys: recorded } },
            annotations: {},
          },
        }),
      ],
      ['commit', null],
    ]);
  });

  it('names the owner of a scoped key', () => {
    const key = created({ purpose: 'webhook_signing', scopeId: 'sub-1' });
    expect(keyCreatedEvent(REALM, key, OPERATOR).after).toMatchObject({
      scopeId: 'sub-1',
    });
  });

  it.each(['event', 'audit'] as const)(
    'fails before the commit when the %s cannot be written',
    async (fail) => {
      const { deps, writes } = recording(PAIR, fail);
      await expect(createRecordedRealmKey(deps, INPUT)).rejects.toBeInstanceOf(
        KeysCreateRecordError
      );
      expect(writes.map(([write]) => write)).not.toContain('commit');
    }
  );

  it("says that nothing was stored, with the database's own error and no query parameter", async () => {
    const { deps } = recording(PAIR, 'audit');
    await expect(createRecordedRealmKey(deps, INPUT)).rejects.toThrow(
      /^The new key could not be recorded, so it was not stored: the database refused a query: Error: permission denied for table admin_audit_log$/
    );
  });

  // Whatever a created key carries, only its metadata is recorded.
  it('records no private member of the key, wrapped or not', () => {
    const PRIVATE = {
      secret: 'whsec_private-secret',
      material: 'private-material',
      wrappedKey: 'private-wrapped-key',
      wrappedDek: 'private-wrapped-dek',
      publicJwk: { kty: 'EC', d: 'private-d', priv: 'private-priv' },
    };
    const key = created(PRIVATE as never);
    const event = keyCreatedEvent(REALM, key, OPERATOR);
    const audit = keysCreatedAuditEntry(
      { realmId: REALM, keys: [key] },
      OPERATOR
    );

    const members = ['kid', 'purpose', 'algorithm', 'status'];
    expect(Object.keys(event.after ?? {})).toEqual(members);
    expect(JSON.stringify([event, audit])).not.toMatch(/private-/);
  });

  it('is an event the event store takes, with nothing masked', () => {
    for (const key of PAIR) {
      const event = keyCreatedEvent(REALM, key, OPERATOR);
      const diff = buildAdminDiff(event.before, event.after as JsonObject);
      expect(JSON.stringify(diff)).not.toContain('***');
      const { data } = parseEvent({
        id: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42',
        type: 'urn:qauth:event:admin.change_applied:v1-rc.0',
        time: '2026-12-30T09:30:00.000Z',
        realm: event.realm,
        category: 'admin',
        actor: event.actor,
        data: {
          operation: event.operation,
          target: event.target,
          diff,
          approvals: [],
        },
      });
      expect(data).toMatchObject({ target: { type: 'key', id: key.kid } });
    }
  });
});
