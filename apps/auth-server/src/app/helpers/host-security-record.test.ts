import { describe, expect, it } from 'vitest';

import {
  checkHostSecurityRecord,
  eventActorOf,
  type HostAuditEntry,
  type HostSecurityEvent,
  type HostSecurityRecord,
  type HostSecurityRecordLog,
  recordHostSecurityOperation,
} from './host-security-record';

const REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const OTHER_REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e02';
/** Stands for the transaction that uses the run's approval up. */
const TX = Object.freeze({ transaction: 'host-run' });

const AUDIT: HostAuditEntry = {
  realmId: REALM,
  actorKind: 'break_glass_operator',
  actorId: 'qauth-ops',
  actorRealmId: null,
  actChain: null,
  operationId: 'kek.rotate',
  operationClass: 'security',
  effects: ['key-custody'],
  outcome: 'succeeded',
  diff: {
    change: { before: { kekRef: 'old' }, after: { kekRef: 'new' } },
    annotations: {},
  },
  approvals: [],
  requestDigest: Buffer.alloc(32, 0xab),
  traceId: '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6ebb',
};

const KEK_ROTATED: HostSecurityEvent = {
  type: 'urn:qauth:event:key.kek_rotated:v1-rc.0',
  realm: REALM,
  actor: { type: 'operator_cli', id: 'qauth-ops' },
  data: {
    fromKekRef: 'old',
    toKekRef: 'new',
    operatingSystemUser: 'qauth-ops',
    approvalId: '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6ebb',
  },
};

const EMERGENCY_RETIRED: HostSecurityEvent = {
  type: 'urn:qauth:event:key.emergency_retired:v1-rc.0',
  realm: REALM,
  actor: { type: 'operator_cli', id: 'qauth-ops' },
  data: { keyId: 'kid-1', purpose: 'token_signing' },
};

/** A log over fakes that lists every write in order. */
function log() {
  const writes: string[] = [];
  const fake: HostSecurityRecordLog = {
    events: {
      emit: async (tx, event) => {
        expect(tx).toBe(TX);
        writes.push(`event ${event.type}`);
        return 'event-id';
      },
    },
    adminAuditLog: {
      appendAdminAudit: async (tx, entry) => {
        expect(tx).toBe(TX);
        writes.push(`audit ${entry.operationId}`);
        return {} as never;
      },
    },
  };
  return { fake, writes };
}

describe('recordHostSecurityOperation (#1137)', () => {
  it('writes each critical event, then the audit row, in the run’s transaction', async () => {
    const { fake, writes } = log();
    await recordHostSecurityOperation(fake, TX as never, {
      events: [KEK_ROTATED, EMERGENCY_RETIRED],
      audit: AUDIT,
    });
    expect(writes).toEqual([
      'event urn:qauth:event:key.kek_rotated:v1-rc.0',
      'event urn:qauth:event:key.emergency_retired:v1-rc.0',
      'audit kek.rotate',
    ]);
  });

  it.each<[string, HostSecurityRecord]>([
    ['no event', { events: [], audit: AUDIT }],
    [
      'an audit row by an admin account',
      { events: [KEK_ROTATED], audit: { ...AUDIT, actorKind: 'human_admin' } },
    ],
    [
      'an audit row of an operation that is not a security one',
      { events: [KEK_ROTATED], audit: { ...AUDIT, operationClass: 'write' } },
    ],
    [
      'an event of a type that is not critical',
      {
        events: [
          {
            type: 'urn:qauth:event:key.rotated:v1-rc.0',
            realm: REALM,
            actor: { type: 'operator_cli', id: 'qauth-ops' },
            data: {} as never,
          },
        ],
        audit: AUDIT,
      },
    ],
    [
      'an event of a type the registry does not know',
      {
        events: [
          {
            ...KEK_ROTATED,
            type: 'urn:qauth:event:key.kek_rotated:v9',
          } as unknown as HostSecurityEvent,
        ],
        audit: AUDIT,
      },
    ],
    [
      'an event of another realm',
      { events: [{ ...KEK_ROTATED, realm: OTHER_REALM }], audit: AUDIT },
    ],
    [
      'an event by another operator',
      {
        events: [
          { ...KEK_ROTATED, actor: { type: 'operator_cli', id: 'root' } },
        ],
        audit: AUDIT,
      },
    ],
    [
      'an event by an account',
      {
        events: [{ ...KEK_ROTATED, actor: { type: 'user', id: 'qauth-ops' } }],
        audit: AUDIT,
      },
    ],
  ])('refuses %s, with nothing written', async (_what, record) => {
    expect(() => checkHostSecurityRecord(record)).toThrow(TypeError);
    const { fake, writes } = log();
    await expect(
      recordHostSecurityOperation(fake, TX as never, record)
    ).rejects.toThrow(TypeError);
    expect(writes).toEqual([]);
  });

  it('names the host operator as an operator_cli actor, and an account as a user', () => {
    expect(
      eventActorOf({ kind: 'break_glass', operatingSystemUser: 'qauth-ops' })
    ).toEqual({
      type: 'operator_cli',
      id: 'qauth-ops',
    });
    expect(
      eventActorOf({
        kind: 'human',
        realmId: REALM,
        accountId: '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6ecc',
      })
    ).toEqual({ type: 'user', id: '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6ecc' });
  });
});
