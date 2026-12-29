import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { recordedDisable } from './disabled-credential';

const REALM_ID = '9a1f6a1e-5a5b-4c1a-9a7e-3d1c1c2b0a01';
const USER_ID = '0199fa20-5e1a-7000-8000-000000000001';
const ROW = { id: 'credential-1', realmId: REALM_ID, userId: USER_ID };
const TX = 'the-transaction';

function harness(marked: typeof ROW | undefined) {
  const setDisabledAt = vi.fn(async () => marked);
  const emit = vi.fn(async () => 'event-id');
  let committed = 0;
  const fastify = {
    db: {
      transaction: async (work: (tx: unknown) => Promise<unknown>) => {
        const result = await work(TX);
        committed += 1;
        return result;
      },
    },
    repositories: { userCredentials: { setDisabledAt }, events: { emit } },
  } as unknown as FastifyInstance;
  return { fastify, setDisabledAt, emit, committed: () => committed };
}

describe('the mark of a disabled credential and its event (#693)', () => {
  it.each(['password', 'totp'] as const)(
    'marks a %s and records it in one transaction, naming no actor and no request',
    async (type) => {
      const h = harness(ROW);

      expect(
        await recordedDisable(h.fastify, type)(REALM_ID, type, 'sub-1', 42)
      ).toBe(ROW);

      expect(h.setDisabledAt).toHaveBeenCalledExactlyOnceWith(
        REALM_ID,
        type,
        'sub-1',
        42,
        TX,
        undefined
      );
      expect(h.emit).toHaveBeenCalledExactlyOnceWith(TX, {
        type: 'urn:qauth:event:user.credential_disabled:v1-rc.0',
        realm: REALM_ID,
        subject: { type: 'user', id: USER_ID },
        data: { type, credentialId: 'credential-1' },
      });
    }
  );

  it('records nothing for a credential that holds the mark already', async () => {
    const h = harness(undefined);
    expect(
      await recordedDisable(h.fastify, 'password')(
        REALM_ID,
        'password',
        'sub-1',
        42
      )
    ).toBeUndefined();
    expect(h.emit).not.toHaveBeenCalled();
  });

  it('marks nothing when the event cannot be written', async () => {
    const h = harness(ROW);
    h.emit.mockRejectedValueOnce(new Error('event store down'));
    await expect(
      recordedDisable(h.fastify, 'totp')(REALM_ID, 'totp', 'sub-1', 42)
    ).rejects.toThrow('event store down');
    expect(h.committed()).toBe(0);
  });
});
