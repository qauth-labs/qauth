import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { createServerPasswordUpdates, serverPasswordPorts } from './server-passwords';
import { emitUserEvent } from './user-events';

vi.mock('./user-events', () => ({ emitUserEvent: vi.fn(async () => undefined) }));

/**
 * The forced password update of a sign-in (#635) as the auth server wires it:
 * the event that commits with the new password, and the notice after it
 * (#693). The write itself is `adapters.test.ts`'s, of the engine's plugin.
 */

const REALM = { id: 'realm-1', name: 'default', issuer: 'https://auth.example.com' };
const USER = 'user-1';
const ADDRESS = 'owner@example.com';
const REQUEST = { id: 'request-1' } as unknown as FastifyRequest;
const TX = 'the-transaction';
const INPUT = {
  realmId: REALM.id,
  clientId: 'notes-app',
  userId: USER,
  identifier: ADDRESS,
  password: 'a new password of some length',
  normalization: 'nfc' as const,
};

function harness(user = { id: USER, enabled: true }) {
  const order: string[] = [];
  const mailer = { sendUncounted: vi.fn(() => void order.push('mail')) };
  const findRealm = vi.fn(async (): Promise<typeof REALM | undefined> => REALM);
  const error = vi.fn();
  const fastify = {
    repositories: {
      realms: { findById: findRealm },
      users: { findById: async () => user, ownContactAddress: async () => ADDRESS },
      userCredentials: {
        findByRealmProviderSub: async () => ({
          id: 'credential-1',
          userId: USER,
          credentialData: { password_hash: 'old', email_verified: true },
        }),
        updateCredentialData: async () => undefined,
        clearDisabledAt: async () => undefined,
      },
      userRequiredActions: { remove: async () => true },
    },
    db: {
      transaction: async (work: (tx: string) => Promise<unknown>) => {
        const outcome = await work(TX);
        order.push('commit');
        return outcome;
      },
    },
    passwordHasher: { hashPassword: async () => 'new-hash' },
    metrics: { securityNotices: { inc: vi.fn() } },
    log: { error },
  } as unknown as FastifyInstance;
  return { fastify, mailer, order, findRealm, error };
}

describe('the forced password update of a sign-in (#693)', () => {
  beforeEach(() => {
    vi.mocked(emitUserEvent).mockReset();
  });

  it('records the change with the new password, and tells the account once it committed', async () => {
    const h = harness();
    vi.mocked(emitUserEvent).mockImplementationOnce(async () => {
      h.order.push('event');
      return 'event-id';
    });

    const updates = createServerPasswordUpdates(h.fastify, {
      mailer: h.mailer,
      requestOf: () => REQUEST,
    });
    expect(await updates.replace(INPUT)).toEqual({ kind: 'replaced' });

    expect(emitUserEvent).toHaveBeenCalledExactlyOnceWith(
      REQUEST,
      'urn:qauth:event:user.password_changed:v1-rc.0',
      {},
      { tx: TX, realmId: REALM.id, userId: USER, clientId: 'notes-app', actor: 'user' }
    );
    expect(h.mailer.sendUncounted).toHaveBeenCalledExactlyOnceWith(REALM, ADDRESS, {
      template: 'password_changed',
    });
    expect(h.order).toEqual(['event', 'commit', 'mail']);
  });

  it('records and mails nothing for an update that wrote nothing', async () => {
    const h = harness({ id: USER, enabled: false });
    const updates = createServerPasswordUpdates(h.fastify, {
      mailer: h.mailer,
      requestOf: () => REQUEST,
    });

    expect(await updates.replace(INPUT)).toEqual({ kind: 'refused', reason: 'account_disabled' });
    expect(emitUserEvent).not.toHaveBeenCalled();
    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
  });

  it('lets the new password stand when its notice cannot be made, and logs it', async () => {
    const h = harness();
    h.findRealm.mockResolvedValueOnce(undefined);
    const updates = createServerPasswordUpdates(h.fastify, {
      mailer: h.mailer,
      requestOf: () => REQUEST,
    });

    expect(await updates.replace(INPUT)).toEqual({ kind: 'replaced' });
    expect(h.error).toHaveBeenCalledExactlyOnceWith(
      { err: expect.any(Error), realmId: REALM.id },
      'a password was updated at a sign-in, but its security notice failed'
    );
  });

  it('gives a check outside a sign-in the policy, and no way to write', () => {
    const { fastify } = harness();
    (fastify as unknown as { breachedPasswords: unknown }).breachedPasswords = { engine: {} };
    expect(serverPasswordPorts(fastify).updates).not.toHaveProperty('replace');
  });
});
