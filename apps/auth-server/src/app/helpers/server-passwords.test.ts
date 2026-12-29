import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  createServerPasswordUpdates,
  serverPasswordPorts,
} from './server-passwords';
import { emitUserEvent } from './user-events';

vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));
vi.mock('./user-events', () => ({
  emitUserEvent: vi.fn(async () => undefined),
}));

/**
 * The forced password update of a sign-in (#635) as the auth server wires it:
 * the event that commits with the new password, and the notice after it
 * (#693). The write itself is `adapters.test.ts`'s, of the engine's plugin.
 */

const REALM = {
  id: 'realm-1',
  name: 'default',
  issuer: 'https://auth.example.com',
};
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
  startedAt: 1_000,
};

function harness(
  user = { id: USER, enabled: true },
  previousCutoff: string | null = null
) {
  const order: string[] = [];
  const mailer = { sendUncounted: vi.fn(() => void order.push('mail')) };
  const findRealm = vi.fn(async (): Promise<typeof REALM | undefined> => REALM);
  const error = vi.fn();
  let cutoff = previousCutoff;
  let clock = 1_800_000_000;
  const fastify = {
    repositories: {
      realms: { findById: findRealm },
      users: {
        findById: async () => user,
        ownContactAddress: async () => ADDRESS,
        endSetupLink: async () => void order.push('link'),
      },
      authorizationCodes: {
        invalidateForUser: async () => void order.push('codes'),
      },
      refreshTokens: {
        revokeAllForUser: async () => void order.push('families'),
      },
      userCredentials: {
        findByRealmProviderSub: async () => ({
          id: 'credential-1',
          userId: USER,
          credentialData: { password_hash: 'old', email_verified: true },
        }),
        updatePassword: async () => ({ id: 'credential-1' }),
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
    redis: {
      time: async () => [String((clock += 1)), '0'],
      set: async (_key: string, value: string) => {
        order.push('cutoff');
        const previous = cutoff;
        cutoff = value;
        return previous;
      },
    },
    sessionService: {
      revokeAllForUser: async () => {
        order.push('sessions');
        return { sessions: [] };
      },
    },
    metrics: { securityNotices: { inc: vi.fn() } },
    log: { error },
  } as unknown as FastifyInstance;
  return { fastify, mailer, order, findRealm, error };
}

describe('the forced password update of a sign-in (#693)', () => {
  beforeEach(() => {
    vi.mocked(emitUserEvent).mockReset();
  });

  it('ends what the old password opened and records the change with it, and tells the account once it committed', async () => {
    const h = harness();
    vi.mocked(emitUserEvent).mockImplementationOnce(async () => {
      h.order.push('event');
      return 'event-id';
    });

    const updates = createServerPasswordUpdates(h.fastify, {
      mailer: h.mailer,
      requestOf: () => REQUEST,
    });
    expect(await updates.replace(INPUT)).toEqual({
      kind: 'replaced',
      endedBefore: expect.any(Number),
    });

    expect(emitUserEvent).toHaveBeenCalledExactlyOnceWith(
      REQUEST,
      'urn:qauth:event:user.password_changed:v1-rc.0',
      {},
      {
        tx: TX,
        realmId: REALM.id,
        userId: USER,
        clientId: 'notes-app',
        actor: 'user',
      }
    );
    expect(h.mailer.sendUncounted).toHaveBeenCalledExactlyOnceWith(
      REALM,
      ADDRESS,
      {
        template: 'password_changed',
      }
    );
    expect(h.order).toEqual([
      'link',
      'codes',
      'families',
      'event',
      'cutoff',
      'commit',
      'cutoff',
      'sessions',
      'codes',
      'families',
      'mail',
    ]);
  });

  it('records and mails nothing for an update that wrote nothing', async () => {
    const h = harness({ id: USER, enabled: false });
    const updates = createServerPasswordUpdates(h.fastify, {
      mailer: h.mailer,
      requestOf: () => REQUEST,
    });

    expect(await updates.replace(INPUT)).toEqual({
      kind: 'refused',
      reason: 'account_disabled',
    });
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

    expect(await updates.replace(INPUT)).toMatchObject({ kind: 'replaced' });
    expect(h.error).toHaveBeenCalledExactlyOnceWith(
      { err: expect.any(Error), realmId: REALM.id },
      'a password was updated at a sign-in, but its security notice failed'
    );
  });

  it.each([
    ['8999', true],
    ['9000', false],
    ['15000', false],
  ])(
    'keeps its own cutoff in place of one at %s for a sign-in begun at 10000: %s',
    async (previous, own) => {
      const h = harness(undefined, previous);
      const updates = createServerPasswordUpdates(h.fastify, {
        mailer: h.mailer,
        requestOf: () => REQUEST,
      });
      expect(
        Object.hasOwn(
          await updates.replace({ ...INPUT, startedAt: 10_000 }),
          'endedBefore'
        )
      ).toBe(own);
    }
  );

  it('changes nothing when the cutoff cannot be written', async () => {
    const h = harness();
    (h.fastify as unknown as { redis: { set: unknown } }).redis.set =
      async () => {
        throw new Error('redis is down');
      };
    const updates = createServerPasswordUpdates(h.fastify, {
      mailer: h.mailer,
      requestOf: () => REQUEST,
    });

    await expect(updates.replace(INPUT)).rejects.toThrow('redis is down');
    expect(h.order).not.toContain('commit');
    expect(h.order).not.toContain('mail');
  });

  it('names no cutoff when only the one after the commit fails, and still ends the rest', async () => {
    const h = harness();
    const { redis } = h.fastify as unknown as {
      redis: { set: () => Promise<string | null> };
    };
    let writes = 0;
    redis.set = async () => {
      writes += 1;
      if (writes > 1) throw new Error('redis is down');
      return null;
    };
    const updates = createServerPasswordUpdates(h.fastify, {
      mailer: h.mailer,
      requestOf: () => REQUEST,
    });

    expect(await updates.replace(INPUT)).toEqual({ kind: 'replaced' });
    expect(h.order.slice(h.order.indexOf('commit'))).toEqual([
      'commit',
      'sessions',
      'codes',
      'families',
      'mail',
    ]);
    expect(h.error).toHaveBeenCalledOnce();
  });

  it('gives a check outside a sign-in the policy, and no way to write', () => {
    const { fastify } = harness();
    (fastify as unknown as { breachedPasswords: unknown }).breachedPasswords = {
      engine: {},
    };
    expect(serverPasswordPorts(fastify).updates).not.toHaveProperty('replace');
  });
});
