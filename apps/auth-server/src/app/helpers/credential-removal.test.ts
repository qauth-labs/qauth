import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { emitUserEvent, signsInNow } = vi.hoisted(() => ({
  emitUserEvent: vi.fn(async (..._args: unknown[]) => undefined),
  signsInNow: vi.fn(async () => true),
}));
vi.mock('./user-events', () => ({ emitUserEvent }));
vi.mock('./upstream-links', () => ({ signsInNow }));

import { testSignInPolicy } from '../../testing/realm-policies';
import {
  type CredentialRemovalStore,
  endWhatTheRemovalOpened,
  isRemovalTarget,
  type RemovableCredential,
  type RemovalRules,
  removeAccountCredential,
} from './credential-removal';

/**
 * The removal every path shares (#1323): the account API's and the hosted
 * page's, with the owner's refusals, and the admin API's, without them.
 */

const REALM = 'realm-1';
const USER = 'user-1';
const NOW = 1_800_000_000_000;
const TX = { tx: true } as never;
const REQUEST = {} as FastifyRequest;

const credential = (
  id: string,
  providerType: string,
  extra: Partial<RemovableCredential> = {}
): RemovableCredential => ({
  id,
  providerType,
  disabledAt: null,
  newUntil: null,
  upstream: false,
  passkey: null,
  ...extra,
});

const PASSWORD = credential('password-1', 'password');
const PASSKEY = credential('passkey-1', 'webauthn', {
  passkey: { transports: ['internal'], backup_eligible: true },
});
const OTHER_PASSKEY = credential('passkey-2', 'webauthn');
const TOTP = credential('totp-1', 'totp');
const UPSTREAM = credential('upstream-1', 'oidc_example', { upstream: true });
const WALLET = credential('wallet-1', 'wallet');

function storeOf(held: readonly RemovableCredential[], locked = true) {
  const removed: string[] = [];
  const store = {
    lock: vi.fn(async () => locked),
    held: vi.fn(async () => held),
    remove: vi.fn(async (id: string) => {
      removed.push(id);
      return held.some((candidate) => candidate.id === id);
    }),
    removeRecoveryCodes: vi.fn(async () => 1),
  } satisfies CredentialRemovalStore;
  return { store, removed };
}

function serverOf() {
  return {
    repositories: {
      sessions: {
        listNamingCredential: vi.fn(async () => [
          {
            id: 'session-live',
            authTime: 11,
            revokedAt: null,
            expiresAt: NOW + 1000,
          },
          {
            id: 'session-ended',
            authTime: 12,
            revokedAt: NOW - 5,
            expiresAt: NOW + 1000,
          },
        ]),
      },
      authorizationCodes: { invalidateForSessions: vi.fn(async () => 0) },
      refreshTokens: { revokeFamiliesOfSignIns: vi.fn(async () => 0) },
    },
    signInPolicy: testSignInPolicy(),
  } as never as Parameters<typeof removeAccountCredential>[0] & {
    repositories: {
      sessions: { listNamingCredential: ReturnType<typeof vi.fn> };
      authorizationCodes: { invalidateForSessions: ReturnType<typeof vi.fn> };
      refreshTokens: { revokeFamiliesOfSignIns: ReturnType<typeof vi.fn> };
    };
  };
}

const OWNER: RemovalRules = {
  lastWayIn: true,
  secondFactorRequired: true,
  event: { actor: 'user', clientId: 'client-1' },
};
const ADMIN: RemovalRules = {
  lastWayIn: false,
  secondFactorRequired: false,
  event: { actor: { type: 'admin', id: 'admin-1' } } as never,
};

const remove = (
  held: readonly RemovableCredential[],
  target: Parameters<typeof removeAccountCredential>[5],
  rules: RemovalRules,
  locked = true
) => {
  const fastify = serverOf();
  const { store, removed } = storeOf(held, locked);
  return removeAccountCredential(
    fastify,
    REQUEST,
    TX,
    { realmId: REALM, userId: USER },
    store,
    target,
    rules,
    NOW
  ).then((outcome) => ({ outcome, removed, store, fastify }));
};

beforeEach(() => {
  emitUserEvent.mockClear();
  signsInNow.mockReset();
  signsInNow.mockResolvedValue(true);
});

describe('what a removal names', () => {
  it('names a passkey by id and type, the app by type, an upstream identity, and a linked account', () => {
    expect(isRemovalTarget(PASSKEY, { type: 'passkey', id: 'passkey-1' })).toBe(
      true
    );
    expect(isRemovalTarget(TOTP, { type: 'passkey', id: 'totp-1' })).toBe(
      false
    );
    expect(isRemovalTarget(TOTP, { type: 'totp' })).toBe(true);
    expect(
      isRemovalTarget(UPSTREAM, { type: 'upstream', id: 'upstream-1' })
    ).toBe(true);
    expect(isRemovalTarget(WALLET, { type: 'upstream', id: 'wallet-1' })).toBe(
      false
    );
    expect(isRemovalTarget(WALLET, { type: 'linked', id: 'wallet-1' })).toBe(
      true
    );
    expect(
      isRemovalTarget(UPSTREAM, { type: 'linked', id: 'upstream-1' })
    ).toBe(true);
    // A wallet by its own operation (#1507), which removes nothing else.
    expect(isRemovalTarget(WALLET, { type: 'wallet', id: 'wallet-1' })).toBe(
      true
    );
    expect(isRemovalTarget(WALLET, { type: 'wallet', id: 'wallet-2' })).toBe(
      false
    );
    expect(
      isRemovalTarget(UPSTREAM, { type: 'wallet', id: 'upstream-1' })
    ).toBe(false);
    expect(
      isRemovalTarget(PASSWORD, { type: 'wallet', id: 'password-1' })
    ).toBe(false);
    // A password or a passkey is no linked account, whatever its id.
    expect(
      isRemovalTarget(PASSWORD, { type: 'linked', id: 'password-1' })
    ).toBe(false);
    expect(isRemovalTarget(PASSKEY, { type: 'linked', id: 'passkey-1' })).toBe(
      false
    );
  });
});

describe('a removal (#1323)', () => {
  it('finds nothing for an account the store cannot lock, or a credential it does not hold', async () => {
    const unlocked = await remove(
      [PASSKEY],
      { type: 'passkey', id: 'passkey-1' },
      ADMIN,
      false
    );
    expect(unlocked.outcome).toEqual({ kind: 'not_found' });
    expect(unlocked.store.held).not.toHaveBeenCalled();
    const unknown = await remove(
      [PASSKEY],
      { type: 'passkey', id: 'passkey-9' },
      ADMIN
    );
    expect(unknown.outcome).toEqual({ kind: 'not_found' });
    // A TOTP named as a passkey is not found either.
    const wrongType = await remove(
      [TOTP],
      { type: 'passkey', id: 'totp-1' },
      ADMIN
    );
    expect(wrongType.outcome).toEqual({ kind: 'not_found' });
    for (const { removed } of [unlocked, unknown, wrongType])
      expect(removed).toEqual([]);
    expect(emitUserEvent).not.toHaveBeenCalled();
  });

  it("keeps the owner's last way in, and the last second factor the realm requires", async () => {
    signsInNow.mockResolvedValue(false);
    const last = await remove(
      [PASSKEY],
      { type: 'passkey', id: 'passkey-1' },
      OWNER
    );
    expect(last.outcome).toEqual({ kind: 'last_credential' });
    expect(last.removed).toEqual([]);

    signsInNow.mockResolvedValue(true);
    const factor = await remove(
      [PASSWORD, PASSKEY],
      { type: 'passkey', id: 'passkey-1' },
      OWNER
    );
    expect(factor.outcome).toEqual({ kind: 'second_factor_required' });
    expect(factor.removed).toEqual([]);

    // Another passkey keeps the second factor.
    const kept = await remove(
      [PASSWORD, PASSKEY, OTHER_PASSKEY],
      { type: 'passkey', id: 'passkey-1' },
      OWNER
    );
    expect(kept.outcome).toMatchObject({ kind: 'removed' });
  });

  it('never refuses the authenticator app as the last way in: it is none on its own', async () => {
    signsInNow.mockResolvedValue(false);
    const { outcome } = await remove(
      [TOTP],
      { type: 'totp' },
      { ...OWNER, secondFactorRequired: false }
    );
    expect(outcome).toMatchObject({ kind: 'removed' });
  });

  it("removes an admin's target with no refusal, even the account's last credential", async () => {
    signsInNow.mockResolvedValue(false);
    const { outcome, removed } = await remove(
      [PASSKEY],
      { type: 'passkey', id: 'passkey-1' },
      ADMIN
    );
    expect(outcome).toEqual({
      kind: 'removed',
      credential: PASSKEY,
      whileNew: false,
      opened: [],
    });
    expect(removed).toEqual(['passkey-1']);
    expect(signsInNow).not.toHaveBeenCalled();
    expect(emitUserEvent).toHaveBeenCalledWith(
      REQUEST,
      'urn:qauth:event:user.credential_removed:v1-rc.0',
      { type: 'passkey', credentialId: 'passkey-1', authenticator: 'platform' },
      {
        actor: { type: 'admin', id: 'admin-1' },
        tx: TX,
        realmId: REALM,
        userId: USER,
      }
    );
  });

  it('records the event of what it removed: the app, an upstream identity, a wallet binding', async () => {
    await remove([PASSWORD, TOTP], { type: 'totp' }, ADMIN);
    await remove(
      [PASSWORD, UPSTREAM],
      { type: 'linked', id: 'upstream-1' },
      ADMIN
    );
    await remove([PASSWORD, WALLET], { type: 'linked', id: 'wallet-1' }, ADMIN);
    expect(emitUserEvent.mock.calls.map((call) => [call[1], call[2]])).toEqual([
      [
        'urn:qauth:event:user.credential_removed:v1-rc.0',
        { type: 'totp', credentialId: 'totp-1', authenticator: 'app' },
      ],
      [
        'urn:qauth:event:user.upstream_unlinked:v1-rc.0',
        { provider: 'oidc_example', credentialId: 'upstream-1' },
      ],
      [
        'urn:qauth:event:user.wallet_unlinked:v1-rc.0',
        { credentialId: 'wallet-1' },
      ],
    ]);
  });

  it('ends what a new credential opened, in the transaction, and deletes the recovery codes', async () => {
    const fresh = credential('passkey-new', 'webauthn', {
      newUntil: NOW + 60_000,
    });
    const { outcome, store, fastify } = await remove(
      [PASSWORD, fresh],
      { type: 'passkey', id: 'passkey-new' },
      ADMIN
    );
    expect(outcome).toMatchObject({
      kind: 'removed',
      whileNew: true,
      opened: [
        { id: 'session-live', authTime: 11, live: true },
        { id: 'session-ended', authTime: 12, live: false },
      ],
    });
    expect(
      fastify.repositories.sessions.listNamingCredential
    ).toHaveBeenCalledWith(REALM, USER, 'passkey-new', TX);
    expect(
      fastify.repositories.authorizationCodes.invalidateForSessions
    ).toHaveBeenCalledWith(USER, ['session-live', 'session-ended'], TX);
    expect(
      fastify.repositories.refreshTokens.revokeFamiliesOfSignIns
    ).toHaveBeenCalledWith(
      USER,
      [11, 12],
      'new_credential_removed',
      { trees: 'end' },
      TX
    );
    expect(store.removeRecoveryCodes).toHaveBeenCalledTimes(1);
    expect(emitUserEvent.mock.calls[0]?.[2]).toMatchObject({ whileNew: true });
  });

  it('throws when the store cannot delete a credential it holds under its lock', async () => {
    const fastify = serverOf();
    const { store } = storeOf([PASSWORD, PASSKEY]);
    store.remove.mockResolvedValue(false);
    await expect(
      removeAccountCredential(
        fastify,
        REQUEST,
        TX,
        { realmId: REALM, userId: USER },
        store,
        { type: 'passkey', id: 'passkey-1' },
        ADMIN,
        NOW
      )
    ).rejects.toThrow('could not be removed');
    expect(emitUserEvent).not.toHaveBeenCalled();
  });
});

describe('after a new credential was removed (#1064)', () => {
  const opened = [
    { id: 'session-live', authTime: 11, live: true },
    { id: 'session-ended', authTime: 12, live: false },
  ];

  it('cuts the sign-ins in progress, ends the live sessions it opened, and sweeps again', async () => {
    const fastify = {
      ...serverOf(),
      redis: {
        set: vi.fn(async () => null),
        time: async () => ['1800000000', '0'],
      },
      log: { error: vi.fn() },
    };
    const ended: string[] = [];
    await endWhatTheRemovalOpened(
      fastify as never,
      { realmId: REALM, userId: USER },
      'passkey-1',
      opened,
      async (id) => ended.push(id)
    );
    expect(fastify.redis.set).toHaveBeenCalledTimes(1);
    expect(ended).toEqual(['session-live']);
    expect(
      fastify.repositories.authorizationCodes.invalidateForSessions
    ).toHaveBeenCalledWith(USER, ['session-live', 'session-ended'], undefined);
    expect(fastify.log.error).not.toHaveBeenCalled();
  });

  it('ends a session that names the credential and was stored since the removal read them', async () => {
    const fastify = {
      ...serverOf(),
      redis: {
        set: vi.fn(async () => null),
        time: async () => ['1800000000', '0'],
      },
      log: { error: vi.fn() },
    };
    fastify.repositories.sessions.listNamingCredential.mockResolvedValue([
      {
        id: 'session-late',
        authTime: 13,
        revokedAt: null,
        expiresAt: Date.now() + 60_000,
      },
    ]);
    const ended: string[] = [];
    await endWhatTheRemovalOpened(
      fastify as never,
      { realmId: REALM, userId: USER },
      'passkey-1',
      [],
      async (id) => ended.push(id)
    );
    // Read after the cutoff, so a sign-in stored later reads the cutoff itself.
    expect(fastify.redis.set.mock.invocationCallOrder[0]).toBeLessThan(
      fastify.repositories.sessions.listNamingCredential.mock
        .invocationCallOrder[0] as number
    );
    expect(ended).toEqual(['session-late']);
    expect(
      fastify.repositories.authorizationCodes.invalidateForSessions
    ).toHaveBeenCalledWith(USER, ['session-late'], undefined);
  });

  it('logs what fails and never throws: the removal stands', async () => {
    const fastify = {
      ...serverOf(),
      redis: {
        set: vi.fn(async () => Promise.reject(new Error('down'))),
        time: async () => ['1800000000', '0'],
      },
      log: { error: vi.fn() },
    };
    fastify.repositories.refreshTokens.revokeFamiliesOfSignIns.mockRejectedValue(
      new Error('down')
    );
    await expect(
      endWhatTheRemovalOpened(
        fastify as never,
        { realmId: REALM, userId: USER },
        'passkey-1',
        opened,
        async () => {
          throw new Error('down');
        }
      )
    ).resolves.toBeUndefined();
    expect(fastify.log.error).toHaveBeenCalledTimes(3);
  });
});
