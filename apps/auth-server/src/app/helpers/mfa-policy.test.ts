import { describe, expect, it, vi } from 'vitest';

import { realmMfaPolicyReader } from './mfa-policy';

/** A policy store whose `get` answers `mfa` for every realm, or nothing. */
function storeWith(mfa: string | undefined) {
  return {
    get: vi.fn(async (realmId: string) =>
      mfa === undefined ? undefined : ({ realmId, policies: { signIn: { mfa } } } as never)
    ),
  };
}

describe('realmMfaPolicyReader (#696)', () => {
  it("reads the realm's signIn.mfa, with the client's own policy off", async () => {
    for (const mfa of ['off', 'optional', 'required', 'required_for_admins']) {
      const reader = realmMfaPolicyReader({ policyStore: storeWith(mfa) });
      await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toEqual({
        realm: mfa,
        client: 'off',
      });
    }
  });

  it('reads the store on every round, never a copy it kept', async () => {
    const store = storeWith('off');
    const reader = realmMfaPolicyReader({ policyStore: store });
    await reader.read({ realmId: 'realm-a', clientId: 'app' });
    store.get.mockResolvedValueOnce({ policies: { signIn: { mfa: 'required' } } } as never);
    await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toMatchObject({
      realm: 'required',
    });
    expect(store.get).toHaveBeenCalledTimes(2);
    expect(store.get).toHaveBeenLastCalledWith('realm-a');
  });

  it('fails the round for a realm with no policies, and for a read that fails, never reading none', async () => {
    await expect(
      realmMfaPolicyReader({ policyStore: storeWith(undefined) }).read({
        realmId: 'gone',
        clientId: 'app',
      })
    ).rejects.toThrow();
    const failing = { get: vi.fn(async () => Promise.reject(new Error('database down'))) };
    await expect(
      realmMfaPolicyReader({ policyStore: failing }).read({ realmId: 'realm-a', clientId: 'app' })
    ).rejects.toThrow('database down');
  });
});
