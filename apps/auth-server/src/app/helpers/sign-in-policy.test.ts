import { DEFAULT_SIGN_IN_POLICY } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { describe, expect, it, vi } from 'vitest';

import { testSignInPolicy } from '../../testing/realm-policies';
import {
  firstFactorAllowed,
  passkeysAllowed,
  realmSignInPolicyReader,
  secondFactorRequiredOf,
  signInMethodAllowed,
  signInPolicyReaderOf,
  stepUpWindowMs,
} from './sign-in-policy';

/** A realm's stored `signIn` group. */
const SIGN_IN = {
  methods: ['passkey', 'upstream'],
  mfa: 'required',
  passkeyFirst: false,
  stepUp: { freshSignInSeconds: 300 },
} as const;

/** A policy store whose `get` answers `signIn` for every realm, or nothing. */
function storeWith(signIn: unknown) {
  return {
    get: vi.fn(async (realmId: string, _tx?: unknown) =>
      signIn === undefined ? undefined : ({ realmId, policies: { signIn } } as never)
    ),
  };
}

describe('realmSignInPolicyReader (#696, #1504)', () => {
  it("reads the realm's whole signIn group, with the client's own policy off", async () => {
    const reader = realmSignInPolicyReader({ policyStore: storeWith(SIGN_IN) });
    await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toEqual({
      realm: SIGN_IN,
      client: { mfa: 'off' },
    });
    await expect(reader.ofRealm('realm-a')).resolves.toEqual(SIGN_IN);
  });

  it('reads the store on every round, never a copy it kept', async () => {
    const store = storeWith(SIGN_IN);
    const reader = realmSignInPolicyReader({ policyStore: store });
    await reader.read({ realmId: 'realm-a', clientId: 'app' });
    store.get.mockResolvedValueOnce({
      policies: { signIn: { ...SIGN_IN, methods: ['password'] } },
    } as never);
    await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toMatchObject({
      realm: { methods: ['password'] },
    });
    expect(store.get).toHaveBeenCalledTimes(2);
    expect(store.get).toHaveBeenLastCalledWith('realm-a');
  });

  it("reads in the caller's transaction when it gives one", async () => {
    const store = storeWith(SIGN_IN);
    const tx = { tx: true } as never;
    await realmSignInPolicyReader({ policyStore: store }).ofRealm('realm-a', tx);
    expect(store.get).toHaveBeenCalledWith('realm-a', tx);
  });

  it('fails the round for a realm with no policies, and for a read that fails, never reading the defaults', async () => {
    const gone = realmSignInPolicyReader({ policyStore: storeWith(undefined) });
    await expect(gone.read({ realmId: 'gone', clientId: 'app' })).rejects.toThrow();
    await expect(gone.ofRealm('gone')).rejects.toThrow();
    const failing = { get: vi.fn(async () => Promise.reject(new Error('database down'))) };
    await expect(
      realmSignInPolicyReader({ policyStore: failing }).read({
        realmId: 'realm-a',
        clientId: 'app',
      })
    ).rejects.toThrow('database down');
  });

  it("puts a suite's MFA modes in place of the realm's, and nothing else", async () => {
    const reader = realmSignInPolicyReader({
      policyStore: storeWith(SIGN_IN),
      mfa: { read: async () => ({ realm: 'off', client: 'required' }) },
    });
    await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toEqual({
      realm: { ...SIGN_IN, mfa: 'off' },
      client: { mfa: 'required' },
    });
  });
});

describe('what the auth server asks of the policy (#1504)', () => {
  const server = (signIn: Parameters<typeof testSignInPolicy>[0], passkeySignIn = true) => ({
    signInPolicy: testSignInPolicy(signIn),
    passkeySignIn,
  });

  it("allows the realm's methods and no other", async () => {
    const fastify = server({ methods: ['password', 'wallet'] });
    await expect(signInMethodAllowed(fastify, 'r', 'password')).resolves.toBe(true);
    await expect(signInMethodAllowed(fastify, 'r', 'wallet')).resolves.toBe(true);
    await expect(signInMethodAllowed(fastify, 'r', 'passkey')).resolves.toBe(false);
    await expect(signInMethodAllowed(fastify, 'r', 'upstream')).resolves.toBe(false);
  });

  it('allows passkeys only where the server and the realm both do', async () => {
    await expect(passkeysAllowed(server({}), 'r')).resolves.toBe(true);
    await expect(passkeysAllowed(server({ methods: ['password'] }), 'r')).resolves.toBe(false);
    await expect(passkeysAllowed(server({}, false), 'r')).resolves.toBe(false);
  });

  it('finds a first factor of the engine: a password, or a passkey the server signs in with', async () => {
    await expect(firstFactorAllowed(server({ methods: ['password'] }, false), 'r')).resolves.toBe(
      true
    );
    await expect(firstFactorAllowed(server({ methods: ['passkey'] }), 'r')).resolves.toBe(true);
    await expect(firstFactorAllowed(server({ methods: ['passkey'] }, false), 'r')).resolves.toBe(
      false
    );
    await expect(
      firstFactorAllowed(server({ methods: ['upstream', 'wallet'] }), 'r')
    ).resolves.toBe(false);
  });

  it("gives the realm's step-up window in milliseconds", async () => {
    await expect(stepUpWindowMs(server({ stepUp: { freshSignInSeconds: 60 } }), 'r')).resolves.toBe(
      60_000
    );
  });

  it('reads the defaults on a bare test instance: every method, and two minutes', async () => {
    const bare = {} as never;
    await expect(signInPolicyReaderOf(bare).ofRealm('r')).resolves.toEqual(
      DEFAULT_SIGN_IN_POLICY.realm
    );
    await expect(stepUpWindowMs(bare, 'r')).resolves.toBe(120_000);
  });

  it.each([
    ['off', 'off', false, false],
    ['optional', 'off', true, false],
    ['required', 'off', false, true],
    ['off', 'required', false, true],
    ['required_for_admins', 'off', true, true],
    ['required_for_admins', 'off', false, false],
  ] as const)(
    'asks a second factor for the realm %s and the client %s, of an admin %s: %s',
    async (realm, client, admin, expected) => {
      const fastify = {
        signInPolicy: testSignInPolicy({ mfa: realm }, client),
        repositories: { adminGrants: { listLive: vi.fn(async () => (admin ? [{}] : [])) } },
      } as never;
      await expect(
        secondFactorRequiredOf(fastify, { realmId: 'r', userId: 'u', clientId: 'app' })
      ).resolves.toBe(expected);
    }
  );
});
