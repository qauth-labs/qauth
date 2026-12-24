import { NO_CLIENT_SIGN_IN_POLICY } from '@qauth-labs/fastify-plugin-realm-policy';
import { DEFAULT_SIGN_IN_POLICY } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { describe, expect, it, vi } from 'vitest';

import { testSignInPolicy } from '../../testing/realm-policies';
import {
  firstFactorAllowed,
  passkeysAllowed,
  realmSignInPolicyReader,
  secondFactorRequiredOf,
  signInClientOf,
  signInMethodAllowed,
  signInPolicyReaderOf,
  stepUpWindowMs,
  unmetClientSignInPolicy,
  walletSignInAllowed,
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

/** What a client sets of its own. */
const CLIENT_POLICY = {
  methods: ['passkey'],
  mfa: 'required',
  passkeyFirst: true,
  stepUp: { freshSignInSeconds: 60 },
} as const;

/** The realm's clients: one whose row holds `signInPolicy`, or none. */
function clientsWith(signInPolicy?: unknown) {
  return {
    findByClientId: vi.fn(async (_realmId: string, _clientId: string, _tx?: unknown) =>
      signInPolicy === undefined ? undefined : ({ signInPolicy } as never)
    ),
  };
}

describe('realmSignInPolicyReader (#696, #1504, #1511)', () => {
  it("reads the realm's whole signIn group, and a client that sets nothing", async () => {
    for (const clients of [clientsWith(null), clientsWith()]) {
      const reader = realmSignInPolicyReader({ policyStore: storeWith(SIGN_IN), clients });
      await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toEqual({
        realm: SIGN_IN,
        client: NO_CLIENT_SIGN_IN_POLICY,
      });
      await expect(reader.ofRealm('realm-a')).resolves.toEqual(SIGN_IN);
    }
  });

  it("reads the client's own policy from its row on every round, never a copy it kept", async () => {
    const clients = clientsWith(CLIENT_POLICY);
    const reader = realmSignInPolicyReader({ policyStore: storeWith(SIGN_IN), clients });
    await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toEqual({
      realm: SIGN_IN,
      client: CLIENT_POLICY,
    });
    clients.findByClientId.mockResolvedValueOnce({ signInPolicy: null } as never);
    await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toMatchObject({
      client: NO_CLIENT_SIGN_IN_POLICY,
    });
    expect(clients.findByClientId).toHaveBeenCalledTimes(2);
    expect(clients.findByClientId).toHaveBeenLastCalledWith('realm-a', 'app');
  });

  it('answers the stricter of the two for a client, and the realm alone for none', async () => {
    const reader = realmSignInPolicyReader({
      policyStore: storeWith({ ...SIGN_IN, mfa: 'off' }),
      clients: clientsWith(CLIENT_POLICY),
    });
    await expect(reader.ofScope({ realmId: 'realm-a', clientId: 'app' })).resolves.toEqual(
      CLIENT_POLICY
    );
    await expect(reader.ofScope('realm-a')).resolves.toEqual({ ...SIGN_IN, mfa: 'off' });
    await expect(reader.ofScope({ realmId: 'realm-a' })).resolves.toEqual({
      ...SIGN_IN,
      mfa: 'off',
    });
  });

  it('fails the round for a stored client policy that is none, never reading it as nothing', async () => {
    for (const broken of [{}, [], 'off', { ...CLIENT_POLICY, mfa: 'always' }]) {
      const reader = realmSignInPolicyReader({
        policyStore: storeWith(SIGN_IN),
        clients: clientsWith(broken),
      });
      await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).rejects.toThrow();
    }
  });

  it('reads the store on every round, never a copy it kept', async () => {
    const store = storeWith(SIGN_IN);
    const reader = realmSignInPolicyReader({ policyStore: store, clients: clientsWith(null) });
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
    await realmSignInPolicyReader({ policyStore: store, clients: clientsWith(null) }).ofRealm(
      'realm-a',
      tx
    );
    expect(store.get).toHaveBeenCalledWith('realm-a', tx);
  });

  it('fails the round for a realm with no policies, and for a read that fails, never reading the defaults', async () => {
    const gone = realmSignInPolicyReader({
      policyStore: storeWith(undefined),
      clients: clientsWith(null),
    });
    await expect(gone.read({ realmId: 'gone', clientId: 'app' })).rejects.toThrow();
    await expect(gone.ofRealm('gone')).rejects.toThrow();
    const failing = { get: vi.fn(async () => Promise.reject(new Error('database down'))) };
    await expect(
      realmSignInPolicyReader({ policyStore: failing, clients: clientsWith(null) }).read({
        realmId: 'realm-a',
        clientId: 'app',
      })
    ).rejects.toThrow('database down');
  });

  it("puts a suite's MFA modes in place of the realm's, and nothing else", async () => {
    const reader = realmSignInPolicyReader({
      policyStore: storeWith(SIGN_IN),
      clients: clientsWith(null),
      mfa: { read: async () => ({ realm: 'off', client: 'required' }) },
    });
    await expect(reader.read({ realmId: 'realm-a', clientId: 'app' })).resolves.toEqual({
      realm: { ...SIGN_IN, mfa: 'off' },
      client: { ...NO_CLIENT_SIGN_IN_POLICY, mfa: 'required' },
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

describe('a client’s own policy outside the engine (#1511)', () => {
  const APP = { realmId: 'r', clientId: 'app' };

  it('narrows what is offered for the client, and nothing for the realm', async () => {
    const fastify = {
      signInPolicy: testSignInPolicy(
        { stepUp: { freshSignInSeconds: 300 } },
        { methods: ['upstream'], stepUp: { freshSignInSeconds: 60 } }
      ),
      passkeySignIn: true,
    };
    await expect(signInMethodAllowed(fastify, APP, 'password')).resolves.toBe(false);
    await expect(signInMethodAllowed(fastify, 'r', 'password')).resolves.toBe(true);
    await expect(passkeysAllowed(fastify, APP)).resolves.toBe(false);
    await expect(firstFactorAllowed(fastify, APP)).resolves.toBe(false);
    await expect(firstFactorAllowed(fastify, 'r')).resolves.toBe(true);
    await expect(stepUpWindowMs(fastify, APP)).resolves.toBe(60_000);
    await expect(stepUpWindowMs(fastify, 'r')).resolves.toBe(300_000);
  });

  it('takes no wallet for a client that asks MFA of everyone, which no wallet proves', async () => {
    const wallets = (client: Parameters<typeof testSignInPolicy>[1]) =>
      walletSignInAllowed({ signInPolicy: testSignInPolicy({}, client) }, APP);
    await expect(wallets({})).resolves.toBe(true);
    await expect(wallets({ mfa: 'optional' })).resolves.toBe(true);
    await expect(wallets({ mfa: 'required' })).resolves.toBe(false);
    await expect(wallets({ methods: ['password'] })).resolves.toBe(false);
    // A link, or the account's pages: the realm alone decides.
    await expect(
      walletSignInAllowed({ signInPolicy: testSignInPolicy({}, 'required') }, { realmId: 'r' })
    ).resolves.toBe(true);
  });

  it('names the client an interaction signs in to', () => {
    expect(
      signInClientOf({ purpose: 'authorization', request: { client_id: 'app' } as never })
    ).toBe('app');
    expect(
      signInClientOf({
        purpose: 'account',
        request: { intent: 'sign_in', device: { clientId: 'tv' } },
      })
    ).toBe('tv');
    expect(
      signInClientOf({ purpose: 'account', request: { intent: 'sign_in', device: {} } })
    ).toBeUndefined();
    expect(signInClientOf({ purpose: 'mailed_pass', request: {} as never })).toBeUndefined();
  });
});

describe('unmetClientSignInPolicy (#1511)', () => {
  const server = ({ admin = false, recoveryCodeUsed = false } = {}) =>
    ({
      repositories: {
        adminGrants: { listLive: vi.fn(async () => (admin ? [{}] : [])) },
        sessions: { findById: vi.fn(async () => ({ recoveryCodeUsed })) },
      },
    }) as never;
  const session = (members: { amr?: string[]; upstream?: string | null } = {}) => ({
    realmId: 'r',
    userId: 'u',
    sid: 's',
    amr: ['pwd'],
    upstream: null,
    ...members,
  });
  const client = (members: object) => ({
    signInPolicy: { ...NO_CLIENT_SIGN_IN_POLICY, ...members },
  });

  it('asks nothing for a client that sets nothing, and reads no row for it', async () => {
    for (const quiet of [{ signInPolicy: null }, client({ passkeyFirst: true })]) {
      await expect(unmetClientSignInPolicy(null as never, quiet, session())).resolves.toBeNull();
    }
  });

  it.each([
    ['a password', { amr: ['pwd'] }, ['password']],
    ['a passkey', { amr: ['pop', 'mfa'] }, ['passkey']],
    ['a password and a passkey', { amr: ['pwd', 'pop', 'mfa'] }, ['password', 'passkey']],
    ['an upstream provider', { amr: [], upstream: 'oidc_corp' }, ['upstream']],
    ['a wallet', { amr: [] }, ['wallet']],
  ] as const)('takes a session of %s only for a method it proved', async (_, members, proved) => {
    for (const method of ['password', 'passkey', 'wallet', 'upstream'] as const) {
      await expect(
        unmetClientSignInPolicy(
          server(),
          client({ methods: [method] }),
          session({ ...members, amr: [...members.amr] })
        ),
        method
      ).resolves.toBe(
        (proved as readonly string[]).includes(method) ? null : 'client_method_not_allowed'
      );
    }
  });

  it('counts a recovery code alone as the passkey it bound, never as a wallet', async () => {
    const recovered = server({ recoveryCodeUsed: true });
    const bare = session({ amr: [] });
    await expect(
      unmetClientSignInPolicy(recovered, client({ methods: ['passkey'] }), bare)
    ).resolves.toBeNull();
    await expect(
      unmetClientSignInPolicy(recovered, client({ methods: ['wallet'] }), bare)
    ).resolves.toBe('client_method_not_allowed');
  });

  it.each([
    ['required', ['pwd'], false, 'client_mfa_required'],
    ['required', ['pwd', 'otp', 'mfa'], false, null],
    ['required', ['pop', 'mfa'], false, null],
    ['required_for_admins', ['pwd'], true, 'client_mfa_required'],
    ['required_for_admins', ['pwd'], false, null],
    ['optional', ['pwd'], true, null],
  ] as const)(
    'asks MFA %s of a session with %j, of an admin %s: %s',
    async (mfa, amr, admin, expected) => {
      await expect(
        unmetClientSignInPolicy(server({ admin }), client({ mfa }), session({ amr: [...amr] }))
      ).resolves.toBe(expected);
    }
  );

  it('sends a user just registered to a sign-in only where the client asks for MFA', async () => {
    const registered = { realmId: 'r', userId: 'u', registered: true };
    await expect(
      unmetClientSignInPolicy(server(), client({ methods: ['passkey'] }), registered)
    ).resolves.toBeNull();
    await expect(
      unmetClientSignInPolicy(server(), client({ mfa: 'required' }), registered)
    ).resolves.toBe('client_mfa_required');
  });

  it('fails for a stored policy that is none', async () => {
    await expect(
      unmetClientSignInPolicy(server(), { signInPolicy: { mfa: 'required' } }, session())
    ).rejects.toThrow();
  });
});
