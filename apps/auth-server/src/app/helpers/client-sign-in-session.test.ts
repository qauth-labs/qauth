import { NO_CLIENT_SIGN_IN_POLICY } from '@qauth-labs/fastify-plugin-realm-policy';
import { describe, expect, it, vi } from 'vitest';

import { testSignInPolicy } from '../../testing/realm-policies';
import { unmetClientSignInPolicy } from './client-sign-in-session';

describe('unmetClientSignInPolicy (#1511)', () => {
  const server = ({
    admin = false,
    recoveryCodeUsed = false,
    owed = [] as readonly string[],
  } = {}) =>
    ({
      repositories: {
        adminGrants: { listLive: vi.fn(async () => (admin ? [{}] : [])) },
        userRequiredActions: {
          listForUser: vi.fn(async () => owed.map((action) => ({ action }))),
        },
        sessions: { findById: vi.fn(async () => ({ recoveryCodeUsed })) },
      },
    }) as never;
  const session = (
    members: { amr?: string[]; upstream?: string | null } = {}
  ) => ({
    realmId: 'r',
    userId: 'u',
    sid: 's',
    amr: ['pwd'],
    upstream: null,
    ...members,
  });
  const client = (members: object) => ({
    clientId: 'c',
    signInPolicy: { ...NO_CLIENT_SIGN_IN_POLICY, ...members },
  });

  it('asks nothing for a client that sets nothing, and reads no row for it', async () => {
    for (const quiet of [
      { clientId: 'c', signInPolicy: null },
      client({ passkeyFirst: true }),
    ]) {
      await expect(
        unmetClientSignInPolicy(null as never, quiet, session())
      ).resolves.toBeNull();
    }
  });

  it.each([
    ['a password', { amr: ['pwd'] }, ['password']],
    ['a passkey', { amr: ['pop', 'mfa'] }, ['passkey']],
    [
      'a password and a passkey',
      { amr: ['pwd', 'pop', 'mfa'] },
      ['password', 'passkey'],
    ],
    ['an upstream provider', { amr: [], upstream: 'oidc_corp' }, ['upstream']],
    ['a wallet', { amr: [] }, ['wallet']],
  ] as const)(
    'takes a session of %s only for a method it proved',
    async (_, members, proved) => {
      for (const method of [
        'password',
        'passkey',
        'wallet',
        'upstream',
      ] as const) {
        await expect(
          unmetClientSignInPolicy(
            server(),
            client({ methods: [method] }),
            session({ ...members, amr: [...members.amr] })
          ),
          method
        ).resolves.toBe(
          (proved as readonly string[]).includes(method)
            ? null
            : 'client_method_not_allowed'
        );
      }
    }
  );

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
        unmetClientSignInPolicy(
          server({ admin }),
          client({ mfa }),
          session({ amr: [...amr] })
        )
      ).resolves.toBe(expected);
    }
  );

  it('sends a user just registered to a sign-in only where the client asks for MFA', async () => {
    const registered = { realmId: 'r', userId: 'u', registered: true };
    await expect(
      unmetClientSignInPolicy(
        server(),
        client({ methods: ['passkey'] }),
        registered
      )
    ).resolves.toBeNull();
    await expect(
      unmetClientSignInPolicy(server(), client({ mfa: 'required' }), registered)
    ).resolves.toBe('client_mfa_required');
  });

  it.each([
    ['required', false, 'realm_mfa_required'],
    ['required_for_admins', true, 'realm_mfa_required'],
    ['required_for_admins', false, null],
    ['optional', true, null],
    ['off', true, null],
  ] as const)(
    'holds a user just registered or reset to the realm’s MFA %s, of an admin %s: %s',
    async (mfa, admin, expected) => {
      const fastify = Object.assign(server({ admin }) as object, {
        signInPolicy: testSignInPolicy({ mfa }),
      }) as never;
      const quiet = { clientId: 'c', signInPolicy: null };
      await expect(
        unmetClientSignInPolicy(fastify, quiet, { realmId: 'r', userId: 'u' })
      ).resolves.toBe(expected);
      // A live session keeps what the realm asked when it signed in.
      await expect(
        unmetClientSignInPolicy(fastify, quiet, session())
      ).resolves.toBeNull();
    }
  );

  it.each([
    ['setup_mfa', 'realm_mfa_required'],
    ['setup_passkey', 'realm_mfa_required'],
    ['update_password', null],
  ] as const)(
    'sends a user just reset who owes %s to a sign-in: %s',
    async (action, expected) => {
      const fastify = Object.assign(server({ owed: [action] }) as object, {
        signInPolicy: testSignInPolicy({ mfa: 'optional' }),
      }) as never;
      const quiet = { clientId: 'c', signInPolicy: null };
      await expect(
        unmetClientSignInPolicy(fastify, quiet, { realmId: 'r', userId: 'u' })
      ).resolves.toBe(expected);
      // A live session's sign-in was asked for it.
      await expect(
        unmetClientSignInPolicy(fastify, quiet, session())
      ).resolves.toBeNull();
    }
  );

  it('fails for a stored policy that is none', async () => {
    await expect(
      unmetClientSignInPolicy(
        server(),
        { clientId: 'c', signInPolicy: { mfa: 'required' } },
        session()
      )
    ).rejects.toThrow();
  });
});
