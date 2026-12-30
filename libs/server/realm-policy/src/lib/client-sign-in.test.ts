import { describe, expect, it } from 'vitest';

import {
  CLIENT_SIGN_IN_POLICY_SCHEMA,
  type ClientSignInPolicy,
  clientSignInPolicyDirection,
  clientSignInPolicyIssues,
  NO_CLIENT_SIGN_IN_POLICY,
  type RealmSignInSettings,
  storedClientSignInPolicy,
} from './client-sign-in';

const policy = (members: Partial<ClientSignInPolicy>): ClientSignInPolicy => ({
  ...NO_CLIENT_SIGN_IN_POLICY,
  ...members,
});

const REALM: RealmSignInSettings = {
  methods: ['password', 'passkey', 'upstream'],
  mfa: 'optional',
  passkeyFirst: true,
  stepUp: { freshSignInSeconds: 120 },
};

const paths = (members: Partial<ClientSignInPolicy>, realm = REALM) =>
  clientSignInPolicyIssues(policy(members), realm).map((issue) => issue.path);

describe('clientSignInPolicyIssues (#1511)', () => {
  it('takes a client that sets nothing, or what the realm sets itself', () => {
    expect(clientSignInPolicyIssues(NO_CLIENT_SIGN_IN_POLICY, REALM)).toEqual(
      []
    );
    expect(
      paths({
        methods: ['upstream', 'passkey', 'password'],
        mfa: 'optional',
        passkeyFirst: true,
        stepUp: { freshSignInSeconds: 120 },
      })
    ).toEqual([]);
  });

  it('takes a client stricter than its realm in every member', () => {
    expect(
      paths({
        methods: ['passkey'],
        mfa: 'required',
        passkeyFirst: true,
        stepUp: { freshSignInSeconds: 60 },
      })
    ).toEqual([]);
    expect(
      paths({ passkeyFirst: true }, { ...REALM, passkeyFirst: false })
    ).toEqual([]);
  });

  it('names every member looser than the realm’s, and no other', () => {
    expect(paths({ methods: ['passkey', 'wallet'], mfa: 'required' })).toEqual([
      'methods',
    ]);
    expect(paths({ mfa: 'off', methods: ['passkey'] })).toEqual(['mfa']);
    expect(paths({ passkeyFirst: false })).toEqual(['passkeyFirst']);
    expect(paths({ stepUp: { freshSignInSeconds: 121 } })).toEqual([
      'stepUp.freshSignInSeconds',
    ]);
    expect(
      paths({
        methods: ['wallet'],
        mfa: 'off',
        passkeyFirst: false,
        stepUp: { freshSignInSeconds: 3600 },
      })
    ).toEqual(['methods', 'mfa', 'passkeyFirst', 'stepUp.freshSignInSeconds']);
  });

  it('ranks MFA off, optional, required for admins, required', () => {
    const realm = { ...REALM, mfa: 'required_for_admins' as const };
    expect(paths({ mfa: 'off' }, realm)).toEqual(['mfa']);
    expect(paths({ mfa: 'optional' }, realm)).toEqual(['mfa']);
    expect(paths({ mfa: 'required_for_admins' }, realm)).toEqual([]);
    expect(paths({ mfa: 'required' }, realm)).toEqual([]);
  });
});

describe('clientSignInPolicyDirection (#1511)', () => {
  it('counts setting a member as a tightening and clearing one as a loosening', () => {
    for (const members of [
      { methods: ['passkey' as const] },
      { mfa: 'required' as const },
      { passkeyFirst: true },
      { stepUp: { freshSignInSeconds: 60 } },
    ]) {
      expect(clientSignInPolicyDirection(null, policy(members))).toBe(
        'tightening'
      );
      expect(clientSignInPolicyDirection(policy(members), null)).toBe(
        'loosening'
      );
    }
  });

  it('loosens when any member does, whatever the others tighten', () => {
    expect(
      clientSignInPolicyDirection(
        policy({ mfa: 'required' }),
        policy({ mfa: 'optional', methods: ['passkey'] })
      )
    ).toBe('loosening');
    expect(
      clientSignInPolicyDirection(
        policy({ methods: ['passkey'] }),
        policy({ methods: ['password'] })
      )
    ).toBe('loosening');
  });

  it('finds no change between a member left out and one that asks for nothing', () => {
    expect(clientSignInPolicyDirection(null, policy({ mfa: 'off' }))).toBe(
      'neutral'
    );
    expect(
      clientSignInPolicyDirection(policy({ passkeyFirst: false }), null)
    ).toBe('neutral');
    expect(clientSignInPolicyDirection(null, null)).toBe('neutral');
  });
});

describe('storedClientSignInPolicy (#1511)', () => {
  it('stores nothing for a policy that sets nothing', () => {
    expect(storedClientSignInPolicy(NO_CLIENT_SIGN_IN_POLICY)).toBeNull();
  });

  it('lists the methods once, in one order', () => {
    expect(
      storedClientSignInPolicy(policy({ methods: ['upstream', 'password'] }))
        ?.methods
    ).toEqual(['password', 'upstream']);
  });

  it('is what the schema takes back, and the schema takes nothing else', () => {
    const stored = storedClientSignInPolicy(policy({ mfa: 'required' }));
    expect(CLIENT_SIGN_IN_POLICY_SCHEMA.parse(stored)).toEqual(stored);
    for (const broken of [
      {},
      { ...stored, methods: [] },
      { ...stored, mfa: 'always' },
      { ...stored, stepUp: { freshSignInSeconds: 59 } },
      { ...stored, stepUp: {} },
      { ...stored, sso: false },
    ]) {
      expect(CLIENT_SIGN_IN_POLICY_SCHEMA.safeParse(broken).success).toBe(
        false
      );
    }
  });
});
