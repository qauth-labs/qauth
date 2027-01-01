import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import { describe, expect, it, vi } from 'vitest';

import { testRealm } from '../../testing/request-realm';
import { accountPoliciesOf } from './account-policies';

describe('accountPoliciesOf (#528)', () => {
  /** A store whose snapshot holds the policies an environment of `keys` seeds. */
  function sources(keys: Record<string, string> = {}) {
    const policies = defaultsFromEnv(keys);
    return { policyStore: { ofRealm: vi.fn(() => ({ policies }) as never) } };
  }

  it('reads the verified-account gate, the sign-up switch, the password policy and the service name from the row it is given', () => {
    const from = sources({
      REQUIRE_VERIFIED_ACCOUNT: 'false',
      ALLOW_SIGN_UP: 'true',
      PASSWORD_MIN_SCORE: '3',
      PASSWORD_MIN_LENGTH: '12',
      EMAIL_FROM_NAME: 'Acme Sign-in',
    });
    const realm = testRealm({ id: 'r', policiesVersion: 3 });

    expect(accountPoliciesOf(from, realm)).toEqual({
      requireVerifiedAccount: false,
      allowSignUp: true,
      allowsRegistrationMethod: true,
      passwordMinScore: 3,
      passwordMinLength: 12,
      serviceName: 'Acme Sign-in',
      allowIdentifierChange: true,
      allowSelfDeletion: true,
      consoleUrl: null,
      notices: {
        newDevice: true,
        newAgentGrant: true,
        recoveryCodesFailed: true,
      },
    });
    // The resolver's row, read once: no query.
    expect(from.policyStore.ofRealm).toHaveBeenCalledTimes(1);
    expect(from.policyStore.ofRealm).toHaveBeenCalledWith(realm);
  });

  it("reads a realm's own policies, so two realms differ", () => {
    const strict = accountPoliciesOf(
      sources({ PASSWORD_MIN_SCORE: '4' }),
      testRealm({ id: 'a', policiesVersion: 1 })
    );
    const lax = accountPoliciesOf(
      sources({ REQUIRE_VERIFIED_ACCOUNT: 'false' }),
      testRealm({ id: 'b', policiesVersion: 1 })
    );

    expect(strict).toMatchObject({
      requireVerifiedAccount: true,
      passwordMinScore: 4,
    });
    expect(lax).toMatchObject({
      requireVerifiedAccount: false,
      passwordMinScore: 2,
    });
  });

  it("gives a realm seeded with no key the server's defaults: verified accounts, score 2, the password policy's 15 characters (#634) and sign-in address changes allowed (#690)", () => {
    expect(
      accountPoliciesOf(sources(), testRealm({ id: 'r', policiesVersion: 1 }))
    ).toEqual({
      requireVerifiedAccount: true,
      allowSignUp: false,
      allowsRegistrationMethod: true,
      passwordMinScore: 2,
      passwordMinLength: 15,
      serviceName: 'QAuth',
      // The person changes their own sign-in address unless the realm keeps it for an admin (#690).
      allowIdentifierChange: true,
      // And deletes their own account, unless the realm keeps that too (#692).
      allowSelfDeletion: true,
      consoleUrl: null,
      notices: {
        newDevice: true,
        newAgentGrant: true,
        recoveryCodesFailed: true,
      },
    });
  });

  it('reads the old name REQUIRE_EMAIL_VERIFIED as the seed of the gate, as the server did', () => {
    const policies = accountPoliciesOf(
      sources({ REQUIRE_EMAIL_VERIFIED: 'false' }),
      testRealm({ id: 'r', policiesVersion: 1 })
    );

    expect(policies.requireVerifiedAccount).toBe(false);
  });

  it('finds a method to register with: a password, or a passkey on a server that signs in with them (#1504)', () => {
    const realm = testRealm({ id: 'r', policiesVersion: 1 });
    const allows = (methods: readonly string[], passkeySignIn?: boolean) => {
      const policies = defaultsFromEnv({});
      return accountPoliciesOf(
        {
          policyStore: {
            ofRealm: () =>
              ({
                policies: {
                  ...policies,
                  signIn: { ...policies.signIn, methods },
                },
              }) as never,
          },
          ...(passkeySignIn === undefined ? {} : { passkeySignIn }),
        },
        realm
      ).allowsRegistrationMethod;
    };
    expect(allows(['password'])).toBe(true);
    expect(allows(['passkey'], true)).toBe(true);
    expect(allows(['passkey'], false)).toBe(false);
    expect(allows(['passkey'])).toBe(false);
    expect(allows(['upstream', 'wallet'], true)).toBe(false);
  });

  it('hands out frozen objects', () => {
    const policies = accountPoliciesOf(
      sources(),
      testRealm({ id: 'r', policiesVersion: 2 })
    );

    expect(Object.isFrozen(policies)).toBe(true);
  });

  it('lets a store refusal of invalid stored policies through, rather than guess a policy', () => {
    const from = sources();
    from.policyStore.ofRealm.mockImplementation(() => {
      throw new Error('The stored policies are not valid');
    });

    expect(() =>
      accountPoliciesOf(from, testRealm({ id: 'r', policiesVersion: 2 }))
    ).toThrow('The stored policies are not valid');
  });
});
