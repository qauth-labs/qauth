import type { RealmPolicyStoreOfRealms } from '@qauth-labs/fastify-plugin-realm-policy';

import type { RealmRow } from './request-realm';

// The account policies' reader lives apart from `realm-policy-readers.ts`,
// whose token reader reads `fastify.jwtUtils`: the sign-in and registration
// routes read only these, and need no JWT plugin in a process that serves
// them (`route-manifest.ts`).

/**
 * A realm's account policies (#528): what the sign-in, the registration and
 * the account API read.
 */
export interface AccountPolicies {
  /**
   * `accounts.requireVerifiedAccount`: an unverified account's password
   * sign-in is refused, with the answer a wrong password gets.
   */
  readonly requireVerifiedAccount: boolean;
  /**
   * `accounts.allowSignUp` (#639): whether a person may create a new account
   * through the hosted sign-in; an unknown upstream identity, and a
   * `prompt=create` registration (#640) of a client whose `hosted_flows` name
   * `register`, create one only while this is on.
   */
  readonly allowSignUp: boolean;
  /**
   * Whether the realm allows a method a registration can create an account
   * with (`signIn.methods`, #1504): a password, or a passkey on a server that
   * signs in with them. A first sign-in with an upstream provider creates its
   * account another way, and is not counted.
   */
  readonly allowsRegistrationMethod: boolean;
  /**
   * `accounts.allowIdentifierChange` (#690): whether a person may change the
   * address their account signs in with through the account API. Off, the
   * change is refused `disabled_by_realm` and only an admin makes it; a
   * contact address is no identifier, and stays the person's to change.
   */
  readonly allowIdentifierChange: boolean;
  /**
   * `accounts.allowSelfDeletion` (#692): whether a person may delete their
   * own account through the account API. Off, the deletion is refused
   * `disabled_by_realm` and only an admin makes it.
   */
  readonly allowSelfDeletion: boolean;
  /**
   * `accounts.consoleUrl` (#693): the origin of the realm's account console,
   * where the link of a security notice ends, or `null` when it names none.
   */
  readonly consoleUrl: string | null;
  /**
   * The `notices` policies (#693): whether the realm sends each security
   * notice it may switch off. The others always go out, and have no setting.
   */
  readonly notices: {
    readonly newDevice: boolean;
    readonly newAgentGrant: boolean;
    readonly recoveryCodesFailed: boolean;
  };
  /** `password.minScore`: the lowest zxcvbn score, 0 to 4, a new password may have. */
  readonly passwordMinScore: number;
  /**
   * `password.minLength` (#634): the fewest code points, after NFC
   * normalisation, a new password may have, 8 to 64.
   */
  readonly passwordMinLength: number;
  /**
   * `mail.fromName`: the name the realm's mail goes out under, the service's
   * name as its users see it, which a new password may not be (#634).
   */
  readonly serviceName: string;
}

/**
 * A realm's verified-account, sign-up and password policy (ADR-019
 * Decision 10, #528), from the realm row the flow already loaded (the realm
 * resolver's): no query. So two realms of one deployment can differ: one may
 * let an unverified account sign in and another refuse it, and ask new
 * passwords for different strengths. A change of a realm's policies reaches its next request
 * once the row is read again (the resolver's cache time), without a restart.
 *
 * `REQUIRE_VERIFIED_ACCOUNT`, `ALLOW_SIGN_UP`, `PASSWORD_MIN_LENGTH` and
 * `PASSWORD_MIN_SCORE` only seed these policies. A realm with none yet (counter 0: created by
 * a node of the previous release during a rolling upgrade, until a boot fills
 * it) reads the environment's seeds, which are what the server read before
 * #528 and what its fill will store, so nothing changes when the fill lands.
 *
 * As for the token lifetimes, the store reads the whole document, so a value
 * the schema refuses in any group fails the request (a server error, logged)
 * rather than let the server guess what the realm meant.
 *
 * @throws PolicyValidationError when the realm's stored policies are not a
 *   valid policy document
 */
export function accountPoliciesOf(
  sources: {
    readonly policyStore: Pick<RealmPolicyStoreOfRealms, 'ofRealm'>;
    /** `WEBAUTHN_ENABLED`: whether this server signs in with passkeys. */
    readonly passkeySignIn?: boolean;
  },
  realm: RealmRow
): AccountPolicies {
  const { accounts, notices, password, mail, signIn } =
    sources.policyStore.ofRealm(realm).policies;
  return Object.freeze({
    requireVerifiedAccount: accounts.requireVerifiedAccount,
    allowSignUp: accounts.allowSignUp,
    allowsRegistrationMethod:
      signIn.methods.includes('password') ||
      (sources.passkeySignIn === true && signIn.methods.includes('passkey')),
    allowIdentifierChange: accounts.allowIdentifierChange,
    allowSelfDeletion: accounts.allowSelfDeletion,
    consoleUrl: accounts.consoleUrl,
    notices: {
      newDevice: notices.newDevice,
      newAgentGrant: notices.newAgentGrant,
      recoveryCodesFailed: notices.recoveryCodesFailed,
    },
    passwordMinScore: password.minScore,
    passwordMinLength: password.minLength,
    serviceName: mail.fromName,
  });
}
