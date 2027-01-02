import { randomBytes, randomUUID } from 'node:crypto';

import { inject } from 'vitest';

/**
 * The account the wire suite signs in with.
 *
 * An account comes from the hosted sign-up and nowhere else (`sign-up.ts`),
 * and every sign-up mails a code. The server sends at most ten codes an hour
 * for one address the suite connects from, a ceiling no setting raises, so the
 * suite signs up one account a run, in its global setup, and every test signs
 * in with that one. A test that needs a state of its own takes it from a new
 * browser, a new client or a new interaction, never from a new account.
 *
 * The project `authority-tree` has a second one ({@link ownerAccount}), for the calls
 * that end everything an account's agents hold.
 */

export interface WireUser {
  readonly email: string;
  readonly password: string;
}

/** What the global setup hands to the tests: the run's account, or why there is none. */
export type ProvidedAccount =
  | { readonly user: WireUser }
  | { readonly missing: string };

declare module 'vitest' {
  export interface ProvidedContext {
    wireAccount: ProvidedAccount;
    /** The second account of the project `authority-tree`; no other project has one. */
    wireOwner?: WireUser;
  }
}

/**
 * An address that is unique to this call and can never receive mail:
 * `example.com` is reserved by RFC 2606.
 */
export function uniqueEmail(): string {
  return `wire-${randomUUID()}@example.com`;
}

/** A password with 144 bits of entropy, far above any strength floor. */
export function strongPassword(): string {
  return `Wire-${randomBytes(18).toString('base64url')}`;
}

/** The credentials of a new account; the account itself comes from the sign-up. */
export function newUser(): WireUser {
  return { email: uniqueEmail(), password: strongPassword() };
}

/**
 * The run's account, with a verified address, a password and nothing else.
 *
 * @throws when the global setup could not sign it up, with its reason
 */
export function signInAccount(): WireUser {
  const provided = inject('wireAccount');
  if ('missing' in provided) {
    throw new Error(
      `the run has no account to sign in with: ${provided.missing}`
    );
  }
  return provided.user;
}

/**
 * The account of the project `authority-tree` whose agents, sessions and consents a
 * test may end all at once. Such a call ends the trees and the codes of every test that
 * runs at the same time under the same account, so one test file has this account to
 * itself.
 *
 * @throws in a project whose global setup signs up no second account
 */
export function ownerAccount(): WireUser {
  const owner = inject('wireOwner');
  if (owner === undefined)
    throw new Error('only the project authority-tree has a second account');
  return owner;
}
