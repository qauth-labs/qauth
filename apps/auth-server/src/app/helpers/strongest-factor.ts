import {
  PASSWORD_PROVIDER_TYPE,
  WEBAUTHN_PROVIDER_TYPE,
} from '@qauth-labs/fastify-plugin-federation';
import { TOTP_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import { isNewCredential } from './new-factors';

/**
 * The account's strongest bound factor (ADR-017 Decision 8), and whether a
 * sign-in proved it: what the account API's operation guard and the link of a
 * wallet ask before the account's authenticators change.
 */

/**
 * The RFC 8176 `amr` value of an account's strongest bound factor: `pop` for
 * a passkey, `otp` for an authenticator app (TOTP), `pwd` otherwise.
 */
export type AccountFactor = 'pop' | 'otp' | 'pwd';

/** A credential row, as far as {@link requiredFactorOf} reads it. */
export interface BoundCredential {
  readonly id?: string;
  readonly providerType: string;
  readonly realmId: string;
  /** When the credential stops being new (#1064); `null` or absent for one that never was. */
  readonly newUntil?: number | null;
}

/**
 * The factor a fresh sign-in must prove for an account holding `credentials`
 * in `realmId` (ADR-017 Decision 8): `pop` when a passkey is bound, else `otp`
 * when an authenticator app is, else `pwd`. A disabled factor still counts as
 * bound: disabling one never lowers what a sign-in must prove (ADR-017, the
 * downgrade rule). A row of another realm is no factor here (#489), nor is a
 * credential that is new at `now` (#1064; ADR-017 Decision 8, amended
 * 2026-11-12): bound after a sign-in that proved only the password, it is not
 * the account's strongest factor until its window ends.
 */
export function requiredFactorOf(
  credentials: readonly BoundCredential[],
  realmId: string,
  now: number = Date.now()
): AccountFactor {
  const held = new Set(
    credentials
      .filter((row) => row.realmId === realmId && !isNewCredential(row, now))
      .map((row) => row.providerType)
  );
  if (held.has(WEBAUTHN_PROVIDER_TYPE)) return 'pop';
  if (held.has(TOTP_PROVIDER_TYPE)) return 'otp';
  return 'pwd';
}

/** The `amr` value a credential of `providerType` proves at a sign-in: `pop` or `otp`, else none. */
export function factorOfProvider(
  providerType: string
): AccountFactor | undefined {
  if (providerType === WEBAUTHN_PROVIDER_TYPE) return 'pop';
  if (providerType === TOTP_PROVIDER_TYPE) return 'otp';
  return undefined;
}

/**
 * Whether the account holds a credential in `realmId` that is new at `now`
 * and proves `factor` (#1064): only then may a sign-in's `factor` have come
 * from a new credential alone.
 */
export function holdsNewFactor(
  factor: AccountFactor,
  credentials: readonly BoundCredential[],
  realmId: string,
  now: number
): boolean {
  return credentials.some(
    (row) =>
      row.realmId === realmId &&
      isNewCredential(row, now) &&
      factorOfProvider(row.providerType) === factor
  );
}

/**
 * Whether a sign-in proved `factor` only through a new credential (#1064):
 * its session names (`named`, the session's `new_credential_ids`) a
 * credential of the account that is still new at `now` and proves `factor`.
 * The engine names a credential it proved only while it is new, so such a
 * sign-in proved no other credential of that factor.
 */
export function provedOnlyThroughNew(
  factor: AccountFactor,
  named: readonly string[],
  credentials: readonly BoundCredential[],
  realmId: string,
  now: number
): boolean {
  if (named.length === 0) return false;
  return credentials.some(
    (row) =>
      row.realmId === realmId &&
      row.id !== undefined &&
      named.includes(row.id) &&
      isNewCredential(row, now) &&
      factorOfProvider(row.providerType) === factor
  );
}

/**
 * Whether the browser session `sid` of `userId` proved the account's strongest
 * bound factor ({@link requiredFactorOf}), or used a recovery code in place of
 * a lost one: what the link of a wallet asks for, as the operations of the
 * account API do. A session that cannot be found proves nothing; an account
 * that holds no factor has none to prove.
 */
export async function sessionProvesStrongestFactor(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realmId: string,
  session: { readonly userId: string; readonly sid: string }
): Promise<boolean> {
  const now = Date.now();
  const [row, credentials] = await Promise.all([
    fastify.repositories.sessions.findById(realmId, session.sid),
    fastify.repositories.userCredentials.findAllByUserId(session.userId),
  ]);
  if (row === undefined || row.userId !== session.userId) return false;
  if (row.recoveryCodeUsed === true) return true;
  const factor = requiredFactorOf(credentials, realmId, now);
  if (
    factor === 'pwd' &&
    !credentials.some(
      (held) =>
        held.realmId === realmId && held.providerType === PASSWORD_PROVIDER_TYPE
    )
  ) {
    return true;
  }
  return (
    row.amr.includes(factor) &&
    !provedOnlyThroughNew(
      factor,
      row.newCredentialIds ?? [],
      credentials,
      realmId,
      now
    )
  );
}
