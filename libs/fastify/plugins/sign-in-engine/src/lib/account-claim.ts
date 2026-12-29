import {
  isUpstreamCredentialData,
  PASSWORD_PROVIDER_TYPE,
  passwordCredentialDataSchema,
  upstreamCredentialDataSchema,
} from '@qauth-labs/server-federation';
import { isOperatorVerified } from '@qauth-labs/shared-validation';

/** A `user_credentials` row, as far as the claim reads it. */
export interface ClaimCredentialRow {
  readonly providerType: string;
  readonly credentialData: unknown;
  /** Whether the account was created with it (migration 0068). */
  readonly isPrimary?: boolean;
}

/** The account, as far as the claim reads it. */
export interface ClaimAccount {
  readonly operatorVerifiedAt?: number | null;
  /** When an admin changed its proved address (migration 0138); `null` for any other account. */
  readonly claimedAt?: number | null;
}

/**
 * Whether an address of the account was proved before an admin changed it
 * (ADR-017 Decision 8): the account stays claimed, though its new address is
 * unproved.
 */
export function claimedBefore(account: ClaimAccount): boolean {
  return typeof account.claimedAt === 'number';
}

/**
 * Whether the account's address is proved (ADR-017 Decision 8): every
 * password credential's `email_verified`, and every upstream provider's
 * credential its `verified`, as the account directory reads it. A credential
 * of any other kind (a passkey, a TOTP, a wallet's) names no address.
 */
export function addressesProved(
  credentials: readonly ClaimCredentialRow[]
): boolean {
  return credentials.every((row) => {
    if (row.providerType === PASSWORD_PROVIDER_TYPE) {
      const data = passwordCredentialDataSchema.safeParse(row.credentialData);
      return data.success && data.data.email_verified;
    }
    if (isUpstreamCredentialData(row.credentialData)) {
      const data = upstreamCredentialDataSchema.safeParse(row.credentialData);
      return data.success && data.data.verified;
    }
    return true;
  });
}

/**
 * Whether the account is verified, so a factor may bind to it (ADR-017
 * Decision 8): an operator verified it (#1052), which claims it whatever its
 * credentials say, or its addresses are proved ({@link addressesProved}).
 * The account directory's `verified` reads the same.
 */
export function accountClaimed(
  account: ClaimAccount,
  credentials: readonly ClaimCredentialRow[]
): boolean {
  return isOperatorVerified(account) || addressesProved(credentials);
}

/**
 * Whether the account is unclaimed (#641; ADR-017 Decision 8): its password
 * created it (the password credential is its primary one), it is not
 * verified ({@link accountClaimed}), and no address of it ever was proved
 * ({@link claimedBefore}). The first proof of its address's mailbox
 * ends it; until then its account page is closed to it and no factor binds
 * to it. An account an admin made, a wallet, a passkey or an upstream
 * provider created is never unclaimed, as `users_end_unclaimed` (migration
 * 0104) reads it; one an admin made with an unproved address is unverified,
 * and binds no factor either.
 */
export function accountUnclaimed(
  account: ClaimAccount,
  credentials: readonly ClaimCredentialRow[]
): boolean {
  return (
    credentials.some(
      (row) =>
        row.providerType === PASSWORD_PROVIDER_TYPE && row.isPrimary === true
    ) &&
    !claimedBefore(account) &&
    !accountClaimed(account, credentials)
  );
}
