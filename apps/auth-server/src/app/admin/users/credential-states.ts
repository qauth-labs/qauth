import {
  PASSWORD_PROVIDER_TYPE,
  primaryIdentityKindOf,
} from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';

/**
 * WHAT AN APPROVER IS SHOWN OF AN ACCOUNT'S CREDENTIALS (#1052, #681): the
 * proof each holds, and its identifier, masked where the approval outlives
 * the account. `users.verify` and `users.delete` (`./operations.ts`) and the
 * administration of admins (#1320) read them. The module defines no schema
 * and imports no representation, so whoever imports it does not decide where
 * the account's schemas stand in the OpenAPI document.
 */

/** The repositories the state reads, with the transaction they read in. */
export type StateServer = Pick<FastifyInstance, 'repositories'>;
export type Transaction = Parameters<
  FastifyInstance['repositories']['users']['findById']
>[2];

/**
 * What one credential of the account proves, by Decision 8's table:
 *
 * - `proved`: its kind's proof holds (a confirmed address, a passkey
 *   registered with user verification, a wallet presentation QAuth verified);
 * - `not_proved`: it does not;
 * - `provider`: an upstream identity the account counts as verified by (its
 *   `verified`: the provider vouched as it was created, or QAuth confirmed
 *   its address since), which counts while the realm's provider is marked to
 *   vouch for its accounts (ADR-020 §3); one whose `verified` does not hold
 *   is `not_proved`, as the sign-in reads it;
 * - `none`: a type with no proof of identity, such as TOTP.
 */
export type CredentialProof = 'proved' | 'not_proved' | 'provider' | 'none';

/** One credential of the account, as the approver is shown it. */
export interface AccountCredentialState {
  readonly id: string;
  /** Its `provider_type`. */
  readonly type: string;
  /** Whether it is the account's primary identity: the credential that created it. */
  readonly primary: boolean;
  /** Whether it is disabled. */
  readonly disabled: boolean;
  readonly proof: CredentialProof;
  /** The address a password credential answers to; `null` for any other type. */
  readonly identifier: string | null;
}

/** A credential, as `user_credential_proofs` returns it: nothing secret. */
type CredentialRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['userCredentials']['findProofsByUserId']
  >
>[number];

/**
 * What one credential proves, by its kind's row of Decision 8's table
 * (`decideVerifiedOwner` of federation), read off the keys of its data that
 * say so: a confirmed address, a passkey registered with user verification,
 * a wallet binding (made only after a presentation QAuth verified), an
 * upstream identity's own `verified`, so the approval binds it too. The
 * admin role reads no more of the data (migration 0070), so a row whose data
 * is malformed otherwise is shown by these keys alone; what the account's
 * standing is decided by is the full rule, wherever it is checked.
 */
function proofOf(credential: CredentialRow): CredentialProof {
  const kind = primaryIdentityKindOf({
    providerType: credential.providerType,
    credentialData: credential.proofData,
  });
  switch (kind) {
    case 'password':
      return credential.proofData.email_verified === true
        ? 'proved'
        : 'not_proved';
    case 'passkey':
      return credential.proofData.user_verified !== false
        ? 'proved'
        : 'not_proved';
    case 'wallet':
      return 'proved';
    case 'upstream':
      return credential.proofData.verified === true ? 'provider' : 'not_proved';
    case 'other':
      return 'none';
  }
}

/** One credential of the account, with the proof it holds. */
export function credentialStateOf(
  credential: CredentialRow
): AccountCredentialState {
  return {
    id: credential.id,
    type: credential.providerType,
    primary: credential.isPrimary,
    disabled: credential.disabledAt !== null,
    proof: proofOf(credential),
    identifier:
      credential.providerType === PASSWORD_PROVIDER_TYPE
        ? credential.identifier
        : null,
  };
}

/** What a masked identifier shows in place of what it hides, whatever its length. */
const MASK = '***';

/**
 * An identifier, masked for an approval that outlives the account (#681):
 * its first code point, the mask and, for an identifier of five code points
 * or more, its last one. The same for every kind of identifier, an address,
 * a username or a number alike, and its length is not told.
 */
export function maskIdentifier(identifier: string): string {
  const points = Array.from(identifier);
  if (points.length === 0) return MASK;
  const first = points[0];
  return points.length < 5
    ? `${first}${MASK}`
    : `${first}${MASK}${points[points.length - 1]}`;
}

/**
 * One credential of an account `users.delete` deletes, as its approver is
 * shown it: its identifier masked.
 */
export interface DeletableCredentialState extends Omit<
  AccountCredentialState,
  'identifier'
> {
  /**
   * The identifier the credential answers to, masked (`maskIdentifier`);
   * `null` for a credential whose identifier the admin role does not read.
   */
  readonly maskedIdentifier: string | null;
}

function deletableCredentialOf(
  credential: AccountCredentialState
): DeletableCredentialState {
  const { identifier, ...rest } = credential;
  return {
    ...rest,
    maskedIdentifier: identifier === null ? null : maskIdentifier(identifier),
  };
}

/**
 * The realm's credentials of the account, by id, each with the proof it holds
 * and its identifier masked: never a whole identifier. `users.delete` and
 * the administration of admins (#1320) show an approver these.
 */
export async function readMaskedCredentials(
  server: StateServer,
  realmId: string,
  userId: string,
  tx?: Transaction
): Promise<DeletableCredentialState[]> {
  const rows = await server.repositories.userCredentials.findProofsByUserId(
    realmId,
    userId,
    tx
  );
  return rows
    .map((row) => deletableCredentialOf(credentialStateOf(row)))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}
