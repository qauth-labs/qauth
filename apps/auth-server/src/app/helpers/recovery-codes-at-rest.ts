import { RECOVERY_CODES_CONTEXT_PREFIX } from '@qauth-labs/fastify-plugin-signer';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

/**
 * A NEW RECOVERY-CODE SET'S CODES AT REST (#1869; ADR-017 Decision 8): the
 * codes of a `recovery_codes` step wait in the interaction record until one
 * read shows them (#650). While they wait they are one ciphertext of the
 * signer's `data_at_rest` key of the realm, under the context
 * `recovery-codes:<realm id>:<user id>` ({@link recoveryCodesContext}), so a
 * copy of Redis holds no code, and a ciphertext opens only for the account it
 * was made for.
 *
 * Both calls are the `web` role's, which serves the Interaction API. No other
 * role but `local` may open the codes (`SIGNER_POLICY`).
 */

/** The account a set belongs to. */
export interface RecoveryCodesOwner {
  readonly realmId: string;
  readonly userId: string;
}

/** The signer caller the codes are sealed and opened as. */
const RECOVERY_CODES_SIGNER_CALLER = 'web' as const;

const codesSchema = z.array(z.string().min(1)).min(1).readonly();

/** The `data_at_rest` context of the codes of an account's new set. */
export function recoveryCodesContext(owner: RecoveryCodesOwner): string {
  return `${RECOVERY_CODES_CONTEXT_PREFIX}${owner.realmId}:${owner.userId}`;
}

/**
 * Seal the codes of a new set for the interaction record.
 *
 * @throws when `codes` is not a list of codes, and the signer's errors: no
 *   `data_at_rest` key, or a signer that cannot be reached
 */
export async function sealRecoveryCodes(
  signer: Pick<FastifyInstance['signer'], 'encrypt'>,
  owner: RecoveryCodesOwner,
  codes: unknown
): Promise<string> {
  const parsed = codesSchema.safeParse(codes);
  if (!parsed.success) throw new Error('a recovery-code set with no codes');
  const plaintext = Buffer.from(JSON.stringify(parsed.data), 'utf8');
  try {
    return await signer.encrypt(RECOVERY_CODES_SIGNER_CALLER, {
      realmId: owner.realmId,
      plaintext,
      context: recoveryCodesContext(owner),
    });
  } finally {
    plaintext.fill(0);
  }
}

/**
 * Open what {@link sealRecoveryCodes} sealed, for the read that shows it.
 *
 * @throws the signer's errors, such as for another account's ciphertext
 */
export async function openRecoveryCodes(
  signer: Pick<FastifyInstance['signer'], 'decrypt'>,
  owner: RecoveryCodesOwner,
  sealed: string
): Promise<readonly string[]> {
  const plaintext = await signer.decrypt(RECOVERY_CODES_SIGNER_CALLER, {
    realmId: owner.realmId,
    ciphertext: sealed,
    context: recoveryCodesContext(owner),
  });
  try {
    return codesSchema.parse(JSON.parse(plaintext.toString('utf8')));
  } finally {
    plaintext.fill(0);
  }
}
