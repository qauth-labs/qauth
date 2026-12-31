import { z } from 'zod';

/**
 * The Authority Tree's switch (ADR-014 "Decision", ADR-018 §9, issue #1660).
 *
 * `AUTHORITY_TREE_ENABLED` gates everything of ADR-014: with it off, no tree
 * id is minted, no ledger row is written, no gate of the tree is evaluated,
 * and every token and token exchange is what it was before the switch
 * existed. It requires `DPOP_ENABLED` (ADR-017 "Phasing"), which the auth
 * server's schema checks, since the two keys are in two schemas. A plain
 * `z.object`, so the auth server can spread its `.shape`.
 */

/**
 * Authority Tree environment configuration schema.
 */
export const authorityTreeEnvSchema = z.object({
  /**
   * Turn the Authority Tree on (ADR-014). `'true'` / `'false'`, blank is
   * unset. Default off.
   */
  AUTHORITY_TREE_ENABLED: z
    .preprocess(
      (value) =>
        typeof value === 'string' && value.trim() === '' ? undefined : value,
      z.enum(['true', 'false']).optional()
    )
    .transform((value) => value === 'true'),
});

export type AuthorityTreeEnv = z.infer<typeof authorityTreeEnvSchema>;
