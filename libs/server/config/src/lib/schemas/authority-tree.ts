import { z } from 'zod';

/**
 * The Authority Tree's settings: its switch (ADR-014 "Decision", ADR-018 §9,
 * issue #1660) and how long its ledger is kept (ADR-014 §2, #1672).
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

  /**
   * How long, in days, a row of the agent token ledger is kept once its token
   * has expired (ADR-014 §2, #1672). The purge runs whatever
   * `AUTHORITY_TREE_ENABLED` says, so the rows written while it was on still
   * go. Default 90. At least a day and at most ten years.
   */
  AGENT_LEDGER_RETENTION_DAYS: z.coerce
    .number()
    .int()
    .min(1)
    .max(3650)
    .default(90),
});

export type AuthorityTreeEnv = z.infer<typeof authorityTreeEnvSchema>;
