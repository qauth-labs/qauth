import {
  MAX_FAILED_LOGIN_ATTEMPTS,
  MAX_FAILED_LOGIN_LOCKOUT_SECONDS,
  MAX_FAILED_LOGIN_WINDOW_SECONDS,
  MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
  MIN_FAILED_LOGIN_WINDOW_SECONDS,
} from '@qauth-labs/server-config';
import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

const link = groupDocsLink('bruteForce');

/**
 * Failed sign-in throttling (`bruteForce`, #514; read from the realm row by
 * #528).
 *
 * NOTHING READS IT SINCE #711: the lockout ran on the legacy password routes
 * alone, which are removed. Every sign-in counts its failures on the engine's
 * per-account ladder, whose numbers are fixed (ADR-017 Decision 7). The group
 * stays in the schema, with its checks and its security classes, because
 * ADR-020 §3 gives a realm its own brute-force thresholds: the ladder has yet
 * to read them.
 *
 * Each loosening is "loosening the brute-force policy" (ADR-019 Decision 7,
 * `credential-path`): switching it off, allowing more attempts, counting them
 * over a shorter window or locking out for less time.
 *
 * A floor keeps the thresholds safe (ADR-020 §3, schema version 1-rc.4,
 * #696): at most 100 attempts (NIST SP 800-63B-4 §3.2.2's bound, where the
 * sign-in engine's ladder disables a password), and a window and a lockout
 * of at least a minute each. A realm that stored a looser value under 1-rc.3
 * reads the floor, which is stricter (`upgrades.ts`). Under the thresholds the
 * engine's ladder runs whatever they say: an increasing delay from the fifth
 * failure, and no permanent lockout (ADR-017 Decision 7).
 *
 * The window and the lockout are at most a day (schema version 1-rc.1,
 * #517): anyone who knows an identifier can start its lockout, so a longer
 * one would let them keep the account out for as long as it lasts. A realm
 * that stored a longer one under 1-rc.0 reads it as a day (`upgrades.ts`).
 */
export const BRUTE_FORCE_POLICY_GROUP = {
  enabled: policyField(z.boolean(), {
    seedEnv: 'FAILED_LOGIN_TRACKING_ENABLED',
    default: true,
    direction: 'true-is-stricter',
    securityWhen: 'loosening',
    effects: ['credential-path'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Has no effect now, because the lockout it switched ran on the removed password routes alone; every sign-in counts failures on the per-account failure ladder, whatever this says.',
      link,
    },
  }),
  maxAttempts: policyField(z.number().int().min(1).max(MAX_FAILED_LOGIN_ATTEMPTS), {
    seedEnv: 'FAILED_LOGIN_MAX_ATTEMPTS',
    default: 5,
    direction: 'lower-is-stricter',
    securityWhen: 'loosening',
    effects: ['credential-path'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Has no effect now, as `bruteForce.enabled` says: how many failed sign-ins within the window locked an identifier out, at most 100 (the floor).',
      link,
    },
  }),
  windowSeconds: policyField(
    z.number().int().min(MIN_FAILED_LOGIN_WINDOW_SECONDS).max(MAX_FAILED_LOGIN_WINDOW_SECONDS),
    {
      seedEnv: 'FAILED_LOGIN_WINDOW',
      default: 900,
      direction: 'higher-is-stricter',
      securityWhen: 'loosening',
      effects: ['credential-path'],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'Has no effect now, as `bruteForce.enabled` says: the window, in seconds, over which failed sign-ins were counted, from 60 (the floor) to 86400 (a day).',
        link,
      },
    }
  ),
  lockoutSeconds: policyField(
    z.number().int().min(MIN_FAILED_LOGIN_LOCKOUT_SECONDS).max(MAX_FAILED_LOGIN_LOCKOUT_SECONDS),
    {
      seedEnv: 'FAILED_LOGIN_LOCKOUT_DURATION',
      default: 900,
      direction: 'higher-is-stricter',
      securityWhen: 'loosening',
      effects: ['credential-path'],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'Has no effect now, as `bruteForce.enabled` says: how long, in seconds, a locked-out identifier was refused, from 60 (the floor) to 86400 (a day).',
        link,
      },
    }
  ),
} as const;
