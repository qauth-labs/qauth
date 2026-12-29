import {
  MAX_FAILED_LOGIN_ATTEMPTS,
  MAX_FAILED_LOGIN_LOCKOUT_SECONDS,
  MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
} from '@qauth-labs/server-config';
import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

const link = groupDocsLink('bruteForce');

/**
 * What a realm sets of its password failure ladder (`bruteForce`, #514,
 * #1603; ADR-017 Decision 7, ADR-020 §3): `maxAttempts` is the ladder's free
 * failures and `lockoutSeconds` its longest wait. The sign-in engine reads
 * both for every password it checks. The first wait, the disable at 100 and
 * the ladder itself are no realm's to change, and the counters of mailed,
 * authenticator app and recovery codes do not follow these.
 *
 * The floor is the ladder's own numbers (schema version 1-rc.7): a realm may
 * be stricter, never looser. A realm that stored a looser value reads the
 * floor, which is stricter (`upgrades.ts`). The longest wait is at most a day
 * (1-rc.1, #517): anyone who knows an identifier can start it, so a longer
 * one would let them keep the account out for as long as it lasts.
 *
 * Each loosening is "loosening the brute-force policy" (ADR-019 Decision 7,
 * `credential-path`): allowing more attempts, or a shorter longest wait.
 */
export const BRUTE_FORCE_POLICY_GROUP = {
  maxAttempts: policyField(
    z.number().int().min(1).max(MAX_FAILED_LOGIN_ATTEMPTS),
    {
      seedEnv: 'FAILED_LOGIN_MAX_ATTEMPTS',
      default: 5,
      direction: 'lower-is-stricter',
      securityWhen: 'loosening',
      effects: ['credential-path'],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'How many wrong passwords in a row an address has before each further attempt waits, from 1 to 5 (the floor), whether or not an account has the address.',
        link,
      },
    }
  ),
  lockoutSeconds: policyField(
    z
      .number()
      .int()
      .min(MIN_FAILED_LOGIN_LOCKOUT_SECONDS)
      .max(MAX_FAILED_LOGIN_LOCKOUT_SECONDS),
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
          'The longest an attempt waits after repeated wrong passwords, in seconds, from 900 (the floor) to 86400 (a day): the wait starts at 1 second and doubles with each further one, for the owner of an account too when someone else guesses at it.',
        link,
      },
    }
  ),
} as const;
