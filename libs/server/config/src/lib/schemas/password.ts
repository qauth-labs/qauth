import {
  BREACH_LIST_SOURCES,
  breachRangeUrlProblem,
  DEFAULT_PASSWORD_MIN_LENGTH,
  PASSWORD_MIN_LENGTH_CEILING,
  PASSWORD_MIN_LENGTH_FLOOR,
  PASSWORD_SINGLE_FACTOR_MIN_LENGTH,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

/** Blank is read as unset, since Docker Compose passes an absent variable as `''`. */
function blankAsUnset(value: unknown): unknown {
  return typeof value === 'string' && value.trim() === '' ? undefined : value;
}

/** The memory cost of a password hash when `PASSWORD_MEMORY_COST` is unset, in KiB. */
const DEFAULT_PASSWORD_MEMORY_COST = 65536;

/** The passes of a password hash when `PASSWORD_TIME_COST` is unset. */
const DEFAULT_PASSWORD_TIME_COST = 3;

/**
 * The least memory (KiB) and passes the OWASP Password Storage Cheat Sheet
 * gives for Argon2id: five pairs of about the same strength, so a cost is
 * enough once it reaches one of them in both numbers.
 * https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id
 */
export const ARGON2ID_MINIMUM_COSTS: ReadonlyArray<{
  readonly memoryCost: number;
  readonly timeCost: number;
}> = Object.freeze([
  { memoryCost: 47104, timeCost: 1 },
  { memoryCost: 19456, timeCost: 2 },
  { memoryCost: 12288, timeCost: 3 },
  { memoryCost: 9216, timeCost: 4 },
  { memoryCost: 7168, timeCost: 5 },
]);

/**
 * Password configuration schema
 * Password validation and hashing settings
 */
export const passwordEnvSchema = z.object({
  /**
   * Minimum password strength score (0-4)
   * 0: Very weak, 1: Weak, 2: Fair, 3: Good, 4: Strong
   *
   * The seed of a new realm's `password.minScore` (#528): registration checks
   * a password against the realm's own score, read from the realm row.
   *
   * Blank is unset, so the default. `z.coerce.number()` alone reads `''` as
   * `0`, the weakest score, and it seeds a new realm's `password.minScore`
   * (#514), which reads blank as unset.
   */
  PASSWORD_MIN_SCORE: z.preprocess(
    blankAsUnset,
    z.coerce.number().int().min(0).max(4).default(2)
  ),

  /**
   * The fewest characters (Unicode code points, after NFC normalisation) a new
   * password may have (#634, ADR-017 Decision 8): the seed of a new realm's
   * `password.minLength`. Default 15, the NIST SP 800-63B-4 §3.1.1.2 minimum
   * for a password that may be the only factor. An operator may lower it to
   * 8, never below: a lower value fails the boot, and one below 15 boots with
   * a warning ({@link passwordPolicyWarnings}). At most 64.
   *
   * Blank is unset, so the default, as for `PASSWORD_MIN_SCORE`.
   */
  PASSWORD_MIN_LENGTH: z.preprocess(
    blankAsUnset,
    z.coerce
      .number()
      .int()
      .min(PASSWORD_MIN_LENGTH_FLOOR)
      .max(PASSWORD_MIN_LENGTH_CEILING)
      .default(DEFAULT_PASSWORD_MIN_LENGTH)
  ),

  /**
   * Where a new realm checks new and presented passwords against a breach
   * list (#635, ADR-017 Decision 8): the seed of a new realm's
   * `password.breachListSource`. `off` (the default), `local` (the list at
   * `BREACHED_PASSWORD_LIST_PATH`) or `k_anonymity` (the range lookup at
   * `BREACHED_PASSWORD_RANGE_URL`). Blank is unset, so the default.
   */
  PASSWORD_BREACH_LIST_SOURCE: z.preprocess(
    blankAsUnset,
    z.enum(BREACH_LIST_SOURCES).default('off')
  ),

  /**
   * The operator's local breach list (#635): one SHA-1 of a breached password
   * per line, 40 hex characters, optionally followed by `:<count>`, at most
   * 5,000,000 distinct digests (a longer list does not load). The server
   * loads it at boot, and again without a restart within 30 seconds of the
   * file changing; a load that fails keeps the list in use. Unset or blank: no local list, and a
   * realm whose source is `local` gets a failed check, which never blocks a
   * sign-in.
   */
  BREACHED_PASSWORD_LIST_PATH: z.preprocess(
    blankAsUnset,
    z.string().optional()
  ),

  /**
   * The URL of the k-anonymity range lookup (#635), such as
   * `https://api.pwnedpasswords.com/range/`: the first five hex characters of
   * a password's SHA-1 are appended to its path, and nothing else of the
   * password leaves the server. Reached through the egress client as an
   * operator destination. An absolute `https` URL with no user name or
   * password, query or fragment, whose path ends with `/`; any other value
   * fails the boot. Read as the
   * URL parser writes it, so `https://host` is `https://host/` and the prefix
   * always lands in the path. Unset or blank: no lookup, and a realm whose
   * source is `k_anonymity` gets a failed check, which never blocks a sign-in.
   */
  BREACHED_PASSWORD_RANGE_URL: z.preprocess(
    blankAsUnset,
    z
      .string()
      .superRefine((value, ctx) => {
        const problem = breachRangeUrlProblem(value);
        if (problem !== undefined) {
          ctx.addIssue({
            code: 'custom',
            message: `BREACHED_PASSWORD_RANGE_URL ${problem}`,
          });
        }
      })
      .transform((value) => new URL(value).href)
      .optional()
  ),

  /**
   * Argon2 memory cost in KB (default: 64MB). With `PASSWORD_TIME_COST` below
   * every pair of {@link ARGON2ID_MINIMUM_COSTS}, the server boots with a
   * warning ({@link passwordCostWarnings}).
   */
  PASSWORD_MEMORY_COST: z.coerce
    .number()
    .int()
    .min(1)
    .default(DEFAULT_PASSWORD_MEMORY_COST),

  /**
   * Argon2 time cost / iterations, held to the same pairs
   */
  PASSWORD_TIME_COST: z.coerce
    .number()
    .int()
    .min(1)
    .default(DEFAULT_PASSWORD_TIME_COST),

  /**
   * Argon2 parallelism / threads
   */
  PASSWORD_PARALLELISM: z.coerce.number().int().min(1).default(4),

  /**
   * How many client-secret checks may wait for a free Argon2 slot before a
   * further one is refused with 503 and `Retry-After` instead of joining the
   * queue (#751). `0` refuses one whenever every slot is busy.
   */
  PASSWORD_HASH_QUEUE_LIMIT: z.coerce.number().int().min(0).default(32),

  /**
   * The same for the password checks of sign-ins, which wait in a queue of
   * their own. At least 1: with none, two people could not sign in at once
   * on a busy server. Blank is unset, so the default.
   */
  PASSWORD_SIGN_IN_QUEUE_LIMIT: z.preprocess(
    blankAsUnset,
    z.coerce.number().int().min(1).default(64)
  ),
});

/**
 * Password environment configuration type
 */
export type PasswordEnv = z.infer<typeof passwordEnvSchema>;

/** A warning the boot logs about the password settings, naming its variable. */
export interface PasswordPolicyWarning {
  readonly variable: string;
  readonly message: string;
}

/**
 * What the boot warns about in the password settings (#634): a
 * `PASSWORD_MIN_LENGTH` below 15, which NIST SP 800-63B-4 §3.1.1.2 allows only
 * for a password used within multi-factor authentication, while QAuth lets a
 * password be the only factor. The key seeds new realms' `password.minLength`,
 * so the warning says that too. Takes the parsed environment and names no key
 * of it at the caller, like the other seed readers.
 */
export function passwordPolicyWarnings(
  env: Pick<PasswordEnv, 'PASSWORD_MIN_LENGTH'>
): PasswordPolicyWarning[] {
  const minLength = env.PASSWORD_MIN_LENGTH;
  if (minLength >= PASSWORD_SINGLE_FACTOR_MIN_LENGTH) return [];
  return [
    {
      variable: 'PASSWORD_MIN_LENGTH',
      message: `PASSWORD_MIN_LENGTH is ${minLength}, below ${PASSWORD_SINGLE_FACTOR_MIN_LENGTH}: a new realm gets this minimum password length (password.minLength), which NIST SP 800-63B-4 allows only for a password used within multi-factor authentication, and a password can still be the only factor of a sign-in; this is a recorded deviation`,
    },
  ];
}

/**
 * What the boot warns about in the cost of a password hash (#1864): a memory
 * and a time cost that reach none of {@link ARGON2ID_MINIMUM_COSTS}. The
 * server starts all the same, since a deployment may run with such a cost
 * today. Takes the parsed environment, as {@link passwordPolicyWarnings} does.
 */
export function passwordCostWarnings(
  env: Pick<PasswordEnv, 'PASSWORD_MEMORY_COST' | 'PASSWORD_TIME_COST'>
): PasswordPolicyWarning[] {
  const { PASSWORD_MEMORY_COST: memory, PASSWORD_TIME_COST: time } = env;
  if (
    ARGON2ID_MINIMUM_COSTS.some(
      ({ memoryCost, timeCost }) => memory >= memoryCost && time >= timeCost
    )
  ) {
    return [];
  }
  const pairs = ARGON2ID_MINIMUM_COSTS.map(
    ({ memoryCost, timeCost }) => `${memoryCost} and ${timeCost}`
  ).join(', ');
  return [
    {
      variable: 'PASSWORD_MEMORY_COST',
      message: `PASSWORD_MEMORY_COST is ${memory} and PASSWORD_TIME_COST is ${time}, below OWASP's minimum for Argon2id: the passwords are cheap to guess once somebody copies their hashes. Raise them to at least one of these pairs of memory (KiB) and passes: ${pairs}; or remove both keys to take the default, ${DEFAULT_PASSWORD_MEMORY_COST} and ${DEFAULT_PASSWORD_TIME_COST}`,
    },
  ];
}
