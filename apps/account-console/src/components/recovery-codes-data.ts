/**
 * WHAT THE RECOVERY CODES PAGE SHOWS AND SENDS (#687, ACC-07; ADR-020 §3,
 * ADR-017 Decision 8), for the page and the console's server alike: how many
 * codes the account has left, a new set as the account API answers it once,
 * the states the checks' build shows, and the name of the regeneration. No
 * server code: the page's own bundle imports it.
 *
 * A set's codes are the account API's answer to one request, kept by nothing:
 * not by the console's server, not in the page's address, its HTML or any
 * cache. The page shows them once and forgets them.
 */

/** How many codes a set holds: the account contract's `RecoveryCodeSet.codes`. */
export const RECOVERY_CODE_COUNT = 10;

/** One code, as the account contract states it: four groups of four base32 characters. */
export const RECOVERY_CODE = /^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/;

/** The name of the file "Download the codes" saves, as the realm's own recovery-codes page names it. */
export const RECOVERY_CODES_FILE_NAME = 'recovery-codes.txt';

/** The page's path: the one page that shows a new set, once. */
export const RECOVERY_CODES_PATH = '/security/recovery-codes';

/** The action that makes a new set: the account API's `account.recoveryCodes.regenerate`. */
export const RECOVERY_CODES_REGENERATE_ACTION = 'recoveryCodes.regenerate';

/** A set of codes, answered once: the account contract's `RecoveryCodeSet`. */
export interface RecoveryCodeSet {
  readonly codes: readonly string[];
  /** When the set was issued, as RFC 3339. */
  readonly issuedAt: string;
}

/** The recovery codes page's data: the account's codes as far as it may know them, never the codes. */
export interface ConsoleRecoveryCodes {
  /** How many unused codes are left, 0 to {@link RECOVERY_CODE_COUNT}. */
  readonly remaining: number;
  /** When the current set was issued, as RFC 3339; `null` when the account has none. */
  readonly issuedAt: string | null;
  /**
   * Whether the account has a passkey or an authenticator app: without one,
   * a recovery code replaces nothing, and the account API makes no set
   * (`conflict`). The first set comes with the first of them.
   */
  readonly secondFactor: boolean;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** An RFC 3339 date-time, at most 64 characters, that `Date` reads. */
export const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= 64 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
    value
  ) &&
  !Number.isNaN(Date.parse(value));

/**
 * Whether the account API made the answer it stamped `at` before the one it
 * stamped `last`, both RFC 3339: the newer one replaced it, whichever of the
 * two reached the page first (#1838).
 */
export const isReplaced = (at: string, last: string | undefined): boolean =>
  last !== undefined && Date.parse(at) < Date.parse(last);

/** A set of codes the account API answered, or `undefined` when it is not what the contract states. */
export function recoveryCodeSetOf(value: unknown): RecoveryCodeSet | undefined {
  if (!isRecord(value) || !Array.isArray(value['codes'])) return undefined;
  const codes = value['codes'] as unknown[];
  if (codes.length !== RECOVERY_CODE_COUNT) return undefined;
  if (
    !codes.every((code) => typeof code === 'string' && RECOVERY_CODE.test(code))
  ) {
    return undefined;
  }
  const { issuedAt } = value;
  if (!isDateTime(issuedAt)) return undefined;
  return { codes: codes as string[], issuedAt };
}

/**
 * The page's data from `status`, the account API's answer to
 * `GET /recovery-codes`, and `methods`, its answer to `GET /sign-in-methods`,
 * or `undefined` when either is not what the contract states.
 */
export function recoveryCodesOf(
  status: unknown,
  methods: unknown
): ConsoleRecoveryCodes | undefined {
  if (!isRecord(status) || !isRecord(methods)) return undefined;
  const { remaining, issuedAt } = status;
  if (
    typeof remaining !== 'number' ||
    !Number.isInteger(remaining) ||
    remaining < 0 ||
    remaining > RECOVERY_CODE_COUNT
  ) {
    return undefined;
  }
  if (issuedAt !== null && !isDateTime(issuedAt)) return undefined;
  const { passkeys, totp } = methods;
  if (!isRecord(passkeys) || typeof passkeys['count'] !== 'number')
    return undefined;
  if (!isRecord(totp) || typeof totp['enabled'] !== 'boolean') return undefined;
  return {
    remaining,
    issuedAt,
    secondFactor: passkeys['count'] > 0 || totp['enabled'],
  };
}

/** The codes as the downloaded file and the clipboard hold them: one per line. */
export function recoveryCodesText(set: RecoveryCodeSet): string {
  return `${set.codes.join('\n')}\n`;
}

/**
 * A set the checks' build shows, never a real one: no account holds it, and
 * every other build drops it with the code that reads it.
 */
export const PREVIEW_RECOVERY_CODES: RecoveryCodeSet = {
  codes: [
    'ABCD-EFGH-JKLM-NPQR',
    'STUV-WXYZ-2345-6723',
    'QRST-UVWX-YZ23-4567',
    'MNPQ-RSTU-VWXY-Z234',
    'EFGH-JKLM-NPQR-STUV',
    'WXYZ-2345-67AB-CDEF',
    'GHJK-LMNP-QRST-UVWX',
    'YZ23-4567-ABCD-EFGH',
    'JKLM-NPQR-STUV-WXYZ',
    '2345-67AB-CDEF-GHJK',
  ],
  issuedAt: '2026-12-21T09:30:00Z',
};

/**
 * The accounts the checks' build shows by `?state=` on `/security/recovery-codes`
 * (`components/section-route.tsx`, `STATE_PREVIEW`): a full set, a set with
 * two codes left, and a set used up. The fake realm's person has no second
 * factor, so no set.
 */
export const RECOVERY_CODES_PREVIEWS = {
  'with-codes': {
    remaining: 10,
    issuedAt: '2026-11-18T16:45:12Z',
    secondFactor: true,
  },
  'few-left': {
    remaining: 2,
    issuedAt: '2026-10-02T09:30:00Z',
    secondFactor: true,
  },
  'used-up': {
    remaining: 0,
    issuedAt: '2026-10-02T09:30:00Z',
    secondFactor: true,
  },
} as const satisfies Record<string, ConsoleRecoveryCodes>;

export type RecoveryCodesPreview = keyof typeof RECOVERY_CODES_PREVIEWS;
