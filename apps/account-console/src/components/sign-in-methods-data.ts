/**
 * WHAT THE SIGN-IN AND SECURITY SECTION SHOWS AND SENDS (#685, ACC-04), for
 * the page and the console's server alike: the sign-in methods as the page
 * reads them from the account API's answer, the states the checks' build
 * shows, and the password change's input. No server code: the page's own
 * bundle imports it.
 */

/** The sign-in methods, as the page shows them: what the account API answered, read. */
export interface SignInMethods {
  readonly password: {
    /** Whether the account has a password: a passkey-only account has none. */
    readonly set: boolean;
    /** When it was last set, as RFC 3339; `null` when the realm does not know. */
    readonly changedAt: string | null;
    /** The length a new password must have, in characters: the realm's policy. */
    readonly minLength: number;
    readonly maxLength: number;
  };
  readonly passkeys: {
    readonly count: number;
    /** Whether the realm offers passkeys: a person can add one there. */
    readonly available: boolean;
  };
  readonly totp: { readonly enabled: boolean };
  readonly recoveryCodes: { readonly remaining: number };
}

/** The most characters any password has: the account API's bound. */
export const PASSWORD_MAX_CHARACTERS = 256;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isCount = (value: unknown, max: number): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= max;

/** An RFC 3339 date-time, at most 64 characters, that `Date` reads. */
const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= 64 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value) &&
  !Number.isNaN(Date.parse(value));

/**
 * The sign-in methods in `value`, the account API's answer, or `undefined`
 * when it is not what the contract states: the page shows nothing it cannot
 * read. Only the members the page shows are kept.
 */
export function signInMethodsOf(value: unknown): SignInMethods | undefined {
  if (!isRecord(value)) return undefined;
  const { password, passkeys, totp, recoveryCodes } = value;
  if (!isRecord(password) || !isRecord(passkeys) || !isRecord(totp) || !isRecord(recoveryCodes)) {
    return undefined;
  }
  const { set, changedAt, minLength, maxLength } = password;
  if (typeof set !== 'boolean' || (changedAt !== null && !isDateTime(changedAt))) return undefined;
  if (!isCount(minLength, PASSWORD_MAX_CHARACTERS) || minLength < 1) return undefined;
  if (!isCount(maxLength, PASSWORD_MAX_CHARACTERS) || maxLength < minLength) return undefined;
  if (!isCount(passkeys['count'], 100) || typeof passkeys['available'] !== 'boolean') {
    return undefined;
  }
  if (typeof totp['enabled'] !== 'boolean' || !isCount(recoveryCodes['remaining'], 10)) {
    return undefined;
  }
  return {
    password: { set, changedAt, minLength, maxLength },
    passkeys: { count: passkeys['count'], available: passkeys['available'] },
    totp: { enabled: totp['enabled'] },
    recoveryCodes: { remaining: recoveryCodes['remaining'] },
  };
}

/**
 * The account states the checks' build shows by `?state=` on `/security`
 * (`components/section-route.tsx`, `STATE_PREVIEW`), so the browser checks
 * see each of the four the page handles: the fake realm's person is the
 * first, password-only. Every other build drops them with the code that
 * reads them.
 */
export const ACCOUNT_PREVIEWS = {
  'with-passkey': {
    password: { set: true, changedAt: '2026-08-14T17:02:45Z', minLength: 15, maxLength: 256 },
    passkeys: { count: 2, available: true },
    totp: { enabled: false },
    recoveryCodes: { remaining: 10 },
  },
  'with-totp': {
    password: { set: true, changedAt: null, minLength: 15, maxLength: 256 },
    passkeys: { count: 0, available: false },
    totp: { enabled: true },
    recoveryCodes: { remaining: 7 },
  },
  'passkey-only': {
    password: { set: false, changedAt: null, minLength: 15, maxLength: 256 },
    passkeys: { count: 1, available: true },
    totp: { enabled: false },
    recoveryCodes: { remaining: 10 },
  },
} as const satisfies Record<string, SignInMethods>;

export type AccountPreview = keyof typeof ACCOUNT_PREVIEWS;

/** The action's name: the account API's operation. */
export const PASSWORD_CHANGE_ACTION = 'password.change';

/** A password the account API takes in a request: 1 to 256 characters. */
const isPassword = (value: unknown): value is string =>
  typeof value === 'string' && value.length >= 1 && value.length <= PASSWORD_MAX_CHARACTERS;

/** The page's input of a password change, checked: two passwords and nothing else. */
export function passwordChangeInputOf(
  value: unknown
): { readonly currentPassword: string; readonly newPassword: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 2) return undefined;
  const { currentPassword, newPassword } = value;
  return isPassword(currentPassword) && isPassword(newPassword)
    ? { currentPassword, newPassword }
    : undefined;
}
