import {
  isDateTime,
  type RecoveryCodeSet,
  recoveryCodeSetOf,
} from './recovery-codes-data';

/**
 * WHAT THE AUTHENTICATOR APP PAGE SHOWS AND SENDS (#687, ACC-07; ADR-020 §3,
 * ADR-017 Decision 8), for the page and the console's server alike: whether
 * the account has an app, a set-up as the console's server answers it once,
 * the inputs and answers of the page's three actions, and the states the
 * checks' build shows. No server code: the page's own bundle imports it.
 *
 * A set-up's secret, its QR code and the first recovery codes are the answer
 * of one request, kept by nothing: not by the console's server, not in the
 * page's address, its HTML or any cache. The page forgets them once the app
 * is added, or the set-up is cancelled.
 */

/** The authenticator app page's data. */
export interface ConsoleAuthenticatorApp {
  /** Whether the account has an authenticator app. */
  readonly enabled: boolean;
}

/** How many digits an authenticator app's code has: ADR-020 §3 fixes six. */
export const TOTP_DIGITS = 6;

/** A set-up's secret, as the account contract states it: 32 base32 characters, 160 bits. */
export const TOTP_SECRET = /^[A-Z2-7]{32}$/;

/** The QR code's path, as `server/qr-code.ts` draws it: square runs of dark modules alone. */
const QR_PATH = /^(?:M\d{1,3},\d{1,3}h\d{1,3}v1h-\d{1,3}z)+$/;

/** The longest path the page draws: a version-40 symbol is far past any `otpauth://` URI. */
const QR_PATH_MAX_LENGTH = 64 * 1024;

/** A symbol's side in modules, the quiet zone of four on each side included: version 1 to 40. */
const QR_MIN_SIZE = 21 + 8;
const QR_MAX_SIZE = 177 + 8;

/** The page's path: the one page that shows a set-up's key. */
export const AUTHENTICATOR_APP_PATH = '/security/authenticator-app';

/** The action that starts a set-up: the account API's `account.totp.enrollment.create`. */
export const TOTP_ENROL_ACTION = 'totp.enrol';

/** The action that binds it with a first code: `account.totp.enrollment.confirm`. */
export const TOTP_CONFIRM_ACTION = 'totp.confirm';

/** The action that removes the account's app: `account.totp.delete`. */
export const TOTP_REMOVE_ACTION = 'totp.remove';

/** A QR code as the page draws it: its side in modules and the path of its dark modules. */
export interface TotpQrCode {
  readonly size: number;
  readonly path: string;
}

/**
 * A set-up, as the console's server answers its start: the secret, which the
 * person types into an app that cannot scan; the `otpauth://` URI drawn as a
 * QR code, when it fits one; and when the set-up lapses unconfirmed. The URI
 * itself never reaches the page: no link or address carries the secret.
 */
export interface TotpSetUp {
  readonly secret: string;
  readonly qr?: TotpQrCode;
  /** When the account API drops it unconfirmed, as RFC 3339: ten minutes after its start. */
  readonly expiresAt: string;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The authenticator app page's data from the account API's sign-in methods, or `undefined`. */
export function authenticatorAppOf(
  methods: unknown
): ConsoleAuthenticatorApp | undefined {
  const totp = isRecord(methods) ? methods['totp'] : undefined;
  return isRecord(totp) && typeof totp['enabled'] === 'boolean'
    ? { enabled: totp['enabled'] }
    : undefined;
}

/** A QR code the console's server drew, or `undefined` when it is not one. */
function qrCodeOf(value: unknown): TotpQrCode | undefined {
  if (!isRecord(value)) return undefined;
  const { size, path } = value;
  return typeof size === 'number' &&
    Number.isInteger(size) &&
    size >= QR_MIN_SIZE &&
    size <= QR_MAX_SIZE &&
    typeof path === 'string' &&
    path.length <= QR_PATH_MAX_LENGTH &&
    QR_PATH.test(path)
    ? { size, path }
    : undefined;
}

/** The start's answer, or `undefined` when it is not a set-up. */
export function totpSetUpOf(value: unknown): TotpSetUp | undefined {
  if (!isRecord(value)) return undefined;
  const { secret, expiresAt } = value;
  if (
    typeof secret !== 'string' ||
    !TOTP_SECRET.test(secret) ||
    !isDateTime(expiresAt)
  ) {
    return undefined;
  }
  if (value['qr'] === undefined) return { secret, expiresAt };
  const qr = qrCodeOf(value['qr']);
  return qr === undefined ? undefined : { secret, qr, expiresAt };
}

/**
 * The code the person typed, as the account API takes it: its spaces taken
 * out (an app may show "123 456"), then six digits, or `undefined`.
 */
export function totpCodeOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const code = value.replace(/\s/g, '');
  return new RegExp(`^\\d{${TOTP_DIGITS}}$`).test(code) ? code : undefined;
}

/** The page's input of a confirmation, checked: the first code and nothing else. */
export function totpConfirmInputOf(
  value: unknown
): { readonly code: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { code } = value;
  return typeof code === 'string' &&
    new RegExp(`^\\d{${TOTP_DIGITS}}$`).test(code)
    ? { code }
    : undefined;
}

/**
 * What the confirmation answers: when the app was added, and the account's
 * first recovery codes when it was its first factor beyond its password,
 * shown once.
 */
export interface TotpConfirmed {
  readonly enabledAt: string;
  readonly recoveryCodes?: RecoveryCodeSet;
}

/** The confirmation's answer, or `undefined` when it is not one. */
export function totpConfirmedOf(value: unknown): TotpConfirmed | undefined {
  if (!isRecord(value) || !isDateTime(value['enabledAt'])) return undefined;
  const { enabledAt } = value;
  if (value['recoveryCodes'] === undefined) return { enabledAt };
  const recoveryCodes = recoveryCodeSetOf(value['recoveryCodes']);
  return recoveryCodes === undefined ? undefined : { enabledAt, recoveryCodes };
}

/**
 * The accounts the checks' build shows by `?state=` on
 * `/security/authenticator-app` (`components/section-route.tsx`,
 * `STATE_PREVIEW`): one with an app. The fake realm's person has none.
 */
export const AUTHENTICATOR_APP_PREVIEWS = {
  on: { enabled: true },
} as const satisfies Record<string, ConsoleAuthenticatorApp>;

export type AuthenticatorAppPreview = keyof typeof AUTHENTICATOR_APP_PREVIEWS;

/**
 * The secret of the set-up the checks' build shows: no account holds it, and
 * every other build drops it with the code that reads it.
 */
export const PREVIEW_TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
