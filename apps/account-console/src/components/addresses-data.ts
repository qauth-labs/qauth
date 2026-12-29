import { isDateTime } from './recovery-codes-data';

/**
 * WHAT THE PROFILE'S EMAIL ADDRESS AND THE ADDRESS PAGE SHOW AND SEND (#690;
 * ADR-020 §3, ADR-017 Decision 5, ADR-002), for the pages and the console's
 * server alike: the account's addresses as the account API answers them
 * (`account.addresses.get`), the inputs and answers of the page's two
 * actions, and the states the checks' build shows. No server code: the
 * pages' own bundle imports it.
 *
 * The new address and the mailed code travel only in the action's no-store
 * answer and the page's memory: never in an address of a page, the
 * server-rendered HTML or the console's log. The console's server keeps them
 * only while a recent sign-in the account API asks for is on its way
 * (`server/account-actions.ts`: ten minutes at most).
 */

/** Which address a change is about: the one the account signs in with, or its contact address. */
export type AddressUse = 'sign_in' | 'contact';

/** The account's addresses: the account contract's `Addresses`. */
export interface ConsoleAddresses {
  /** The address the account signs in with; `null` for an account with none, such as a passkey-only one. */
  readonly signInAddress: string | null;
  /** The contact address: the sign-in address, or a contact address; `null` when there is none. */
  readonly contactAddress: string | null;
  /** Whether the realm lets the person change the sign-in address (`blocked`: only an admin can). */
  readonly signInAddressChange: 'allowed' | 'blocked';
}

/** The address page, under the profile section. */
export const ADDRESS_PAGE_PATH = '/profile/address';

/** How many digits the mailed code has: the account contract's `AddressChangeConfirmRequest.code`. */
export const ADDRESS_CODE_DIGITS = 8;

/** How long the mailed code works, in minutes: the account API's ten. */
export const ADDRESS_CODE_MINUTES = 10;

/** The longest address the account contract takes (RFC 5321 §4.5.3.1.3). */
export const ADDRESS_MAX_LENGTH = 254;

/** The action that starts a change: the account API's `account.addressChange.create`. */
export const ADDRESS_CHANGE_START_ACTION = 'addressChange.start';

/** The action that completes it with the mailed code: `account.addressChange.confirm`. */
export const ADDRESS_CHANGE_CONFIRM_ACTION = 'addressChange.confirm';

/**
 * The fillers a name may hide behind, which the account contract refuses in
 * an address: the Hangul fillers and the half-width one.
 */
const FILLERS = '\\u115F\\u1160\\u3164\\uFFA0';

/**
 * An address as the account contract takes one (`emailAddress`): no markup
 * bracket, control, format, space or filler character, one `@` with up to 64
 * characters before it and up to 253 after, 3 to 254 in all. The account API
 * normalises it and checks it further.
 */
const ADDRESS = new RegExp(
  `^[^<>@\\p{C}\\p{Z}${FILLERS}]{1,64}@[^<>@\\p{C}\\p{Z}${FILLERS}]{1,253}$`,
  'u'
);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Whether `value` is an address the account contract takes. */
function isAddress(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length >= 3 &&
    value.length <= ADDRESS_MAX_LENGTH &&
    ADDRESS.test(value)
  );
}

/** The address the person typed, its surrounding spaces taken out, or `undefined` when it is none. */
export function emailAddressOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const address = value.trim();
  return isAddress(address) ? address : undefined;
}

/** An address of the account API's answer, `null` for none, `undefined` for one the contract refuses. */
function addressOrNull(value: unknown): string | null | undefined {
  if (value === null) return null;
  return isAddress(value) ? value : undefined;
}

/** The account API's `Addresses`, or `undefined` when it is not what the contract states. */
export function addressesOf(value: unknown): ConsoleAddresses | undefined {
  if (!isRecord(value)) return undefined;
  const signInAddress = addressOrNull(value['signInAddress']);
  const contactAddress = addressOrNull(value['contactAddress']);
  const change = value['signInAddressChange'];
  if (signInAddress === undefined || contactAddress === undefined)
    return undefined;
  if (change !== 'allowed' && change !== 'blocked') return undefined;
  return { signInAddress, contactAddress, signInAddressChange: change };
}

/**
 * Which address the account changes: an account that signs in with an
 * address changes that one; an account without one, such as a passkey-only
 * account, adds or changes its contact address, which is no identifier.
 */
export function addressUseOf(addresses: ConsoleAddresses): AddressUse {
  return addresses.signInAddress === null ? 'contact' : 'sign_in';
}

/** Whether the realm keeps the account's address from being changed: only an admin can. */
export function changeBlocked(addresses: ConsoleAddresses): boolean {
  return (
    addressUseOf(addresses) === 'sign_in' &&
    addresses.signInAddressChange === 'blocked'
  );
}

/** The page's input of a start, checked: the new address and nothing else. */
export function addressStartInputOf(
  value: unknown
): { readonly address: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { address } = value;
  return isAddress(address) ? { address } : undefined;
}

/**
 * A started change, as the console's server answers it: which address
 * changes, the new address (the page's own, sent back for the page a new
 * sign-in comes back to) and when the mailed code lapses.
 */
export interface AddressChangeStarted {
  readonly use: AddressUse;
  readonly address: string;
  /** When the mailed code lapses, as RFC 3339. */
  readonly expiresAt: string;
}

/** The start's answer, or `undefined` when it is not one. */
export function addressChangeStartedOf(
  value: unknown
): AddressChangeStarted | undefined {
  if (!isRecord(value)) return undefined;
  const { use, address, expiresAt } = value;
  return (use === 'sign_in' || use === 'contact') &&
    isAddress(address) &&
    isDateTime(expiresAt)
    ? { use, address, expiresAt }
    : undefined;
}

/**
 * The code the person typed, as the account API takes it: its spaces and
 * dashes taken out (a mail may show "4071 8263"), then eight digits, or
 * `undefined`.
 */
export function addressCodeOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const code = value.replace(/[\s-]/g, '');
  return new RegExp(`^\\d{${ADDRESS_CODE_DIGITS}}$`).test(code)
    ? code
    : undefined;
}

/** The page's input of a confirmation, checked: the eight digits and nothing else. */
export function addressConfirmInputOf(
  value: unknown
): { readonly code: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { code } = value;
  return typeof code === 'string' &&
    new RegExp(`^\\d{${ADDRESS_CODE_DIGITS}}$`).test(code)
    ? { code }
    : undefined;
}

/**
 * Whether a confirmation's answer is a new sign-in address: the account
 * signs in with an address, so the change was of that one, and the account
 * API ended every refresh-token family of the account, the console's own too.
 */
export function signInAddressChanged(confirmed: unknown): boolean {
  const addresses = addressesOf(confirmed);
  return addresses !== undefined && addresses.signInAddress !== null;
}

/** The shared person's addresses in the fake realm the checks sign in to. */
const PASSWORD_ACCOUNT: ConsoleAddresses = {
  signInAddress: 'person@example.com',
  contactAddress: 'person@example.com',
  signInAddressChange: 'allowed',
};

/**
 * The accounts the checks' build shows by `?state=` on `/profile` and
 * `/profile/address` (`components/section-route.tsx`, `STATE_PREVIEW`): a
 * passkey-only account with a contact address, one with none, and a
 * password account whose realm lets only an admin change its address. The
 * fake realm's person has a password, and a realm that allows the change.
 */
export const ADDRESSES_PREVIEWS = {
  'passkey-only': {
    signInAddress: null,
    contactAddress: 'notices@example.com',
    signInAddressChange: 'allowed',
  },
  'no-contact': {
    signInAddress: null,
    contactAddress: null,
    signInAddressChange: 'allowed',
  },
  blocked: { ...PASSWORD_ACCOUNT, signInAddressChange: 'blocked' },
} as const satisfies Record<string, ConsoleAddresses>;

export type AddressesPreview = keyof typeof ADDRESSES_PREVIEWS;

/** The new address the checks' build shows in a change: no account holds it. */
export const PREVIEW_NEW_ADDRESS = 'new-address@example.com';

/** The shared person's addresses after the change the checks' build shows as done. */
export const PREVIEW_CHANGED: ConsoleAddresses = {
  ...PASSWORD_ACCOUNT,
  signInAddress: PREVIEW_NEW_ADDRESS,
  contactAddress: PREVIEW_NEW_ADDRESS,
};
