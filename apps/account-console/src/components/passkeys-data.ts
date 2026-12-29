/**
 * WHAT THE PASSKEYS PAGE SHOWS AND SENDS (#686, ACC-04; ADR-020 §1 and §3), for
 * the page and the console's server alike: the person's passkeys as the page
 * reads them from the account API's answers, the states the checks' build
 * shows, and the inputs of its three actions. No server code: the page's own
 * bundle imports it.
 */

/** One passkey, as the page shows it: what the account API answered, read. */
export interface ConsolePasskey {
  /** QAuth's own id of the passkey, never the WebAuthn credential id. */
  readonly id: string;
  /** The name the person gave it, or the one QAuth gave a passkey never named. */
  readonly nickname: string;
  /** The authenticator's maker, from its AAGUID, when the realm knows it. */
  readonly provider?: string;
  /** Whether it syncs to the person's other devices (its WebAuthn backup state). */
  readonly backedUp: boolean;
  /** When it was added, as RFC 3339. */
  readonly createdAt: string;
  /** When it last signed in, as RFC 3339; `null` if it never has. */
  readonly lastUsedAt: string | null;
}

/** The passkeys page's data: the passkeys, and what the page needs of the other sign-in methods. */
export interface ConsolePasskeys {
  /** The newest first, as the account API lists them. */
  readonly items: readonly ConsolePasskey[];
  /** Whether the account has more passkeys than the page shows: the API had another page. */
  readonly more: boolean;
  /** Whether the realm offers passkeys: only then can the person add one. */
  readonly available: boolean;
  /** Whether the account has a password: without one, its passkeys are how it signs in. */
  readonly passwordSet: boolean;
}

/** The most passkeys the page shows: one page of the account API's list, as many as an account holds. */
export const PASSKEYS_SHOWN = 100;

/** The longest name the contract's `Passkey.nickname` holds, in UTF-16 units. */
export const NICKNAME_MAX_LENGTH = 64;

/** The longest maker's name the contract's `Passkey.provider` holds. */
const PROVIDER_MAX_LENGTH = 64;

/** A passkey's id: a UUID, as the account API names one. */
export const PASSKEY_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The characters that render as nothing, which the contract's display rule refuses. */
const FILLERS = '\\u115F\\u1160\\u3164\\uFFA0';

/**
 * The account contract's display text (`x-qauth-display`): no `<` or `>`, no
 * character of the Unicode category Other, no line or paragraph separator
 * and no Hangul filler, and spaces only between other characters. The
 * account API refuses a name that breaks it (`validation_error`); the page
 * says so before anything is sent.
 */
const DISPLAY_TEXT = new RegExp(
  `^[^<>\\p{C}\\p{Z}${FILLERS}](?:[^<>\\p{C}\\p{Zl}\\p{Zp}${FILLERS}]*[^<>\\p{C}\\p{Z}${FILLERS}])?$`,
  'u'
);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** An RFC 3339 date-time, at most 64 characters, that `Date` reads. */
const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= 64 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
    value
  ) &&
  !Number.isNaN(Date.parse(value));

/** A short text the contract bounds: one character to `max`. */
const isText = (value: unknown, max: number): value is string =>
  typeof value === 'string' && value.length >= 1 && value.length <= max;

/** One passkey of the API's answer, or `undefined` when it is not what the contract states. */
export function passkeyOf(value: unknown): ConsolePasskey | undefined {
  if (!isRecord(value)) return undefined;
  const { id, nickname, provider, backedUp, createdAt, lastUsedAt } = value;
  if (typeof id !== 'string' || !PASSKEY_ID.test(id)) return undefined;
  if (!isText(nickname, NICKNAME_MAX_LENGTH) || typeof backedUp !== 'boolean')
    return undefined;
  if (provider !== undefined && !isText(provider, PROVIDER_MAX_LENGTH))
    return undefined;
  if (
    !isDateTime(createdAt) ||
    (lastUsedAt !== null && !isDateTime(lastUsedAt))
  )
    return undefined;
  return {
    id,
    nickname,
    ...(provider === undefined ? {} : { provider }),
    backedUp,
    createdAt,
    lastUsedAt,
  };
}

/**
 * The passkeys in `list`, the account API's answer to `GET /passkeys`, with
 * what `methods`, its answer to `GET /sign-in-methods`, says of the account,
 * or `undefined` when either is not what the contract states: the page shows
 * nothing it cannot read. Only the members the page shows are kept.
 */
export function passkeysOf(
  list: unknown,
  methods: unknown
): ConsolePasskeys | undefined {
  if (!isRecord(list) || !Array.isArray(list['items']) || !isRecord(methods))
    return undefined;
  const { items, nextCursor } = list;
  if (nextCursor !== null && typeof nextCursor !== 'string') return undefined;
  if ((items as unknown[]).length > PASSKEYS_SHOWN) return undefined;
  const passkeys: ConsolePasskey[] = [];
  for (const item of items as unknown[]) {
    const passkey = passkeyOf(item);
    if (passkey === undefined) return undefined;
    passkeys.push(passkey);
  }
  const { password, passkeys: offered } = methods;
  if (!isRecord(password) || typeof password['set'] !== 'boolean')
    return undefined;
  if (!isRecord(offered) || typeof offered['available'] !== 'boolean')
    return undefined;
  return {
    items: passkeys,
    more: nextCursor !== null,
    available: offered['available'],
    passwordSet: password['set'],
  };
}

/**
 * A name the person typed, as the account API takes it: trimmed, then
 * `undefined` when it is empty, longer than {@link NICKNAME_MAX_LENGTH}
 * UTF-16 units, or breaks the contract's display rule (a control or format
 * character, `<` or `>`, a blank-looking filler).
 */
export function nicknameOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const name = value.trim();
  return name.length >= 1 &&
    name.length <= NICKNAME_MAX_LENGTH &&
    DISPLAY_TEXT.test(name)
    ? name
    : undefined;
}

/**
 * The action that adds a passkey: no account API operation, but the
 * authorization request that asks the realm for a passkey set-up
 * (`qauth_action=setup_passkey`, ADR-020 §1).
 */
export const PASSKEY_ADD_ACTION = 'passkeys.add';

/** The action that renames a passkey: the account API's `account.passkeys.update`. */
export const PASSKEY_RENAME_ACTION = 'passkeys.rename';

/** The action that removes a passkey: the account API's `account.passkeys.delete`. */
export const PASSKEY_REMOVE_ACTION = 'passkeys.remove';

/** The page's input of a rename, checked: the passkey's id and its new name, and nothing else. */
export function passkeyRenameInputOf(
  value: unknown
): { readonly passkeyId: string; readonly nickname: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 2) return undefined;
  const { passkeyId } = value;
  const nickname = nicknameOf(value['nickname']);
  return typeof passkeyId === 'string' &&
    PASSKEY_ID.test(passkeyId) &&
    nickname !== undefined
    ? { passkeyId, nickname }
    : undefined;
}

/** The page's input of a removal, checked: the passkey's id and nothing else. */
export function passkeyRemoveInputOf(
  value: unknown
): { readonly passkeyId: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { passkeyId } = value;
  return typeof passkeyId === 'string' && PASSKEY_ID.test(passkeyId)
    ? { passkeyId }
    : undefined;
}

/**
 * What the add action keeps for the page the set-up comes back to: the ids of
 * the passkeys the account had before, so the page can tell which one is new
 * (a code from the set-up does not mean a passkey was added: the person may
 * decline it, and an unclaimed account binds none); and whether it would be
 * the account's first factor beyond its password, whose binding showed the
 * person their first recovery codes.
 */
export interface PasskeySetUpStart {
  readonly known: readonly string[];
  readonly firstFactor: boolean;
}

/** The add action's kept data, as the page reads it back, or `undefined`. */
export function passkeySetUpStartOf(
  value: unknown
): PasskeySetUpStart | undefined {
  if (!isRecord(value) || !Array.isArray(value['known'])) return undefined;
  const known = value['known'] as unknown[];
  if (known.length > PASSKEYS_SHOWN) return undefined;
  if (!known.every((id) => typeof id === 'string' && PASSKEY_ID.test(id)))
    return undefined;
  if (typeof value['firstFactor'] !== 'boolean') return undefined;
  return { known: known as string[], firstFactor: value['firstFactor'] };
}

/** A passkey that syncs, used on a phone today. */
const SYNCED: ConsolePasskey = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b',
  nickname: 'Phone',
  provider: 'Example Passkey Manager',
  backedUp: true,
  createdAt: '2026-10-02T09:30:00Z',
  lastUsedAt: '2026-12-21T08:14:05Z',
};

/** A security key that never left its device, and never signed in. */
const SECURITY_KEY: ConsolePasskey = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5c',
  nickname: 'Blue security key',
  backedUp: false,
  createdAt: '2026-11-18T16:45:12Z',
  lastUsedAt: null,
};

/**
 * The passkeys the checks' build shows by `?state=` on `/security/passkeys`
 * (`components/section-route.tsx`, `STATE_PREVIEW`): two passkeys of a
 * password account, the only passkey of a passkey-only account, and an
 * account with a passkey on a realm that no longer offers them. The fake
 * realm's person has none. Every other build drops them with the code that
 * reads them.
 */
export const PASSKEYS_PREVIEWS = {
  'with-passkeys': {
    items: [SECURITY_KEY, SYNCED],
    more: false,
    available: true,
    passwordSet: true,
  },
  'passkey-only': {
    items: [SYNCED],
    more: false,
    available: true,
    passwordSet: false,
  },
  unavailable: {
    items: [SECURITY_KEY],
    more: false,
    available: false,
    passwordSet: true,
  },
} as const satisfies Record<string, ConsolePasskeys>;

export type PasskeysPreview = keyof typeof PASSKEYS_PREVIEWS;
