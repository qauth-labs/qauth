import {
  isProviderName,
  isProviderType,
  type LinkableProvider,
  type SignInMethods,
} from './sign-in-methods-data';

/**
 * WHAT THE LINKED SIGN-INS PAGE SHOWS AND SENDS (#1507; ADR-020 §1, §3 and its
 * Appendix), for the page and the console's server alike: the accounts at
 * other providers and the wallets that sign in to the person's account, as
 * the page reads them from the account API's answers, what can still be
 * linked, the states the checks' build shows, and the inputs of its actions.
 * No server code: the page's own bundle imports it.
 */

/** One account at another provider, linked to the person's. */
export interface LinkedAccount {
  /** QAuth's own id of the link, never the provider's id of the account. */
  readonly id: string;
  /** The provider, by its type, such as `oidc_corp`. */
  readonly provider: string;
  /** The provider's name, while the realm has it on. */
  readonly providerName?: string;
  /** What the person knows their account there by, such as its email address, when the provider said. */
  readonly label?: string;
  /** When it was linked, as RFC 3339. */
  readonly linkedAt: string;
}

/** One wallet linked to the person's account: what is known of the credential it presented. */
export interface LinkedWallet {
  readonly id: string;
  /** The credential's type, such as `urn:eudi:pid:1`, when it can be shown. */
  readonly credentialType?: string;
  /** Who issued the credential, when it can be shown. */
  readonly issuer?: string;
  /** When it was linked, or last linked again, as RFC 3339. */
  readonly linkedAt: string;
}

/** The page's data. */
export interface LinkedSignIns {
  /** The newest first, as the account API lists them. */
  readonly accounts: readonly LinkedAccount[];
  /** The providers the realm offers, linked or not, in its order: `linkableOf` says which are left. */
  readonly offered: readonly LinkableProvider[];
  /**
   * The wallets, the newest first; absent while the realm offers no wallet
   * sign-in, when the page shows nothing about wallets.
   */
  readonly wallets?: {
    readonly items: readonly LinkedWallet[];
    /** Whether one can be linked: the realm links a wallet only to an account with a password. */
    readonly linkable: boolean;
  };
  /** Whether the account has more of either than the page shows. */
  readonly more: boolean;
  /**
   * Whether the person can remove one: a removal asks for a sign-in with a
   * passkey, an authenticator app's code or the password, and the account has
   * one of them.
   */
  readonly removable: boolean;
  /** Whether the account also signs in with a password, or with a passkey while the realm takes one. */
  readonly ownWayIn: boolean;
  /** Whether the realm offers passkeys: what the page tells such an account to add first. */
  readonly passkeysOffered: boolean;
}

/** The most of either list the page shows: one page of the account API's, more than an account holds. */
export const LINKED_SHOWN = 100;

/** A link's id: a UUID, as the account API names one. */
export const LINK_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The contract's bounds of the texts the page shows. */
const LABEL_MAX_LENGTH = 254;
const CREDENTIAL_TEXT_MAX_LENGTH = 512;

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

/** A text the contract bounds, or none. */
const isTextOrAbsent = (
  value: unknown,
  max: number
): value is string | undefined =>
  value === undefined ||
  (typeof value === 'string' && value.length >= 1 && value.length <= max);

const isId = (value: unknown): value is string =>
  typeof value === 'string' && LINK_ID.test(value);

/** One linked account of the API's answer, or `undefined` when it is not what the contract states. */
export function linkedAccountOf(value: unknown): LinkedAccount | undefined {
  if (!isRecord(value)) return undefined;
  const { id, provider, providerName, label, createdAt } = value;
  if (!isId(id) || !isProviderType(provider) || !isDateTime(createdAt))
    return undefined;
  if (providerName !== undefined && !isProviderName(providerName))
    return undefined;
  if (!isTextOrAbsent(label, LABEL_MAX_LENGTH)) return undefined;
  return {
    id,
    provider,
    ...(providerName === undefined ? {} : { providerName }),
    ...(label === undefined ? {} : { label }),
    linkedAt: createdAt,
  };
}

/** One wallet of the API's answer, or `undefined` when it is not what the contract states. */
export function linkedWalletOf(value: unknown): LinkedWallet | undefined {
  if (!isRecord(value)) return undefined;
  const { id, credentialType, issuer, linkedAt } = value;
  if (!isId(id) || !isDateTime(linkedAt)) return undefined;
  if (!isTextOrAbsent(credentialType, CREDENTIAL_TEXT_MAX_LENGTH))
    return undefined;
  if (!isTextOrAbsent(issuer, CREDENTIAL_TEXT_MAX_LENGTH)) return undefined;
  return {
    id,
    ...(credentialType === undefined ? {} : { credentialType }),
    ...(issuer === undefined ? {} : { issuer }),
    linkedAt,
  };
}

/** A page of the account API's list, each item read by `read`, or `undefined` when one is unreadable. */
export function linksOf<T>(
  list: unknown,
  read: (item: unknown) => T | undefined
): { readonly items: readonly T[]; readonly more: boolean } | undefined {
  if (!isRecord(list) || !Array.isArray(list['items'])) return undefined;
  const { nextCursor } = list;
  if (nextCursor !== null && typeof nextCursor !== 'string') return undefined;
  if (list['items'].length > LINKED_SHOWN) return undefined;
  const items: T[] = [];
  for (const item of list['items'] as unknown[]) {
    const link = read(item);
    if (link === undefined) return undefined;
    items.push(link);
  }
  return { items, more: nextCursor !== null };
}

/**
 * The page's data from the account API's answers: `accounts` to
 * `GET /linked-accounts`, `methods` to `GET /sign-in-methods`, and `wallets`
 * to `GET /wallets`, which is not read while the realm offers no wallet
 * sign-in. `undefined` when any is not what the contract states: the page
 * shows nothing it cannot read.
 */
export function linkedSignInsOf(
  accounts: unknown,
  methods: SignInMethods,
  wallets: unknown
): LinkedSignIns | undefined {
  const linked = linksOf(accounts, linkedAccountOf);
  const held = methods.wallets.available
    ? linksOf(wallets, linkedWalletOf)
    : undefined;
  if (linked === undefined || (methods.wallets.available && held === undefined))
    return undefined;
  return {
    accounts: linked.items,
    offered: methods.linkedAccounts.providers,
    ...(held === undefined
      ? {}
      : { wallets: { items: held.items, linkable: methods.password.set } }),
    more: linked.more || held?.more === true,
    removable:
      methods.password.set ||
      methods.passkeys.count > 0 ||
      methods.totp.enabled,
    ownWayIn:
      methods.password.set ||
      (methods.passkeys.available && methods.passkeys.count > 0),
    passkeysOffered: methods.passkeys.available,
  };
}

/** The providers left to link: the ones the realm offers that the account holds no account of. */
export function linkableOf(links: LinkedSignIns): readonly LinkableProvider[] {
  // An account holds at most one account of each provider.
  const held = new Set(links.accounts.map((account) => account.provider));
  return links.offered.filter(({ provider }) => !held.has(provider));
}

/**
 * The id of the one link the account signs in with, when nothing else signs
 * it in: neither a password, a passkey nor another link. An account at a
 * provider the realm has off signs in to nothing. The account API decides:
 * this only says beforehand what it would refuse.
 */
export function onlyWayInOf(links: LinkedSignIns): string | undefined {
  if (links.ownWayIn || links.more) return undefined;
  const live = [
    ...links.accounts.filter((account) => account.providerName !== undefined),
    ...(links.wallets?.items ?? []),
  ];
  return live.length === 1 ? live[0]?.id : undefined;
}

/** The page's data once the links of `ids` are removed, with nothing read again. */
export function withoutLinks(
  links: LinkedSignIns,
  ids: ReadonlySet<string>
): LinkedSignIns {
  if (ids.size === 0) return links;
  const kept = (link: { readonly id: string }) => !ids.has(link.id);
  return {
    ...links,
    accounts: links.accounts.filter(kept),
    ...(links.wallets === undefined
      ? {}
      : {
          wallets: {
            ...links.wallets,
            items: links.wallets.items.filter(kept),
          },
        }),
  };
}

/**
 * The action that links an account at another provider: no account API
 * operation, but the authorization request that asks the realm for the link
 * (`qauth_link=<type>`, #670).
 */
export const LINKED_ACCOUNT_ADD_ACTION = 'linkedAccounts.add';

/** The action that removes one: the account API's `account.linkedAccounts.delete`. */
export const LINKED_ACCOUNT_REMOVE_ACTION = 'linkedAccounts.remove';

/** The action that links a wallet: the authorization request with `qauth_action=link_wallet`. */
export const WALLET_ADD_ACTION = 'wallets.add';

/** The action that removes one: the account API's `account.wallets.delete`. */
export const WALLET_REMOVE_ACTION = 'wallets.remove';

/** The page's input of a new link, checked: the provider's type and nothing else. */
export function linkAccountInputOf(
  value: unknown
): { readonly provider: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { provider } = value;
  return isProviderType(provider) ? { provider } : undefined;
}

/** The page's input of a removal, checked: the link's id and nothing else. */
export function removeLinkInputOf(
  value: unknown
): { readonly id: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { id } = value;
  return isId(id) ? { id } : undefined;
}

/**
 * What a link's action keeps for the page the realm sends the person back
 * to: the links the account had before, so the page can tell which one is
 * new. A code from the realm does not mean anything was linked, and a person
 * who cancels there comes back too. A wallet linked in place of an earlier
 * one, or again, keeps its id and moves its time, so both are noted.
 */
export type LinkStart =
  | {
      readonly kind: 'account';
      readonly provider: string;
      readonly name: string;
      readonly known: readonly string[];
    }
  | {
      readonly kind: 'wallet';
      readonly known: readonly {
        readonly id: string;
        readonly linkedAt: string;
      }[];
    };

/** A link action's kept data, as the page reads it back, or `undefined`. */
export function linkStartOf(value: unknown): LinkStart | undefined {
  if (!isRecord(value) || !Array.isArray(value['known'])) return undefined;
  const known = value['known'] as unknown[];
  if (known.length > LINKED_SHOWN) return undefined;
  if (value['kind'] === 'account') {
    const { provider, name } = value;
    return isProviderType(provider) &&
      typeof name === 'string' &&
      known.every(isId)
      ? { kind: 'account', provider, name, known }
      : undefined;
  }
  if (value['kind'] !== 'wallet') return undefined;
  const wallets: { id: string; linkedAt: string }[] = [];
  for (const item of known) {
    if (!isRecord(item) || !isId(item['id']) || !isDateTime(item['linkedAt']))
      return undefined;
    wallets.push({ id: item['id'], linkedAt: item['linkedAt'] });
  }
  return { kind: 'wallet', known: wallets };
}

/**
 * What the realm did since `start` was noted, by the page's lists: a link it
 * did not hold is `new`; a wallet it did, linked at another time, was
 * `replaced`: a deployment may keep one wallet for each account (the default,
 * ADR-009), whose credential the next link then takes the place of. Nothing
 * otherwise.
 */
export function linkedSince(
  start: LinkStart,
  links: LinkedSignIns
): 'new' | 'replaced' | undefined {
  if (start.kind === 'account') {
    return links.accounts.some(
      ({ id, provider }) =>
        provider === start.provider && !start.known.includes(id)
    )
      ? 'new'
      : undefined;
  }
  const wallets = links.wallets?.items ?? [];
  if (wallets.some(({ id }) => !start.known.some((known) => known.id === id)))
    return 'new';
  return wallets.some(
    ({ id, linkedAt }) =>
      !start.known.some(
        (known) => known.id === id && known.linkedAt === linkedAt
      )
  )
    ? 'replaced'
    : undefined;
}

const WORK_ACCOUNT: LinkedAccount = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b01',
  provider: 'oidc_work',
  providerName: 'Example Work',
  label: 'ada@work.example',
  linkedAt: '2026-11-18T16:45:12Z',
};

/** An account at a provider the realm has turned off, linked before the server kept its label. */
const FORMER_ACCOUNT: LinkedAccount = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b02',
  provider: 'oidc_former',
  linkedAt: '2026-10-02T09:30:00Z',
};

const WALLET: LinkedWallet = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b03',
  credentialType: 'urn:eudi:pid:1',
  issuer: 'https://pid.example',
  linkedAt: '2026-12-01T10:00:00Z',
};

const WORK: LinkableProvider = { provider: 'oidc_work', name: 'Example Work' };

const SCHOOL: LinkableProvider = {
  provider: 'oidc_school',
  name: 'Example School',
};

/**
 * The accounts the checks' build shows by `?state=` on
 * `/security/linked-sign-ins` (`components/section-route.tsx`,
 * `STATE_PREVIEW`): linked accounts and a wallet, with one provider left to
 * link; the same realm with wallet sign-in off; an account that signs in with
 * nothing else; and a password account that has nothing linked on a realm
 * with wallets. The fake realm's person has nothing linked. Every other build
 * drops them with the code that reads them.
 */
export const LINKED_SIGN_INS_PREVIEWS = {
  linked: {
    accounts: [WORK_ACCOUNT, FORMER_ACCOUNT],
    offered: [WORK, SCHOOL],
    wallets: { items: [WALLET], linkable: true },
    more: false,
    removable: true,
    ownWayIn: true,
    passkeysOffered: true,
  },
  'no-wallets': {
    accounts: [WORK_ACCOUNT],
    offered: [WORK],
    more: false,
    removable: true,
    ownWayIn: true,
    passkeysOffered: true,
  },
  'only-way-in': {
    accounts: [WORK_ACCOUNT],
    offered: [WORK, SCHOOL],
    wallets: { items: [], linkable: false },
    more: false,
    removable: false,
    ownWayIn: false,
    passkeysOffered: true,
  },
} as const satisfies Record<string, LinkedSignIns>;

export type LinkedSignInsPreview = keyof typeof LINKED_SIGN_INS_PREVIEWS;
