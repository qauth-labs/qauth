/**
 * WHAT THE ACCOUNT DELETION PAGE SHOWS AND SENDS (#692, ACC-12; ADR-020 §3),
 * for the page and the console's server alike: what a deletion removes, as the
 * account API answers it (`account.deletion.preview`), the page's one action
 * and its typed confirmation, and the states the checks' build shows. No server
 * code: the page's own bundle imports it.
 */

/** What deleting the account removes: the account contract's `DeletionPreview`. */
export interface AccountDeletion {
  /**
   * Whether the person can delete the account themselves. `false` when the
   * realm keeps it for an admin, for an account only an admin deletes
   * whatever the realm says, and while an agent of it is active; the API does
   * not say which, but for the count of those agents.
   */
  readonly allowed: boolean;
  /** The sessions that end, this browser's among them. */
  readonly sessions: number;
  /** The connected apps whose access ends. */
  readonly consents: number;
  /** The ways of signing in that go, the recovery codes as one. */
  readonly credentials: number;
  /** The clients the account owns as a developer. */
  readonly clients: number;
  /** The working API keys of those clients. */
  readonly apiKeys: number;
  /** The agents the account owns, active or not. */
  readonly agents: number;
  /** How many of them are active: the person deactivates each first. */
  readonly activeAgents: number;
}

/** The account deletion page, under the sign-in and security section. */
export const ACCOUNT_DELETION_PATH = '/security/delete-account';

/** The action that deletes the account: the account API's `account.deletion.create`. */
export const ACCOUNT_DELETE_ACTION = 'account.delete';

/**
 * What a deletion request confirms with, whatever the language of the word the
 * person typed: the account contract's `DELETION_CONFIRMATION`.
 */
export const DELETION_CONFIRMATION = 'delete-account';

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isCount = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

/** The account API's `DeletionPreview`, or `undefined` when it is not what the contract states. */
export function accountDeletionOf(value: unknown): AccountDeletion | undefined {
  if (!isRecord(value)) return undefined;
  const {
    allowed,
    sessions,
    consents,
    credentials,
    clients,
    apiKeys,
    agents,
    activeAgents,
  } = value;
  return typeof allowed === 'boolean' &&
    isCount(sessions) &&
    isCount(consents) &&
    isCount(credentials) &&
    isCount(clients) &&
    isCount(apiKeys) &&
    isCount(agents) &&
    isCount(activeAgents)
    ? {
        allowed,
        sessions,
        consents,
        credentials,
        clients,
        apiKeys,
        agents,
        activeAgents,
      }
    : undefined;
}

/** The page's input of a deletion, checked: the confirmation and nothing else. */
export function accountDeleteInputOf(
  value: unknown
): { readonly confirmation: typeof DELETION_CONFIRMATION } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  return value['confirmation'] === DELETION_CONFIRMATION
    ? { confirmation: DELETION_CONFIRMATION }
    : undefined;
}

/**
 * Whether the person typed `word`, the one the page asks for in its language:
 * the spaces around it and its letter case, as a phone's keyboard sets them,
 * make no difference.
 */
export function isTypedConfirmation(
  typed: unknown,
  word: string,
  locale: string
): boolean {
  if (typeof typed !== 'string') return false;
  const plain = (text: string) =>
    text.trim().normalize('NFC').toLocaleLowerCase(locale);
  return plain(typed) === plain(word);
}

/**
 * The accounts the checks' build shows by `?state=` on the page: a developer's,
 * with clients, API keys and agents of its own, one only an admin can delete,
 * and one with agents that are active. The fake realm's person owns no client
 * and no agent, in a realm that lets them delete.
 */
export const DELETION_PREVIEWS = {
  developer: {
    allowed: true,
    sessions: 1,
    consents: 0,
    credentials: 4,
    clients: 2,
    apiKeys: 3,
    agents: 1,
    activeAgents: 0,
  },
  blocked: {
    allowed: false,
    sessions: 1,
    consents: 2,
    credentials: 1,
    clients: 0,
    apiKeys: 0,
    agents: 0,
    activeAgents: 0,
  },
  'active-agents': {
    allowed: false,
    sessions: 1,
    consents: 2,
    credentials: 1,
    clients: 0,
    apiKeys: 0,
    agents: 3,
    activeAgents: 2,
  },
} as const satisfies Record<string, AccountDeletion>;

export type DeletionPreviewName = keyof typeof DELETION_PREVIEWS;
