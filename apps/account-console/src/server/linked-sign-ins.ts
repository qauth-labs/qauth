import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  linkAccountInputOf,
  LINKED_ACCOUNT_ADD_ACTION,
  LINKED_ACCOUNT_REMOVE_ACTION,
  LINKED_SHOWN,
  linkedAccountOf,
  type LinkedSignIns,
  linkedSignInsOf,
  linkedWalletOf,
  linksOf,
  type LinkStart,
  removeLinkInputOf,
  WALLET_ADD_ACTION,
  WALLET_REMOVE_ACTION,
} from '../components/linked-sign-ins-data';
import {
  type SignInMethods,
  signInMethodsOf,
} from '../components/sign-in-methods-data';
import { type AccountAction, ActionRefused } from './account-actions';
import { type AccountApi, AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export {
  LINKED_ACCOUNT_ADD_ACTION,
  LINKED_ACCOUNT_REMOVE_ACTION,
  WALLET_ADD_ACTION,
  WALLET_REMOVE_ACTION,
};

/**
 * THE LINKED SIGN-INS PAGE'S DATA AND ITS CHANGES (#1507; ADR-020 §1, §3 and
 * its Appendix, ADR-017 Decision 8): what `/security/linked-sign-ins` reads
 * of the account API (`account.linkedAccounts.list`, `account.wallets.list`,
 * `account.signInMethods.get`), and its four changes, all on the console's
 * server:
 *
 * - Link an account at another provider, or a wallet: no account API
 *   operation. The realm's own sign-in proves both accounts, so the action
 *   notes the links the account has, and the runner sends the person there
 *   (`qauth_link=<type>`, #670; `qauth_action=link_wallet`): a fresh sign-in,
 *   whatever session the browser has. Back on the page, a link not noted is
 *   the new one.
 * - Remove either (`account.linkedAccounts.delete`,
 *   `account.wallets.delete`): the account API asks for the recent sign-in
 *   with the account's strongest factor itself (the runner's challenge) and
 *   refuses the account's last way to sign in (`last_credential`).
 *
 * The realm and the account API write each to the security log.
 */

/** The account's sign-in methods, read. */
async function readMethods(api: AccountApi): Promise<SignInMethods> {
  const methods = signInMethodsOf(
    (await api.call('GET', '/sign-in-methods')).data
  );
  if (methods === undefined) {
    throw new Error(
      'the account API answered sign-in methods the console cannot read'
    );
  }
  return methods;
}

/** The newest links of `path`, each read by `read`. */
async function readLinks<T>(
  api: AccountApi,
  path: '/linked-accounts' | '/wallets',
  read: (item: unknown) => T | undefined
): Promise<readonly T[]> {
  const list = linksOf(
    (await api.call('GET', `${path}?limit=${LINKED_SHOWN}`)).data,
    read
  );
  if (list === undefined) {
    throw new Error(
      'the account API answered linked sign-ins the console cannot read'
    );
  }
  return list.items;
}

/**
 * The signed-in person's linked accounts and wallets, and what they can
 * still link, from the account API, on the server. The wallets are not asked
 * for while the realm offers no wallet sign-in: the page then shows nothing
 * about them. A session that ended, or a token the API no longer takes,
 * sends the browser to the signed-out page; any other failure fails the
 * route, whose error state names the request's trace id and whose cause goes
 * to the log.
 */
export async function loadLinkedSignIns(): Promise<LinkedSignIns> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  const api = accountApiOf(person.session, settings.accountApiUrl);
  try {
    const methods = await readMethods(api);
    const [accounts, wallets] = await Promise.all([
      api.call('GET', `/linked-accounts?limit=${LINKED_SHOWN}`),
      methods.wallets.available
        ? api.call('GET', `/wallets?limit=${LINKED_SHOWN}`)
        : undefined,
    ]);
    const links = linkedSignInsOf(accounts.data, methods, wallets?.data);
    if (links === undefined) {
      throw new Error(
        'the account API answered linked sign-ins the console cannot read'
      );
    }
    return links;
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
}

/**
 * Link an account at another provider: note the links the account has, then
 * send the person to the realm with `qauth_link` (`setUp`). A provider the
 * realm does not offer (`provider_unavailable`), or one the account holds an
 * account of already (`provider_linked`), is refused before the person
 * leaves: the realm would ignore the one and refuse the other.
 */
export const LINKED_ACCOUNT_ADD: AccountAction = {
  input: linkAccountInputOf,
  async run(api, input): Promise<LinkStart> {
    const { provider } = input as { readonly provider: string };
    const { linkedAccounts } = await readMethods(api);
    const offered = linkedAccounts.providers.find(
      (candidate) => candidate.provider === provider
    );
    if (offered === undefined)
      throw new ActionRefused(409, 'provider_unavailable');
    const accounts = await readLinks(api, '/linked-accounts', linkedAccountOf);
    if (accounts.some((account) => account.provider === provider)) {
      throw new ActionRefused(409, 'provider_linked');
    }
    return {
      kind: 'account',
      provider,
      name: offered.name,
      known: accounts.map((account) => account.id),
    };
  },
  setUp: (data) => ({
    kind: 'provider',
    provider: (data as Extract<LinkStart, { kind: 'account' }>).provider,
  }),
};

/**
 * Link a wallet: note the wallets the account has, then send the person to
 * the realm with `qauth_action=link_wallet` (`setUp`). A realm that offers no
 * wallet sign-in (`wallets_unavailable`), and an account with no password
 * (`password_required`), to which the realm links none, are refused before
 * the person leaves.
 */
export const WALLET_ADD: AccountAction = {
  async run(api): Promise<LinkStart> {
    const { wallets, password } = await readMethods(api);
    if (!wallets.available) throw new ActionRefused(409, 'wallets_unavailable');
    if (!password.set) throw new ActionRefused(409, 'password_required');
    const linked = await readLinks(api, '/wallets', linkedWalletOf);
    return {
      kind: 'wallet',
      known: linked.map(({ id, linkedAt }) => ({ id, linkedAt })),
    };
  },
  setUp: () => ({ kind: 'wallet' }),
};

/** The removal of a link under `path`, which answers `not_found` for one that is not the person's, or is gone. */
function removal(path: '/linked-accounts' | '/wallets'): AccountAction {
  return {
    input: removeLinkInputOf,
    async run(api, input) {
      const { id } = input as { readonly id: string };
      await api.call('DELETE', `${path}/${id}`);
      return { removed: id };
    },
  };
}

/** Remove a linked account (`account.linkedAccounts.delete`). */
export const LINKED_ACCOUNT_REMOVE: AccountAction = removal('/linked-accounts');

/** Remove a linked wallet (`account.wallets.delete`). */
export const WALLET_REMOVE: AccountAction = removal('/wallets');
