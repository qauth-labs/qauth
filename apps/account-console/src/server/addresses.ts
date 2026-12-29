import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  ADDRESS_CHANGE_CONFIRM_ACTION,
  ADDRESS_CHANGE_START_ACTION,
  addressChangeStartedOf,
  addressConfirmInputOf,
  addressesOf,
  addressStartInputOf,
  addressUseOf,
  type ConsoleAddresses,
  signInAddressChanged,
} from '../components/addresses-data';
import { type AccountAction, FreshSignInNeeded } from './account-actions';
import { type AccountApi, AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { FRESH_SIGN_IN_SECONDS } from './passkeys';
import { currentRequest } from './request-context';

export { ADDRESS_CHANGE_CONFIRM_ACTION, ADDRESS_CHANGE_START_ACTION };

/**
 * THE ACCOUNT'S ADDRESSES AND THEIR CHANGE (#690; ADR-020 §3, ADR-017
 * Decision 5, ADR-002): what `/profile` and `/profile/address` read of the
 * account API (`account.addresses.get`), and the two steps of a change, both
 * on the console's server. Each step needs a recent sign-in with the
 * account's strongest factor, which the account API asks for itself (the
 * runner's challenge), and each refuses an act-chain token, which the
 * console never holds.
 *
 * - Start (`account.addressChange.create`): the console reads which address
 *   the account changes (an account that signs in with an address changes
 *   that one, `use: sign_in`; one without adds or changes its contact
 *   address, `use: contact`), and the account API mails an 8-digit code to
 *   the new address, valid ten minutes. Its answer is the same whether or
 *   not the address belongs to another account (whose owner is told instead,
 *   and no code goes out): the console answers the page the same, and never
 *   says which it was. A realm that blocks sign-in address changes refuses
 *   (`disabled_by_realm`); the address the account has already is a
 *   `conflict`; a capped sender that sent too many codes, `too_many_requests`.
 * - Confirm (`account.addressChange.confirm`): the code completes the change.
 *   A wrong one is `invalid_code`, and the fifth ends the change; one that
 *   lapsed or ended is `not_found`; an address another account's password
 *   took since the start, `conflict`. The old address, if any, gets the
 *   "address changed" notice. A new sign-in address ends the account's other
 *   sessions and every refresh-token family, the console's own included, as
 *   a password change does: so the runner renews the console's sign-in once
 *   it is done (`renewsSignIn`). A contact address ends nothing.
 *
 * Unlike an authenticator app's first code, the mailed code lives ten
 * minutes, as long as the runner keeps an action for a new sign-in: a
 * confirmation whose sign-in grew too old is kept, bound to the person and
 * their browser's console session, and runs once on the resume, so the
 * person is not sent a new code (which the capped sender counts) for a
 * sign-in. A kept confirmation that comes back after the code lapsed gets
 * `not_found`, and the page offers to start again.
 */

/**
 * The oldest sign-in a change starts with, in seconds: the account API asks
 * a recent sign-in of the confirmation as well, so three of its five minutes
 * are left for the mail to arrive and the code to be typed.
 */
export const ADDRESS_CHANGE_SIGN_IN_SECONDS = FRESH_SIGN_IN_SECONDS - 180;

/** Read the account's addresses through `api`, or fail with an answer the console cannot read. */
async function readAddresses(api: AccountApi): Promise<ConsoleAddresses> {
  const { data } = await api.call('GET', '/addresses');
  const addresses = addressesOf(data);
  if (addresses === undefined) {
    throw new Error(
      'the account API answered addresses the console cannot read'
    );
  }
  return addresses;
}

/**
 * The signed-in person's addresses, from the account API, on the server. A
 * session that ended, or a token the API no longer takes, sends the browser
 * to the signed-out page; any other failure fails the route, whose error
 * state names the request's trace id and whose cause goes to the log.
 */
export async function loadAddresses(): Promise<ConsoleAddresses> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  try {
    return await readAddresses(
      accountApiOf(person.session, settings.accountApiUrl)
    );
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
}

/**
 * Start a change (`account.addressChange.create`) to the address the page
 * sent. A sign-in older than {@link ADDRESS_CHANGE_SIGN_IN_SECONDS} is asked
 * to be renewed first ({@link FreshSignInNeeded}), so the change can be
 * confirmed before the sign-in is too old for it; the account API asks for
 * the account's strongest factor itself. The runner keeps the new address
 * for that sign-in, and the shell's resume answers the started change to the
 * page, the address with it, so the page that comes back says where the code
 * went.
 */
export const ADDRESS_CHANGE_START: AccountAction = {
  input: addressStartInputOf,
  confirmDetail: (input) => (input as { readonly address: string }).address,
  async run(api, input, { signIn }) {
    const { address } = input as { readonly address: string };
    const { authTime } = signIn;
    if (
      authTime !== undefined &&
      Math.floor(Date.now() / 1000) - authTime > ADDRESS_CHANGE_SIGN_IN_SECONDS
    ) {
      throw new FreshSignInNeeded(ADDRESS_CHANGE_SIGN_IN_SECONDS);
    }
    const use = addressUseOf(await readAddresses(api));
    const { data } = await api.call('POST', '/address-change', {
      use,
      address,
    });
    const answered = typeof data === 'object' && data !== null ? data : {};
    const started = addressChangeStartedOf({ ...answered, address });
    if (started === undefined) {
      throw new Error(
        'the account API answered an address change the console cannot read'
      );
    }
    return started;
  },
};

/**
 * Complete the change with the mailed code (`account.addressChange.confirm`),
 * answering the account's addresses after it. A new sign-in address ended
 * the console's own refresh token: the runner renews the sign-in then, and
 * only then ({@link signInAddressChanged}).
 */
export const ADDRESS_CHANGE_CONFIRM: AccountAction = {
  input: addressConfirmInputOf,
  async run(api, input) {
    const { code } = input as { readonly code: string };
    const { data } = await api.call('POST', '/address-change/confirm', {
      code,
    });
    const addresses = addressesOf(data);
    if (addresses === undefined) {
      throw new Error(
        'the account API answered addresses the console cannot read'
      );
    }
    return addresses;
  },
  renewsSignIn: signInAddressChanged,
};
