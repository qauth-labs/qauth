import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  ACCOUNT_DELETE_ACTION,
  accountDeleteInputOf,
  type AccountDeletion,
  accountDeletionOf,
} from '../components/account-deletion-data';
import type { AccountAction } from './account-actions';
import { AccountApiError, accountApiOf } from './account-api';
import { DELETED_ACCOUNT_PATH, SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export { ACCOUNT_DELETE_ACTION };

/**
 * THE ACCOUNT'S DELETION (#692, ACC-12; ADR-020 §3, ADR-018 §3): what
 * `/security/delete-account` reads of the account API
 * (`account.deletion.preview`), and the deletion itself
 * (`account.deletion.create`), both on the console's server.
 *
 * The deletion needs a recent sign-in with the account's strongest factor,
 * which the account API asks for itself (the runner's challenge): the runner
 * keeps the confirmed deletion for the person and their browser, and it runs
 * once they have signed in again, as the page says before it is confirmed.
 */

/**
 * What deleting the signed-in person's account removes, and whether they may
 * delete it, from the account API, on the server. A session that ended, or a
 * token the API no longer takes, sends the browser to the signed-out page; any
 * other failure fails the route, whose error state names the request's trace
 * id and whose cause goes to the log.
 */
export async function loadAccountDeletion(): Promise<AccountDeletion> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  let data: unknown;
  try {
    ({ data } = await accountApiOf(person.session, settings.accountApiUrl).call(
      'GET',
      '/deletion'
    ));
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
  const deletion = accountDeletionOf(data);
  if (deletion === undefined) {
    throw new Error(
      'the account API answered a deletion preview the console cannot read'
    );
  }
  return deletion;
}

/**
 * Delete the account (`account.deletion.create`), at once: its sessions,
 * refresh tokens, consents, credentials and developer clients go with it. A
 * realm that keeps deletion for an admin refuses it (`disabled_by_realm`), and
 * so does an account only an admin deletes (`conflict`). Once it is done
 * nobody is left to be signed in: the console's session ends with the answer.
 */
export const ACCOUNT_DELETE: AccountAction = {
  input: accountDeleteInputOf,
  async run(api, input) {
    await api.call('POST', '/deletion', input);
    return null;
  },
  endsSignIn: DELETED_ACCOUNT_PATH,
};
