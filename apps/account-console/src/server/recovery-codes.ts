import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  type ConsoleRecoveryCodes,
  RECOVERY_CODES_PATH,
  RECOVERY_CODES_REGENERATE_ACTION,
  type RecoveryCodeSet,
  recoveryCodeSetOf,
  recoveryCodesOf,
} from '../components/recovery-codes-data';
import type { AccountAction } from './account-actions';
import { AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export { RECOVERY_CODES_REGENERATE_ACTION };

/**
 * THE RECOVERY CODES PAGE'S DATA AND ITS CHANGE (#687, ACC-07; ADR-020 §3,
 * ADR-017 Decision 8): what `/security/recovery-codes` reads of the account
 * API (`account.recoveryCodes.get`, how many codes are left and never the
 * codes; `account.signInMethods.get`, whether the account has a passkey or an
 * authenticator app), and its one change, on the console's server:
 *
 * - Regenerate (`account.recoveryCodes.regenerate`): a new set, answered
 *   once, which stops every code of the old one at once. The account API
 *   asks for a recent sign-in with the account's strongest factor itself (a
 *   recovery code does not count: the runner's challenge), refuses an
 *   act-chain token, refuses an account with no passkey and no app
 *   (`conflict`), and sends the "recovery codes regenerated" notice. The
 *   action takes no input, so the runner keeps nothing while the sign-in is
 *   on its way, and the shell's resume answers the new set to the page: this
 *   one alone, the only page that shows it (`page`, #1838). The
 *   console keeps no code: the set goes to the page in the action's answer,
 *   which no cache keeps (`handler.ts`), and nowhere else.
 */

/**
 * The account's recovery codes as the page shows them, from the account API,
 * on the server. A session that ended, or a token the API no longer takes,
 * sends the browser to the signed-out page; any other failure fails the
 * route, whose error state names the request's trace id.
 */
export async function loadRecoveryCodes(): Promise<ConsoleRecoveryCodes> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  const api = accountApiOf(person.session, settings.accountApiUrl);
  let status: unknown;
  let methods: unknown;
  try {
    [{ data: status }, { data: methods }] = await Promise.all([
      api.call('GET', '/recovery-codes'),
      api.call('GET', '/sign-in-methods'),
    ]);
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
  const codes = recoveryCodesOf(status, methods);
  if (codes === undefined) {
    throw new Error(
      'the account API answered recovery codes the console cannot read'
    );
  }
  return codes;
}

/** Make a new set of recovery codes (`account.recoveryCodes.regenerate`), answered to the page once. */
export const RECOVERY_CODES_REGENERATE: AccountAction = {
  async run(api): Promise<RecoveryCodeSet> {
    const { data } = await api.call('POST', '/recovery-codes/regenerate');
    const set = recoveryCodeSetOf(data);
    if (set === undefined) {
      throw new Error(
        'the account API answered recovery codes the console cannot read'
      );
    }
    return set;
  },
  page: RECOVERY_CODES_PATH,
};
