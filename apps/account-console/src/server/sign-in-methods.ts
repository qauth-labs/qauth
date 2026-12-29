import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  PASSWORD_CHANGE_ACTION,
  passwordChangeInputOf,
  type SignInMethods,
  signInMethodsOf,
} from '../components/sign-in-methods-data';
import type { AccountAction } from './account-actions';
import { AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export { PASSWORD_CHANGE_ACTION };

/**
 * THE SIGN-IN AND SECURITY SECTION'S DATA AND ITS CHANGE (#685, ACC-04;
 * ADR-020 §3, ADR-017 Decision 8): what `/security` reads of the account API
 * (`account.signInMethods.get`), and the password change it makes
 * (`account.password.change`), both on the console's server.
 */

/**
 * The signed-in person's sign-in methods, from the account API, on the
 * server. A session that ended, or a token the API no longer takes, sends the
 * browser to the signed-out page; any other failure fails the route, whose
 * error state names the request's trace id and whose cause goes to the log.
 */
export async function loadSignInMethods(): Promise<SignInMethods> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  let data: unknown;
  try {
    ({ data } = await accountApiOf(person.session, settings.accountApiUrl).call(
      'GET',
      '/sign-in-methods'
    ));
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
  const methods = signInMethodsOf(data);
  if (methods === undefined) {
    throw new Error(
      'the account API answered sign-in methods the console cannot read'
    );
  }
  return methods;
}

/**
 * The password change (`account.password.change`). The account API asks for
 * a recent sign-in with the account's strongest factor (the runner's
 * challenge), checks the current password on the account's failure ladder,
 * holds the new one to the realm's policy and breach list (`weak_password`
 * with its reasons), and afterwards ends every other session and every
 * refresh-token family of the account, the console's own included: so the
 * runner renews the console's sign-in once it is done (`renewsSignIn`).
 */
export const PASSWORD_CHANGE: AccountAction = {
  input: passwordChangeInputOf,
  async run(api, input) {
    await api.call('POST', '/password/change', input);
    return null;
  },
  renewsSignIn: true,
};
