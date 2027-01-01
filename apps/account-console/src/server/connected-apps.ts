import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  CONNECTED_APP_REMOVE_ACTION,
  CONNECTED_APPS_PAGE_SIZE,
  connectedAppRemoveInputOf,
  connectedAppsOf,
  type ConnectedAppsView,
} from '../components/connected-apps-data';
import type { AccountAction } from './account-actions';
import { AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export { CONNECTED_APP_REMOVE_ACTION };

/**
 * THE CONNECTED APPS' DATA AND ITS ONE CHANGE (#691, ACC-11; ADR-020 §1 and
 * §3): what `/connected-apps` reads of the account API
 * (`account.consents.list`), one page at a time, and the removal of an app's
 * access (`account.consents.delete`), both on the console's server. Neither
 * needs a recent sign-in.
 */

/**
 * One page of the signed-in person's connected apps, from the account API,
 * on the server, from `cursor` (the previous page's `nextCursor`) when given.
 * A session that ended, or a token the API no longer takes, sends the
 * browser to the signed-out page; a cursor the API refuses sends it to the
 * first page. Any other failure fails the route, whose error state names the
 * request's trace id and whose cause goes to the log.
 */
export async function loadConnectedApps(
  cursor: string | undefined
): Promise<ConnectedAppsView> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  const query = new URLSearchParams({
    limit: String(CONNECTED_APPS_PAGE_SIZE),
  });
  if (cursor !== undefined) query.set('cursor', cursor);
  let data: unknown;
  try {
    ({ data } = await accountApiOf(person.session, settings.accountApiUrl).call(
      'GET',
      `/consents?${query}`
    ));
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    if (
      error instanceof AccountApiError &&
      error.status === 400 &&
      cursor !== undefined
    ) {
      throw redirect({ to: '/connected-apps', search: {} });
    }
    throw error;
  }
  const apps = connectedAppsOf(data);
  if (apps === undefined) {
    throw new Error(
      'the account API answered connected apps the console cannot read'
    );
  }
  return { apps, later: cursor !== undefined };
}

/**
 * Remove an app's access (`account.consents.delete`): the person's consent
 * to it ends, with every refresh token and unredeemed code it holds for the
 * account; an access token it holds works until it runs out. A consent that
 * is not the person's, or was removed before, is refused `not_found`.
 *
 * A 503 leaves it open whether the access is gone: the API may answer it once an
 * agent's access has ended, when its tokens could not be put on the denylist yet
 * (#1711). The page then says to check, and never that nothing was removed.
 */
export const CONNECTED_APP_REMOVE: AccountAction = {
  input: connectedAppRemoveInputOf,
  async run(api, input) {
    const { consentId } = input as { readonly consentId: string };
    try {
      await api.call('DELETE', `/consents/${consentId}`);
    } catch (error) {
      if (error instanceof AccountApiError && error.status === 503)
        throw new AccountApiError(503, {
          code: 'account_api_unavailable',
          traceId: error.traceId,
        });
      throw error;
    }
    return { removed: consentId };
  },
};
