import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  SECURITY_LOG_PAGE_SIZE,
  SECURITY_LOG_REPORT_ACTION,
  type SecurityLogKind,
  securityLogOf,
  securityLogReportInputOf,
  type SecurityLogView,
} from '../components/security-log-data';
import type { AccountAction } from './account-actions';
import { AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export { SECURITY_LOG_REPORT_ACTION };

/**
 * THE SECURITY LOG'S DATA AND ITS ONE CHANGE (#689, ACC-06; ADR-017
 * Decision 8, ADR-020 §3): what `/security-log` reads of the account API
 * (`account.securityLog.list`), one page at a time and filtered by one kind,
 * and "This wasn't me" (`account.securityLog.report`), both on the console's
 * server. Neither needs a recent sign-in.
 */

/**
 * One page of the signed-in person's security log, from the account API, on
 * the server: the newest first, of `kind` alone when given, from `cursor`
 * (the previous page's `nextCursor`) when given. A session that ended, or a
 * token the API no longer takes, sends the browser to the signed-out page; a
 * cursor the API refuses, as one past its time, sends it to the first page
 * of the same kind. Any other failure fails the route, whose error state
 * names the request's trace id and whose cause goes to the log.
 */
export async function loadSecurityLog(
  kind: SecurityLogKind | undefined,
  cursor: string | undefined
): Promise<SecurityLogView> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  const query = new URLSearchParams({ limit: String(SECURITY_LOG_PAGE_SIZE) });
  if (kind !== undefined) query.set('kind', kind);
  if (cursor !== undefined) query.set('cursor', cursor);
  let data: unknown;
  try {
    ({ data } = await accountApiOf(person.session, settings.accountApiUrl).call(
      'GET',
      `/security-log?${query}`
    ));
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    if (error instanceof AccountApiError && error.status === 400 && cursor !== undefined) {
      throw redirect({
        to: '/security-log',
        search: kind === undefined ? {} : { kind },
      });
    }
    throw error;
  }
  const log = securityLogOf(data);
  if (log === undefined) {
    throw new Error('the account API answered a security log the console cannot read');
  }
  return { log, ...(kind === undefined ? {} : { kind }), older: cursor !== undefined };
}

/**
 * Report "This wasn't me" on an entry (`account.securityLog.report`): the
 * session the sign-in started ends with its refresh-token families, and the
 * account's next sign-in asks for a new password. An entry that is not the
 * person's, or no longer in the log, is refused `not_found`; one that is not
 * reportable (reported already) `conflict`.
 *
 * The sign-in reported may be the one this browser's console session came
 * through: its refresh token then ends with it. So the runner renews the
 * console's sign-in once the report is done (`renewsSignIn`), as after a
 * password change: when the realm's session of this browser lives, it
 * answers at once; when the report ended it, the person signs in again
 * there, and the page reads the kept result once they are back.
 */
export const SECURITY_LOG_REPORT: AccountAction = {
  input: securityLogReportInputOf,
  async run(api, input) {
    const { entryId } = input as { readonly entryId: string };
    await api.call('POST', `/security-log/${entryId}/report`);
    return { reported: entryId };
  },
  renewsSignIn: true,
};
