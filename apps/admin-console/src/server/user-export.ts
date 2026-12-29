import { AdminApiError } from '@qauth-labs/admin';
import { isRedirect } from '@tanstack/react-router';

import { SIGNED_OUT_PATH } from './console-auth';
import {
  isSignedOut,
  loadConsoleView,
  logged,
  requireSignedIn,
} from './console-data';
import { errorResponse } from './error-document';
import { exportFileName } from './user-export-path';

/**
 * AN ACCOUNT'S DATA AS A FILE (#699, ADR-020 §3): `GET /users/<id>/export`,
 * the download the account's page links to (`download`, so it works without
 * JavaScript). The console asks the admin API for the account's export
 * (`users.export`), in the realm the pages act on (`?realm=`), as the
 * signed-in admin, and answers it as a JSON file, `no-store`. The export holds
 * no secret: the admin API reads none (no password hash, one-time password
 * secret, key, recovery code or link).
 *
 * The file is a read of personal data, so it is served only to a request the
 * browser says it made from the console's own pages or by the admin's own
 * hand: `Sec-Fetch-Site` is `same-origin`, or `none` for an address the admin
 * typed. A link on another site that points here gets `403`, and no read is
 * made for it.
 */

/** Whether the browser made `request` from the console's own pages, or the admin typed it. */
function fromOwnPagesOrTyped(request: Request): boolean {
  const site = request.headers.get('sec-fetch-site');
  return site === 'same-origin' || site === 'none';
}

const seeOther = (location: string) =>
  new Response(null, {
    status: 303,
    headers: { location, 'cache-control': 'no-store' },
  });

/**
 * Answer `GET /users/<userId>/export`: the account's export as a JSON file, or
 * the not-found page for an account the realm does not hold, or the
 * signed-out page's address for a request with no session.
 */
export async function answerUserExport(
  request: Request,
  userId: string,
  traceId: string,
  locale: string
): Promise<Response> {
  if (!fromOwnPagesOrTyped(request)) {
    return new Response('Forbidden.', {
      status: 403,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
      },
    });
  }
  try {
    const view = await loadConsoleView();
    const { admin } = await requireSignedIn();
    const answer = await admin.users.export({
      path: { realmId: view.selected.id, userId },
    });
    return new Response(`${JSON.stringify(answer.data, null, 2)}\n`, {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'content-disposition': `attachment; filename="${exportFileName(userId)}"`,
        'cache-control': 'no-store',
      },
    });
  } catch (error) {
    // No session, or one the admin API no longer takes: the signed-out page.
    if (isRedirect(error) || isSignedOut(error))
      return seeOther(SIGNED_OUT_PATH);
    // An account the realm does not hold, another realm's included, or one the admin may not
    // read: the same not-found page, which says nothing of which.
    if (
      error instanceof AdminApiError &&
      (error.status === 403 || error.status === 404)
    ) {
      return errorResponse('not-found', 404, traceId, locale);
    }
    logged(error, 'the console could not read the account’s export');
    return errorResponse('unavailable', 502, traceId, locale);
  }
}
