import {
  getRequestHeader,
  setResponseHeader,
} from '@tanstack/react-start/server';

import {
  authServerClient,
  type CimdValidation,
  type Result,
} from '../auth-server-client';
import { UNAUTHENTICATED } from './clients';
import { readAccessToken } from './session.server';

/**
 * The answer to a validation another site started: a link to `/cimd?url=…`
 * opened from a page that is not the portal's. The page shows the URL in its
 * form and validates it once the developer presses Validate.
 */
export const OPENED_FROM_ANOTHER_SITE: Result<never> = {
  ok: false,
  error: {
    code: 'OPENED_FROM_ANOTHER_SITE',
    message:
      'This page was opened from another site. Press Validate to check this URL.',
    status: 403,
  },
};

/**
 * Whether the request that runs the validation was started by the portal
 * itself or typed by the developer: `Sec-Fetch-Site` is `same-origin` or
 * `none`, or absent where a browser does not send it. A navigation from
 * another site carries the session cookie (`SameSite=Lax`), so without this
 * any page could make the developer's session fetch a URL it names and spend
 * their validations.
 */
function startedHere(): boolean {
  const site = getRequestHeader('sec-fetch-site');
  return site === undefined || site === 'same-origin' || site === 'none';
}

/**
 * Server-only half of the CIMD validator page (#604): the developer's access
 * token is read from the portal's server-side session here and never reaches
 * the browser. The answer depends on the document as it is now, so it is
 * never cached. A validation another site started is not run
 * ({@link OPENED_FROM_ANOTHER_SITE}).
 */
export async function validateCimdHandler({
  data,
}: {
  data: { url: string };
}): Promise<Result<CimdValidation>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  if (!startedHere()) return OPENED_FROM_ANOTHER_SITE;
  return authServerClient.validateCimd(token, data.url);
}
