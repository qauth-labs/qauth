import { SessionError } from '@qauth-labs/node';
import { redirect } from '@tanstack/react-router';

import {
  type ConsoleSessions,
  SESSION_END_ACTION,
  sessionEndInputOf,
  SESSIONS_END_ALL_ACTION,
  SESSIONS_END_OTHERS_ACTION,
  SESSIONS_SHOWN,
  sessionsOf,
} from '../components/sessions-data';
import { type AccountAction, SignInRenewalNeeded } from './account-actions';
import { type AccountApi, AccountApiError, accountApiOf } from './account-api';
import { SIGNED_OUT_PATH } from './console-auth';
import { requireSignedIn } from './console-data';
import { currentRequest } from './request-context';

export {
  SESSION_END_ACTION,
  SESSIONS_END_ALL_ACTION,
  SESSIONS_END_OTHERS_ACTION,
};

/**
 * THE SESSIONS SECTION'S DATA AND ITS CHANGES (#688, ACC-06; ADR-017
 * Decision 8, ADR-020 §3): what `/sessions` reads of the account API
 * (`account.sessions.list`), and the three ways it ends sessions
 * (`account.sessions.delete`, `account.sessions.endAll`), all on the
 * console's server. None needs a recent sign-in: ending a session only takes
 * access away, and the account API asks for none.
 */

/**
 * The signed-in person's sessions, from the account API, on the server: one
 * page, the most recently used first. A session that ended, or a token the
 * API no longer takes, sends the browser to the signed-out page; any other
 * failure fails the route, whose error state names the request's trace id
 * and whose cause goes to the log.
 */
export async function loadSessions(): Promise<ConsoleSessions> {
  const person = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  let data: unknown;
  try {
    ({ data } = await accountApiOf(person.session, settings.accountApiUrl).call(
      'GET',
      `/sessions?limit=${SESSIONS_SHOWN}`
    ));
  } catch (error) {
    if (error instanceof SessionError) throw redirect({ to: SIGNED_OUT_PATH });
    if (error instanceof AccountApiError && error.status === 401) {
      throw redirect({ to: SIGNED_OUT_PATH });
    }
    throw error;
  }
  const sessions = sessionsOf(data, person.session.sid);
  if (sessions === undefined) {
    throw new Error(
      'the account API answered sessions the console cannot read'
    );
  }
  return sessions;
}

/** The most pages "sign out everywhere else" reads to find the token's own session. */
const MAX_PAGES = 10;

/**
 * Whether the account API marks one of the person's sessions as the one the
 * token came through: only then does `keepCurrent` keep it. A refreshed
 * access token names no session, and the API would end every session.
 */
async function tokenNamesSession(api: AccountApi): Promise<boolean> {
  let cursor: string | null = null;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const query: string =
      cursor === null ? '' : `&cursor=${encodeURIComponent(cursor)}`;
    const { data } = await api.call(
      'GET',
      `/sessions?limit=${SESSIONS_SHOWN}${query}`
    );
    const sessions = sessionsOf(data);
    if (sessions === undefined) {
      throw new Error(
        'the account API answered sessions the console cannot read'
      );
    }
    if (sessions.items.some((session) => session.current)) return true;
    const next = (data as { readonly nextCursor: unknown }).nextCursor;
    if (typeof next !== 'string') return false;
    cursor = next;
  }
  return false;
}

/**
 * End one of the person's sessions (`account.sessions.delete`): its cookie
 * stops working at the realm, the refresh tokens its sign-in started end,
 * and each app it signed in to with a back-channel logout URI is told. A
 * session that has ended already, or is not the person's, is refused
 * `not_found`.
 */
export const SESSION_END: AccountAction = {
  input: sessionEndInputOf,
  async run(api, input) {
    const { sessionId } = input as { readonly sessionId: string };
    await api.call('DELETE', `/sessions/${sessionId}`);
    return { ended: sessionId };
  },
};

/**
 * Sign out everywhere but this browser (`account.sessions.endAll` with
 * `keepCurrent`): every other session ends, each app with a session is told,
 * and every refresh token of the account ends, the console's own too, so the
 * runner renews the console's sign-in once it is done (`renewsSignIn`), as
 * the realm's session, which stays, answers at once.
 *
 * The API keeps the session the access token names in its `sid`. A
 * refreshed token names none, and the API would end this browser's session
 * too: so when the API marks no session as the token's, the action asks for
 * a new sign-in first ({@link SignInRenewalNeeded}), whose token does.
 */
export const SESSIONS_END_OTHERS: AccountAction = {
  async run(api) {
    if (!(await tokenNamesSession(api))) throw new SignInRenewalNeeded();
    await api.call('POST', '/sessions/end-all', { keepCurrent: true });
    return null;
  },
  renewsSignIn: true,
};

/**
 * Sign out everywhere, this browser too (`account.sessions.endAll`): every
 * session of the person ends, each app with a session is told, and every
 * refresh token of the account ends, the console's own too. The page then
 * signs the browser out of the console (`POST /auth/logout`).
 */
export const SESSIONS_END_ALL: AccountAction = {
  async run(api) {
    await api.call('POST', '/sessions/end-all', { keepCurrent: false });
    return null;
  },
};
