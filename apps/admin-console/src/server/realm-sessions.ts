import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';

import {
  failureOf,
  type ListFailure,
  type SecurityMap,
  securityOf,
} from './administration';
import {
  loadConsoleView,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { revocationIdOf } from './realm-keys';
import { currentRequest } from './request-context';

/**
 * WHAT THE REALM SESSIONS SCREEN LOADS (#1510, ADR-020 Appendix "Active
 * sessions"), on the server only, as the other signed-in pages do
 * (`console-data.ts`): a page of the realm's live sessions, or of its ended
 * ones with where each client's back-channel logout stands
 * (`realms.sessions.list`), and how far a sign-out of the realm is
 * (`realms.sessionRevocations.get`), which `?revocation=` names.
 */

/** The operations of the screen. */
export const REALM_SESSIONS_OPERATIONS = ['realms.sessions.revokeAll'] as const;

/** The sessions one page shows: each names its clients, so fewer than the other lists' pages. */
export const SESSIONS_PAGE = 50;

/** The sessions the screen shows: the live ones, or the ended ones (`?state=ended`). */
export type SessionState = AdminSchemas.AdminRealmSession['state'];

/** A sign-out of the realm, as the page read it. */
export type RealmSignOutView =
  | {
      readonly kind: 'shown';
      readonly signOut: AdminSchemas.AdminRealmSessionRevocation;
    }
  /** The realm holds no such sign-out: unknown, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** The admin's view of the realm's sessions. */
export type RealmSessionsView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly state: SessionState;
      readonly sessions: readonly AdminSchemas.AdminRealmSession[];
      readonly nextCursor: string | null;
      readonly firstPage: boolean;
      /** The sign-out `?revocation=` names, or `null` when it names none. */
      readonly signOut: RealmSignOutView | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(params: URLSearchParams | undefined): string | undefined {
  const cursor = params?.get('cursor');
  return cursor !== null &&
    cursor !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(cursor)
    ? cursor
    : undefined;
}

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** One sign-out of the realm; a refusal or a failure is its own, and the list is still shown. */
async function signOutOf(
  admin: Admin,
  realmId: string,
  revocationId: string
): Promise<RealmSignOutView> {
  try {
    const answer = await admin.realms.sessionRevocations.get({
      path: { realmId, revocationId },
    });
    return { kind: 'shown', signOut: answer.data };
  } catch (error) {
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the realm’s sign-out');
  }
}

/** A page of the realm's sessions, live or ended, and the sign-out the address names. */
export async function loadRealmSessions(): Promise<RealmSessionsView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const params = currentRequest().url?.searchParams;
  const realmId = view.selected.id;
  const state: SessionState =
    params?.get('state') === 'ended' ? 'ended' : 'live';
  const cursor = cursorOf(params);
  const revocationId = revocationIdOf(params);
  try {
    // The sign-out first: the list then shows what is left at or after that moment.
    const signOut =
      revocationId === null
        ? null
        : await signOutOf(admin, realmId, revocationId);
    const page = await admin.realms.sessions.list({
      path: { realmId },
      query: {
        limit: SESSIONS_PAGE,
        state,
        ...(cursor === undefined ? {} : { cursor }),
      },
    });
    return {
      kind: 'shown',
      realm: view.selected,
      state,
      sessions: page.data.items,
      nextCursor: page.data.nextCursor,
      firstPage: cursor === undefined,
      signOut,
      security: securityOf(REALM_SESSIONS_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the realm’s sessions');
  }
}
