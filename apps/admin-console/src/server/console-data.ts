import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';
import { SessionError } from '@qauth-labs/node';
import { isRedirect, redirect } from '@tanstack/react-router';

import { SIGNED_OUT_PATH, type SignedInAdmin } from './console-auth';
import { currentRequest, type RequestContext } from './request-context';

/**
 * WHAT THE SIGNED-IN PAGES LOAD (#677), on the server only: each page is
 * rendered there, and the browser keeps what was loaded (the routes never
 * load again in the browser, and the console's links load whole pages). A
 * loader answers plain data: names, ids, the realm list and the check value
 * of the page's posts. No token, no key and no admin API client leaves the
 * server, since the page carries what a loader answers to the browser.
 */

/** A realm, as the shell names it. */
export interface RealmSummary {
  readonly id: string;
  readonly name: string;
  readonly issuer: string | null;
  readonly operator: boolean;
  /**
   * The live realm this realm is the paired sandbox of (ADR-019 Decision 11), or `null`: the
   * Sandbox/Live switch pairs the realms by it.
   */
  readonly sandboxOf: string | null;
}

/** What every signed-in page knows. */
export interface ConsoleView {
  /** What the console calls the admin, from the ID token; `null` when it gives no name. */
  readonly displayName: string | null;
  /** The admin's account id (the ID token's `sub`), which a list of admins marks as theirs; `null` when the session has none. */
  readonly subject: string | null;
  /** The check value of the page's posts: the sign-out form and the step-up function. */
  readonly csrf: string;
  /** The realm the console signs admins in to. */
  readonly realm: RealmSummary;
  /**
   * Whether the admin is an operator-realm admin: the realm the console
   * signs in to is the operator realm. Only then does the shell offer other
   * realms and the server info (ADR-020 §3).
   */
  readonly operator: boolean;
  /** The realms the realm selector offers: an operator-realm admin's list; a realm-local admin's own realm alone. */
  readonly realms: readonly RealmSummary[];
  /** The realm the pages act on: the one `?realm=` names among {@link realms}, else the console's own. */
  readonly selected: RealmSummary;
}

/** The most realms the selector lists: one page of `realms.list`. */
const REALM_LIST_LIMIT = 200;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Whether `error` is the admin API refusing a realm to this admin: 403, or 404 for one no grant covers. */
export function isRealmRefused(error: unknown): boolean {
  return (
    error instanceof AdminApiError &&
    (error.status === 403 || error.status === 404)
  );
}

function summaryOf(
  realm: Pick<
    AdminSchemas.AdminRealmSummary,
    'id' | 'name' | 'issuer' | 'operator' | 'sandboxOf'
  >
): RealmSummary {
  return {
    id: realm.id,
    name: realm.name,
    issuer: realm.issuer ?? null,
    operator: realm.operator === true,
    sandboxOf: realm.sandboxOf ?? null,
  };
}

/**
 * The signed-in admin of the request, or a redirect to the signed-out page.
 * A session whose refresh token was refused has ended: it reads as none.
 */
export async function requireSignedIn(): Promise<SignedInAdmin> {
  const { signedIn } = currentRequest();
  const admin = signedIn === undefined ? undefined : await signedIn();
  if (admin === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  return admin;
}

/** Whether `error` says the admin is signed out: the session ended, or the admin API refused its token. */
export function isSignedOut(error: unknown): boolean {
  return (
    (error instanceof SessionError &&
      (error.code === 'session_ended' || error.code === 'session_not_found')) ||
    (error instanceof AdminApiError && error.status === 401)
  );
}

/**
 * Throw the redirect to the signed-out page when `error` says the admin is signed out, and throw a
 * redirect on unchanged: a read inside the caller's own read threw it. Every other error is the
 * caller's to answer.
 */
export function throwIfSignedOut(error: unknown): void {
  if (isRedirect(error)) throw error;
  if (isSignedOut(error)) throw redirect({ to: SIGNED_OUT_PATH });
}

/** Log `error` under the request's trace id, by what it is, never by its message, which may quote a server. */
export function logged(error: unknown, what: string): unknown {
  const { log, traceId } = currentRequest();
  log('error', what, {
    traceId,
    error: error instanceof Error ? error.name : 'a non-error value',
    ...(error instanceof AdminApiError
      ? {
          status: error.status,
          code: error.code,
          upstreamTraceId: error.traceId,
        }
      : {}),
  });
  return error;
}

/** Each request's console view, read once however many of its routes ask. */
const viewsOfRequests = new WeakMap<RequestContext, Promise<ConsoleView>>();

/**
 * The console every signed-in page shows: the admin, their realm and, for an
 * operator-realm admin, the realms they may pick. Read once a request: the
 * layout route and the page ask for it at the same time.
 */
export function loadConsoleView(): Promise<ConsoleView> {
  const context = currentRequest();
  let view = viewsOfRequests.get(context);
  if (view === undefined) {
    view = readConsoleView();
    viewsOfRequests.set(context, view);
  }
  return view;
}

async function readConsoleView(): Promise<ConsoleView> {
  const signedIn = await requireSignedIn();
  const { settings, url } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  const { admin } = signedIn;
  try {
    let realm: RealmSummary;
    try {
      realm = summaryOf(
        (await admin.realms.get({ path: { realmId: settings.realmId } })).data
      );
    } catch (error) {
      if (!isRealmRefused(error)) throw error;
      // The admin may not read the console's realm: a grant without
      // realms.read on it (403), or an operator-realm admin whose grants name
      // other realms alone (404, which no realm-local admin gets on their own
      // realm). The settings say what the page shows of it.
      realm = {
        id: settings.realmId,
        name: new URL(settings.issuer).host,
        issuer: settings.issuer,
        operator: error instanceof AdminApiError && error.status === 404,
        sandboxOf: null,
      };
    }
    let realms: readonly RealmSummary[] = [realm];
    // Whether the list holds every realm the admin may pick, or its first page alone.
    let whole = true;
    if (realm.operator) {
      try {
        const page = await admin.realms.list({
          path: { realmId: realm.id },
          query: { limit: REALM_LIST_LIMIT },
        });
        realms = page.data.items.map(summaryOf);
        whole = page.data.nextCursor === null;
        if (!realms.some((entry) => entry.id === realm.id))
          realms = [realm, ...realms];
      } catch (error) {
        // A grant without realms.read on the operator realm, or none on it: its own realm alone.
        if (!isRealmRefused(error)) throw error;
      }
    }
    const wanted = url?.searchParams.get('realm')?.toLowerCase();
    let selected = realms.find((entry) => entry.id === wanted);
    if (
      selected === undefined &&
      realm.operator &&
      wanted !== undefined &&
      UUID.test(wanted)
    ) {
      // A realm the list does not hold: past its first page, or the one an
      // operator-realm admin's grants name when they cannot list realms.
      try {
        selected = summaryOf(
          (await admin.realms.get({ path: { realmId: wanted } })).data
        );
        realms = [...realms, selected];
      } catch (error) {
        if (!isRealmRefused(error)) throw error;
      }
    }
    selected ??= realm;
    if (!whole) realms = await withPairOf(admin, selected, realms);
    return {
      displayName: signedIn.displayName,
      subject: signedIn.session.sub ?? null,
      csrf: signedIn.csrf,
      realm,
      operator: realm.operator,
      realms,
      selected,
    };
  } catch (error) {
    throwIfSignedOut(error);
    throw logged(error, 'the console could not read the realm');
  }
}

/**
 * `realms`, with the realm `selected` is paired with when the list's first page left it out
 * (#707): the live realm of a sandbox, or a live realm's sandbox, which only `realms.get` names.
 * The Sandbox/Live switch and the promotion read the pair from the realms the admin may pick.
 */
async function withPairOf(
  admin: SignedInAdmin['admin'],
  selected: RealmSummary,
  realms: readonly RealmSummary[]
): Promise<readonly RealmSummary[]> {
  if (realms.some((entry) => entry.sandboxOf === selected.id)) return realms;
  try {
    const pairedId =
      selected.sandboxOf ??
      (await admin.realms.get({ path: { realmId: selected.id } })).data.sandbox;
    if (pairedId === null || realms.some((entry) => entry.id === pairedId))
      return realms;
    const paired = summaryOf(
      (await admin.realms.get({ path: { realmId: pairedId } })).data
    );
    return [...realms, paired];
  } catch (error) {
    // A pair the admin may not read is no pair of theirs.
    if (!isRealmRefused(error)) throw error;
    return realms;
  }
}

/** The server info as the screen shows it. */
export type ServerInfoView =
  | { readonly kind: 'shown'; readonly info: AdminSchemas.AdminServerInfo }
  /** A realm-local admin: the server info describes the whole deployment (ADR-020 §3). */
  | { readonly kind: 'operator-only' }
  /** An operator-realm admin whose role or token does not allow reading it. */
  | { readonly kind: 'refused' }
  /** The admin API refused or failed: the trace id to quote. */
  | { readonly kind: 'failed'; readonly traceId: string | null };

/**
 * The server info of the deployment (`serverInfo.get`), for an operator-realm
 * admin. A realm-local admin is not asked for it: the admin API refuses it to
 * them, and the screen says so.
 */
export async function loadServerInfo(): Promise<ServerInfoView> {
  const { operator } = await loadConsoleView();
  if (!operator) return { kind: 'operator-only' };
  const signedIn = await requireSignedIn();
  const { settings } = currentRequest();
  if (settings === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  try {
    const answer = await signedIn.admin.serverInfo.get({
      path: { realmId: settings.realmId },
    });
    return { kind: 'shown', info: answer.data };
  } catch (error) {
    throwIfSignedOut(error);
    logged(error, 'the console could not read the server info');
    // An operator-realm admin may still lack serverInfo.read, the token
    // qauth:admin:read, or any grant on the operator realm (404).
    if (isRealmRefused(error)) return { kind: 'refused' };
    return {
      kind: 'failed',
      traceId: error instanceof AdminApiError ? (error.traceId ?? null) : null,
    };
  }
}
