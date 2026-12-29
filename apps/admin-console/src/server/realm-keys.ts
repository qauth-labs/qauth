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
import { currentRequest } from './request-context';

/**
 * WHAT THE KEYS SCREENS LOAD (#1510, ADR-019 Decisions 7 and 9, ADR-020
 * Appendix "Keys"), on the server only, as the other signed-in pages do
 * (`console-data.ts`): the realm's keys by purpose, with the JWKS it serves,
 * its hybrid-signing state and its rotation windows (`keys.list`), and one key
 * with its version, what its next rotation does and what its retirement would
 * end (`keys.get` and its ETag). The admin API answers a key's metadata alone,
 * never a private key, so neither page can show one.
 *
 * A rotation and a retirement name the key's version as the page read it
 * (`If-Match`), so a key that moved since is refused.
 */

/** The operations of a key's page: both are security operations, as the admin API document says. */
export const KEYS_OPERATIONS = ['keys.rotate', 'keys.retire'] as const;

/** A `kid` as the admin API takes one in a path: printable ASCII with no space. */
const KID_PATTERN = /^[\x21-\x7e]{1,255}$/;

/** A UUID, as the admin API names a realm-wide sign-out. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** What the change before this page load did, on a key's page (`?done=`). */
export type KeyDone = 'rotated' | 'retired';

/** The admin's view of the realm's keys. */
export type KeysView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly keys: AdminSchemas.AdminRealmKeys;
    }
  | ListFailure;

/** The admin's view of one key. */
export type KeyView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly key: AdminSchemas.AdminRealmKeyDetail;
      /** The key's version, which a rotation and a retirement name; `null` when the admin API gave none. */
      readonly etag: string | null;
      readonly done: KeyDone | null;
      /** The sign-out the retirement before this page load started (`?revocation=`). */
      readonly revocationId: string | null;
      readonly security: SecurityMap;
    }
  /** The realm holds no key with this kid: unknown, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** The realm-wide sign-out `?revocation=` names: a UUID, lowercased, or `null`. */
export function revocationIdOf(
  params: URLSearchParams | undefined
): string | null {
  const value = params?.get('revocation') ?? null;
  return value !== null && UUID_PATTERN.test(value)
    ? value.toLowerCase()
    : null;
}

/** The realm's keys (`keys.list`): one document, never paged. */
export async function loadKeys(): Promise<KeysView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  try {
    const answer = await admin.keys.list({
      path: { realmId: view.selected.id },
    });
    return { kind: 'shown', realm: view.selected, keys: answer.data };
  } catch (error) {
    return failureOf(error, 'the console could not read the keys');
  }
}

/** One key of the realm (`keys.get`) with its version. Another realm's key is not found. */
export async function loadKey(kid: string): Promise<KeyView> {
  const view = await loadConsoleView();
  if (!KID_PATTERN.test(kid)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const params = currentRequest().url?.searchParams;
  try {
    const answer = await admin.keys.get({
      path: { realmId: view.selected.id, kid },
    });
    const done = params?.get('done');
    return {
      kind: 'shown',
      realm: view.selected,
      key: answer.data,
      etag: answer.etag ?? null,
      done: done === 'rotated' || done === 'retired' ? done : null,
      revocationId: done === 'retired' ? revocationIdOf(params) : null,
      security: securityOf(KEYS_OPERATIONS),
    };
  } catch (error) {
    // The realm selector offers only realms the admin reaches: a 404 here is the key's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the key');
  }
}
