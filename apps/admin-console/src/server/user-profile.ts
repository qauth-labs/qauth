import { failureOf, readable } from './administration';
import { requireSignedIn } from './console-data';
import { loadRealmPolicies, type RealmPoliciesView } from './realm-settings';

/**
 * WHAT THE USER PROFILE SCREEN LOADS (#697, ADR-020 fork E), on the server
 * only: the realm's policies, whose `userProfile.fields` the screen edits, and
 * which of the schema's fields some account holds a value of, so that
 * removing one asks first. Removing a field deletes no value: its
 * `user_attributes` rows stay, and a field added again under its name reads
 * them.
 */

/**
 * Which fields of the stored schema hold a value on some account: their names,
 * or `null` when the console could not tell (the admin may not list the
 * realm's accounts, `users.read`, or the list failed), and the screen asks
 * before removing any field.
 */
export type StoredProfileValues = readonly string[] | null;

/** The admin's view of the realm's user profile schema. */
export type UserProfileView =
  | (Extract<RealmPoliciesView, { readonly kind: 'shown' }> & {
      readonly stored: StoredProfileValues;
    })
  | Exclude<RealmPoliciesView, { readonly kind: 'shown' }>;

/** The names of the fields of a stored `userProfile.fields`, as far as it holds names. */
export function profileFieldNames(
  policies: Readonly<Record<string, unknown>>
): string[] {
  const group = policies['userProfile'];
  const fields =
    typeof group === 'object' && group !== null && !Array.isArray(group)
      ? (group as Record<string, unknown>)['fields']
      : undefined;
  if (!Array.isArray(fields)) return [];
  return fields.flatMap((field: unknown) => {
    const name =
      typeof field === 'object' && field !== null
        ? (field as Record<string, unknown>)['name']
        : undefined;
    return typeof name === 'string' ? [name] : [];
  });
}

/**
 * The realm's policies, and which of its profile fields some account holds a
 * value of: one `users.list` of one account for each, filtered by the
 * attribute of the field's name (any source's: a value an upstream provider
 * wrote under the name counts too, so the screen asks rather than not).
 */
export async function loadUserProfileSettings(): Promise<UserProfileView> {
  const shown = await loadRealmPolicies();
  if (shown.kind !== 'shown') return shown;
  const { admin } = await requireSignedIn();
  const realmId = shown.realm.id;
  const stored = await readable(async () => {
    const names = profileFieldNames(shown.policies);
    const held = await Promise.all(
      names.map(async (name) => {
        const page = await admin.users.list({
          path: { realmId },
          query: { attribute: name, limit: 1 },
        });
        return page.data.items.length > 0 ? [name] : [];
      })
    );
    return held.flat();
  }).catch((error: unknown) => {
    // The screen still edits the schema: it asks before removing any field.
    failureOf(
      error,
      'the console could not tell which profile fields hold values'
    );
    return null;
  });
  return { ...shown, stored };
}
