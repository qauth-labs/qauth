import { failureOf, type ListFailure } from './administration';
import { loadConsoleView, type RealmSummary, requireSignedIn } from './console-data';

/**
 * WHAT THE REALM SETTINGS SCREENS LOAD (#695, ADR-020 §5), on the server only,
 * as the other signed-in pages do (`console-data.ts`): the policies of the
 * realm the pages act on, as `realms.get` represents them. Every setting is
 * there, each at its value or its default; a secret only as whether it is set
 * (`mail.smtp.passwordSet`), never its value.
 *
 * Each screen edits some of them, and saves a change through the step-up
 * function (`step-up.ts`): the admin API's preview first, the diff, then
 * `realms.policies.update` with the ETag the preview read.
 */

/** The realm policies as the admin API represents them: groups of settings, by name. */
export type RealmPolicyDocument = Readonly<Record<string, unknown>>;

/** The admin's view of the realm's policies. */
export type RealmPoliciesView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly policies: RealmPolicyDocument;
    }
  | ListFailure;

/** The policies of the realm the pages act on (`realms.get`). */
export async function loadRealmPolicies(): Promise<RealmPoliciesView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  try {
    const realm = await admin.realms.get({ path: { realmId: view.selected.id } });
    const policies: unknown = realm.data.policies;
    return {
      kind: 'shown',
      realm: view.selected,
      policies:
        typeof policies === 'object' && policies !== null && !Array.isArray(policies)
          ? (policies as RealmPolicyDocument)
          : {},
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the realm policies');
  }
}
