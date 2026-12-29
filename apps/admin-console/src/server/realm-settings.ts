import { failureOf, type ListFailure } from './administration';
import {
  loadConsoleView,
  type RealmSummary,
  requireSignedIn,
} from './console-data';

/**
 * WHAT THE REALM SETTINGS SCREENS LOAD (#695, ADR-020 §5), on the server only,
 * as the other signed-in pages do (`console-data.ts`): the policies of the
 * realm the pages act on, as `realms.get` represents them. Every setting is
 * there, each at its value or its default; a secret only as whether it is set
 * (`mail.smtp.passwordSet`), never its value.
 *
 * The sign-in screens (#696) also show what the realm holds read-only: its
 * passkey relying party, and the deployment's bot challenge provider.
 *
 * Each screen edits some of them, and saves a change through the step-up
 * function (`step-up.ts`): the admin API's preview first, the diff, then
 * `realms.policies.update` with the ETag the preview read.
 */

/** The realm policies as the admin API represents them: groups of settings, by name. */
export type RealmPolicyDocument = Readonly<Record<string, unknown>>;

/**
 * What the realm shows read-only beside its policies (#696): the passkey
 * relying party and the deployment's bot challenge provider. `null` for a
 * fact the admin API did not give.
 */
export interface RealmSignInFacts {
  readonly passkeyRelyingParty: {
    /** The RP ID, or `null` while the realm has none. */
    readonly domain: string | null;
    /** When the first passkey locked it (RFC 3339), or `null`. */
    readonly lockedAt: string | null;
  } | null;
  readonly botChallenge: {
    readonly provider: string;
    readonly hostedName: string | null;
  } | null;
}

/** The admin's view of the realm's policies. */
export type RealmPoliciesView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly policies: RealmPolicyDocument;
      readonly facts: RealmSignInFacts;
    }
  | ListFailure;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const stringOrNull = (value: unknown): string | null =>
  typeof value === 'string' ? value : null;

/** The read-only facts of a realm representation, each `null` when it is not there. */
export function signInFactsOf(realm: unknown): RealmSignInFacts {
  const relyingParty = isRecord(realm)
    ? realm['passkeyRelyingParty']
    : undefined;
  const challenge = isRecord(realm) ? realm['botChallenge'] : undefined;
  return {
    passkeyRelyingParty: isRecord(relyingParty)
      ? {
          domain: stringOrNull(relyingParty['domain']),
          lockedAt: stringOrNull(relyingParty['lockedAt']),
        }
      : null,
    botChallenge:
      isRecord(challenge) && typeof challenge['provider'] === 'string'
        ? {
            provider: challenge['provider'],
            hostedName: stringOrNull(challenge['hostedName']),
          }
        : null,
  };
}

/** The policies of the realm the pages act on (`realms.get`). */
export async function loadRealmPolicies(): Promise<RealmPoliciesView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  try {
    const realm = await admin.realms.get({
      path: { realmId: view.selected.id },
    });
    const policies: unknown = realm.data.policies;
    return {
      kind: 'shown',
      realm: view.selected,
      policies:
        typeof policies === 'object' &&
        policies !== null &&
        !Array.isArray(policies)
          ? (policies as RealmPolicyDocument)
          : {},
      facts: signInFactsOf(realm.data),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the realm policies');
  }
}
