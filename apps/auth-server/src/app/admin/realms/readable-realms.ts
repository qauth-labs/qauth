import {
  grantCoversRealm,
  grantedPermissionIds,
  type LiveAdminGrant,
} from '../../helpers/admin-grant-rules';
import type { PermissionRegistry } from '../../helpers/admin-permissions';
import { effectivePermissions } from '../../helpers/admin-roles';
import type { RealmRow } from '../../helpers/request-realm';

/** The permission a realm's representation needs (`realms.get`, `realms.list`). */
const REALM_READ_PERMISSION = 'realms.read';

/**
 * The realms an operator-realm admin's `live` grants let it read (#694):
 * `'every'` when one of them covers every realm and gives `realms.read` under
 * the token's `scopes`, otherwise the realms such grants name. The realm list
 * shows no other realm, as the authority stage confirms no realm outside a
 * caller's grants (rule 3 of `resolveAdminAuthority`).
 */
export function readableRealms(
  live: readonly LiveAdminGrant[],
  issuerRealm: Pick<RealmRow, 'id' | 'isOperator'>,
  scopes: string | Iterable<string> | undefined,
  registry: PermissionRegistry
): 'every' | readonly string[] {
  const named = new Set<string>();
  for (const grant of live) {
    const reads = effectivePermissions(
      grantedPermissionIds(grant),
      scopes ?? [],
      registry
    ).has(REALM_READ_PERMISSION);
    if (!reads) continue;
    const target = grant.grant.targetRealmId;
    if (target === null) {
      // A grant on every realm covers any realm for an operator-realm account.
      if (grantCoversRealm(grant, issuerRealm, issuerRealm.id)) return 'every';
    } else if (grantCoversRealm(grant, issuerRealm, target)) {
      named.add(target);
    }
  }
  return [...named];
}
