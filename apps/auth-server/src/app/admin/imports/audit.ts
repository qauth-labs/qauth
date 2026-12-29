import type { AdminChange } from '../pipeline';
import type { AppliedImport } from './apply';
import { type ImportPlan, maskPathCredentials } from './plan';

/**
 * WHAT AN ADMIN AUDIT ROW HOLDS OF AN IMPORT (issues #531 and #533): the
 * admin API's apply and the seed script record a plan the same way. Kept
 * apart from the routes, so the seed script reads it without loading the
 * HTTP layer.
 */

/**
 * The plan as an audit row records it: as it shows (a URL's credentials
 * masked, a secret field only set or not set), each change with what it
 * was, and the clients given a secret, by `client_id`, never the secret.
 * Where it came from too (#555): the realm it targets and its source, which
 * for a promotion names the sandbox realm and the environment-bound paths
 * the admin selected, a URL's credentials in a path masked too, and how many
 * it withheld (the paths themselves name the sandbox's clients and URIs,
 * which stay the sandbox's).
 */
export function importRecordOf(
  plan: ImportPlan,
  clientsGivenASecret: readonly string[]
) {
  return {
    digest: plan.digest,
    realmId: plan.realmId,
    source: {
      type: plan.source.type,
      realmId: plan.source.realmId,
      select: plan.source.select.map(maskPathCredentials),
    },
    // How many, not which: a withheld path names the sandbox's own clients
    // and URIs, which a reader of the live realm's audit log may not read.
    withheldCount: plan.withheld.length,
    prune: plan.prune,
    class: plan.class,
    effects: [...plan.effects],
    permissions: [...plan.permissions],
    secretsToSet: [...plan.secretsToSet],
    warnings: [...plan.warnings],
    changes: plan.changes.map((change) => ({
      section: change.section,
      key: change.key,
      path: change.path,
      op: change.op,
      direction: change.direction,
      class: change.class,
      effects: [...change.effects],
      secret: change.secret,
      selected: change.selected,
      before: change.before,
      after: change.after,
    })),
    clientsGivenASecret: [...clientsGivenASecret],
  };
}

/** The `policies_version` the realm holds once `plan` is applied: one more when it changes a policy. */
export function policiesVersionAfter(plan: ImportPlan): number {
  const policies = plan.changes.some((change) => change.section === 'policies');
  return policies ? plan.baseVersion + 1 : plan.baseVersion;
}

/**
 * The audit row of an import the admin API applied: the plan as it shows,
 * each change with what it was, and the clients given a secret, by
 * `client_id`, never the secret.
 */
export function auditedImport(
  plan: ImportPlan,
  applied: AppliedImport
): AdminChange {
  return {
    change: {
      before: { policiesVersion: plan.baseVersion },
      after: {
        policiesVersion: policiesVersionAfter(plan),
        import: importRecordOf(
          plan,
          applied.createdClientSecrets.map(({ clientId }) => clientId)
        ),
      },
    },
    annotations: {},
  } as AdminChange;
}
