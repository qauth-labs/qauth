/**
 * A realm drift check: is the realm still what its realm file in the
 * repository says? It plans an import of the file (a dry run, which changes
 * nothing) with `prune`, so the plan lists every difference both ways: what
 * the file would change, and what the realm holds that the file leaves out.
 * An empty plan means the realm matches the file.
 *
 * Planning and exporting are read operations, so a service account with the
 * `viewer` role runs this unattended. Applying a file is a security operation
 * that a human approves: `libs/sdk/admin/examples/ci-realm-import` is the job
 * that applies one.
 */
import type { AdminClient, AdminSchemas } from '@qauth-labs/admin';

/** What the check found. */
export interface DriftReport {
  /** Whether the realm matches the file. */
  readonly inSync: boolean;
  /** The plan's digest: the same file against the same realm gives the same one. */
  readonly digest: string;
  /** Each difference, one line apiece: `update clients/web redirect_uris`. */
  readonly differences: readonly string[];
  /** What the server said about the file without refusing it. */
  readonly warnings: readonly string[];
}

/** One difference of a plan, on one line. Values are left out: a log is no place for them. */
export function describeChange(change: AdminSchemas.AdminImportChange): string {
  const item =
    change.key === null ? change.section : `${change.section}/${change.key}`;
  return [change.op, item, change.path].filter((part) => part !== '').join(' ');
}

/** Plan the file against the realm, and say whether they differ. */
export async function checkRealmDrift(options: {
  readonly client: AdminClient;
  readonly realmId: string;
  /** The realm file, as JSON: what `realms.export` answers, committed to the repository. */
  readonly file: Record<string, unknown>;
}): Promise<DriftReport> {
  const { data: plan } = await options.client.realms.imports.plan({
    path: { realmId: options.realmId },
    body: { mode: 'dry-run', file: options.file, prune: true },
  });
  return {
    inSync: plan.changes.length === 0,
    digest: plan.digest,
    differences: plan.changes.map(describeChange),
    warnings: plan.warnings,
  };
}

/** The realm's configuration as a realm file, without a secret value: the file to commit. */
export async function exportRealm(options: {
  readonly client: AdminClient;
  readonly realmId: string;
}): Promise<AdminSchemas.AdminRealmFile> {
  const { data } = await options.client.realms.export({
    path: { realmId: options.realmId },
  });
  return data;
}
