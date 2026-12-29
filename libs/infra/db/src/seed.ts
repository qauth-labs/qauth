/**
 * What the seed script (`db:seed-oauth-clients`, issue #533) writes beside
 * the realm-file import, for the auth server's seed command, which reaches it
 * through `@qauth-labs/fastify-plugin-db`: an app may not import this library.
 *
 * The import plans and applies a file's `policies` and `clients`. It does not
 * plan `cimd_clients`, `resources` or `system_client` yet, so the seed applies
 * those as it always did, each entry converged on the file. Each function here
 * takes the caller's transaction, so the entry commits with the rest of the
 * run, or rolls back with it: the appliers only open a transaction on the
 * handle they get, and on a transaction that opens a savepoint.
 */
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';

import {
  provisionSystemClient,
  type SystemClientResult,
  type SystemClientSpec,
} from './lib/system-client/provision';
import {
  applyCimdClientGrant,
  type CimdGrantResult,
} from './scripts/cimd-client-grants';
import {
  applyResourceEntry,
  type ResourceSeedResult,
} from './scripts/protected-resource-seed';
import type { CimdClientSpec, ResourceSpec } from './scripts/seed-manifest';
import type { DbTransaction } from './types';

export { unusableSecretHash } from './lib/unusable-secret-hash';
export type { CimdGrantResult, ResourceSeedResult, SystemClientResult };

/** Any drizzle node-postgres database, as the appliers take one. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type OperatorDb = NodePgDatabase<any>;

/** `tx` as the appliers take a database: they call only its `transaction`. */
const asDatabase = (tx: DbTransaction): OperatorDb =>
  tx as unknown as OperatorDb;

/**
 * Converge one `cimd_clients` entry (#770) in `tx`: the client's `scopes`,
 * `client_credentials_scopes` and `audience`, nothing else.
 */
export function seedCimdClientGrant(
  tx: DbTransaction,
  realmId: string,
  spec: CimdClientSpec
): Promise<CimdGrantResult> {
  return applyCimdClientGrant(asDatabase(tx), realmId, spec);
}

/** Converge the realm's registration of one `resources` entry (#1087) in `tx`. */
export function seedProtectedResource(
  tx: DbTransaction,
  realmId: string,
  spec: ResourceSpec
): Promise<ResourceSeedResult> {
  return applyResourceEntry(asDatabase(tx), realmId, spec);
}

/** Provision the system client of the realm named `realm` from `system_client` (#631) in `tx`. */
export function seedSystemClient(
  tx: DbTransaction,
  realm: string,
  spec: SystemClientSpec
): Promise<SystemClientResult> {
  return provisionSystemClient(asDatabase(tx), realm, spec);
}
