/**
 * The seed script's writes beside the realm-file import (issue #533), from
 * the database library, for the auth server's seed command
 * (`db:seed-oauth-clients`): an app may not import `@qauth-labs/infra-db`
 * itself. Each takes the command's transaction.
 */
export {
  type CimdGrantResult,
  type ResourceSeedResult,
  seedCimdClientGrant,
  seedProtectedResource,
  seedSystemClient,
  type SystemClientResult,
  unusableSecretHash,
} from '@qauth-labs/infra-db/seed';
export { isCimdClientIdShape } from '@qauth-labs/infra-db/seed-manifest';
export { describeSystemClientResult } from '@qauth-labs/infra-db/system-client';
