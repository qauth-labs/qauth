import type { AdminOperationDefinition } from '../../helpers/admin-operations';

/**
 * THE SERVER-INFO OPERATION OF THE ADMIN API (ADR-020 §3, ADR-019 Decision 7,
 * issue #677).
 *
 * `serverInfo.get` answers what the admin console's server-info screen shows
 * about the whole deployment: the release, the deployment switches, the
 * resources that take an agent's token only as Bearer and the experimental
 * features that are on. A read: it needs `serverInfo.read`,
 * which the catalog gives every built-in role, so `qauth:admin:read` is
 * enough. The permission is operator-realm only (`operatorRealmOnly`): the
 * answer describes the whole deployment, and a realm-local admin manages only
 * their own realm (ADR-020 §3, amended 2026-10-22), so a realm-local admin's
 * call is refused before the handler reads anything.
 *
 * Kept apart from the routes, as every area's definitions are: the registry
 * imports this module.
 */

/** The ids of the server-info operations. */
export const SERVER_INFO_OPERATION_IDS = Object.freeze({
  get: 'serverInfo.get',
} as const);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const SERVER_INFO_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: SERVER_INFO_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['serverInfo.read'],
      description:
        "Read what describes the whole deployment: the QAuth release it runs, its deployment switches, the resources that take an agent's token only as Bearer and the experimental features it turns on. An operator-realm admin's read only.",
    },
  ]);
