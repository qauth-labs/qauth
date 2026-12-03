import type { AdminOperationDefinition } from '../../helpers/admin-operations';

/**
 * THE EVENT OPERATION OF THE ADMIN API (ADR-018 §3, ADR-019 Decisions 7 and
 * 8, ADR-020 §4, issue #539).
 *
 * `events.list` reads a realm's events from a cursor, in the order they can
 * no longer change, and answers the position to read on from. A read: it
 * needs `events.read`, which the catalog gives every built-in role
 * (`helpers/admin-permissions.ts`), so `qauth:admin:read` is enough. It
 * writes nothing but the audit row every admin call leaves.
 *
 * Kept apart from the routes, as every area's definitions are: the registry
 * imports this module.
 */

/** The ids of the event operations. */
export const EVENT_OPERATION_IDS = Object.freeze({
  list: 'events.list',
} as const);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const EVENT_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] = Object.freeze([
  {
    id: EVENT_OPERATION_IDS.list,
    class: 'read',
    effects: [],
    permissions: ['events.read'],
    description:
      "Read a realm's events from a cursor, oldest first, in the order they can no longer change, each as its event envelope with every secret masked, and the cursor to read on from, also when no newer event exists yet.",
  },
]);
