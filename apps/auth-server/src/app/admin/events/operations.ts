import type { AdminOperationDefinition } from '../../helpers/admin-operations';

/**
 * THE EVENT OPERATIONS OF THE ADMIN API (ADR-018 §3, ADR-019 Decisions 7 and
 * 8, ADR-020 §3 and §4, issues #539 and #706).
 *
 * `events.list` reads a realm's events from a cursor, in the order they can
 * no longer change, and answers the position to read on from.
 * `eventTypes.list` lists the event types of the registry, each with the
 * readable title an event viewer shows beside the raw type (#706), and
 * `eventRetention.get` how long the realm keeps each category of its events
 * and the oldest event of each it still holds (#706). All three are reads:
 * they need `events.read`, which the catalog gives every built-in role
 * (`helpers/admin-permissions.ts`), so `qauth:admin:read` is enough. They
 * write nothing but the audit row every admin call leaves, and no operation
 * changes or deletes an event: the admin log is append-only (ADR-019
 * Decision 7), and only the retention job deletes the oldest events.
 *
 * Kept apart from the routes, as every area's definitions are: the registry
 * imports this module.
 */

/** The ids of the event operations. */
export const EVENT_OPERATION_IDS = Object.freeze({
  list: 'events.list',
  listTypes: 'eventTypes.list',
  getRetention: 'eventRetention.get',
} as const);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const EVENT_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: EVENT_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['events.read'],
      description:
        "Read a realm's events from a cursor, oldest first, in the order they can no longer change, each as its event envelope with every secret masked, and the cursor to read on from, also when no newer event exists yet.",
    },
    {
      id: EVENT_OPERATION_IDS.listTypes,
      class: 'read',
      effects: [],
      permissions: ['events.read'],
      description:
        'List the event types QAuth records, each with its readable title, when QAuth emits it, its category and its severity.',
    },
    {
      id: EVENT_OPERATION_IDS.getRetention,
      class: 'read',
      effects: [],
      permissions: ['events.read'],
      description:
        'Read how many days a realm keeps its user events and its admin events, and the time of the oldest event of each that it still holds.',
    },
  ]);
