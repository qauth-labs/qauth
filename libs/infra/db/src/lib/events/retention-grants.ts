import { quoteRoleName, type TablePrivilege } from '../role-grants';

/**
 * Database grants for the retention role (ADR-019 Decision 7, ADR-020 §3,
 * issue #536).
 *
 * No role holds `DELETE` on `events`. The retention role alone executes
 * `events_delete_expired` (migration 0145), which deletes only rows whose
 * retention has ended, admin rows never before 90 days, and moves the chain's
 * anchor. It holds:
 *
 * - `events`: `SELECT`, to find the realms that have events and check the
 *   admin rows it deletes against the chain. A row's deliveries go with it
 *   through the foreign key's `ON DELETE CASCADE`, which Postgres runs as the
 *   owner of `event_deliveries`, so the role needs no grant to delete them.
 * - `event_chain_anchors`: `SELECT`, for the hash the oldest admin row left
 *   follows.
 * - `event_deliveries` and `event_delivery_positions`: `SELECT`, to tell
 *   which events every enabled destination has finished.
 * - `realms`: `SELECT` on the id and the two retention columns only.
 *
 * QAuth creates no database users: the operator does. The grants map of #498
 * (`database-users/grants-map.ts`) gives these grants to the `delivery` role,
 * which runs the retention job. While every role connects as one user, the one
 * database user owns the tables and can delete rows; the hash chain and its
 * anchor show a removed admin row.
 */
export const EVENT_RETENTION_GRANTS: Readonly<
  Record<string, readonly TablePrivilege[]>
> = Object.freeze({
  events: Object.freeze(['SELECT'] as const),
  event_chain_anchors: Object.freeze(['SELECT'] as const),
  event_deliveries: Object.freeze(['SELECT'] as const),
  event_delivery_positions: Object.freeze(['SELECT'] as const),
});

/** The columns of `realms` the retention role may read: a realm's retention. */
export const EVENT_RETENTION_REALM_COLUMNS: readonly string[] = Object.freeze([
  'id',
  'user_event_retention_days',
  'admin_event_retention_days',
]);

/** The functions the retention role executes, by the signature `GRANT` spells. */
export const EVENT_RETENTION_FUNCTIONS: readonly string[] = Object.freeze([
  '"events_delete_expired"(uuid, text, bigint, xid8, bigint, integer, bigint[])',
]);

/**
 * The statements that give `role` exactly {@link EVENT_RETENTION_GRANTS} on
 * those tables, `SELECT` on {@link EVENT_RETENTION_REALM_COLUMNS} and
 * `EXECUTE` on {@link EVENT_RETENTION_FUNCTIONS}: they first revoke
 * whatever else the role held on those tables (a table's `REVOKE ALL` takes
 * its column privileges too), so running them again gives the same grants,
 * and takes what an earlier release's statements gave.
 *
 * They are for a role of its own that runs the job. Run for the `delivery`
 * role they take the writes of its queue, which `eventDeliveryGrantStatements`
 * gives: that role gets both from the grants map (`db:grants`).
 *
 * @param role - An existing database role, as the operator named it.
 */
export function eventRetentionGrantStatements(role: string): string[] {
  const grantee = quoteRoleName(role, 'eventRetentionGrantStatements');
  const tables = Object.entries(EVENT_RETENTION_GRANTS);
  const columns = EVENT_RETENTION_REALM_COLUMNS.map(
    (column) => `"${column}"`
  ).join(', ');
  return [
    ...tables.map(
      ([table]) => `REVOKE ALL ON TABLE "${table}" FROM ${grantee}`
    ),
    `REVOKE ALL ON TABLE "realms" FROM ${grantee}`,
    ...tables.map(
      ([table, privileges]) =>
        `GRANT ${privileges.join(', ')} ON TABLE "${table}" TO ${grantee}`
    ),
    `GRANT SELECT (${columns}) ON TABLE "realms" TO ${grantee}`,
    `GRANT EXECUTE ON FUNCTION ${EVENT_RETENTION_FUNCTIONS.join(', ')} TO ${grantee}`,
  ];
}
