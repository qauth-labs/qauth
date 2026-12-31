import { quoteRoleName, type TablePrivilege } from '../role-grants';

/**
 * Database grants for the delivery role (ADR-019 Decisions 7 and 8, issue
 * #460).
 *
 * The delivery role reads the event store and keeps its own queue:
 *
 * - `events`: `SELECT` only, to read each realm's stream and the event a
 *   delivery sends. It writes one event, of a webhook subscription it
 *   disabled after too many failed events (`webhook.subscription_disabled`,
 *   #538), and only through `events_append_webhook_subscription_disabled`
 *   (migration 0094), an admin event whose chain it reads through the writer
 *   functions of migration 0033 (`EVENT_DELIVERY_FUNCTIONS`). It deletes no
 *   event here: only the retention job's grants delete (#536).
 * - `event_delivery_attempts`: `INSERT` only, the delivery history's row of
 *   each attempt, written in the statement that records the attempt (#538).
 * - `event_deliveries`: `SELECT`, `INSERT` and `UPDATE`, to write the
 *   fan-out's rows and claim and finish them. A row is deleted only with its
 *   event, by the retention job (#536), through the foreign key.
 * - `event_delivery_positions`: every row privilege, since the fan-out
 *   forgets the position of a realm that has no destination of a kind left.
 * - `ssf_streams`: `SELECT`, for the Shared Signals Framework route (#410)
 *   to list its streams and read the one it delivers to, the encrypted
 *   `authorization_header` included. The role asks the signer to decrypt
 *   that value; it holds no key.
 * - `ssf_stream_subjects`: `SELECT` on the event subject each subject stands
 *   for and whether it ended (`EVENT_DELIVERY_COLUMNS`), which the fan-out
 *   filters on. Not the
 *   subject as the receiver sent it, which may be an email address or a
 *   phone number.
 * - `ssf_poll_sets`: `SELECT` on how many SETs wait on a stream and until when
 *   (`EVENT_DELIVERY_COLUMNS`), which tells it a full one. It keeps the SET it
 *   signed for a poll stream's receiver (#1659) through `ssf_poll_sets_store`
 *   (migration 0143) alone, reads none back and deletes none.
 * - `realms` and `oauth_clients`: `SELECT` on the columns that say whether a
 *   stream may receive events (`EVENT_DELIVERY_COLUMNS`): the realm's SSF
 *   switch, and whether its receiver is enabled, not suspended and still
 *   holds the `ssf:stream` scope; and the realm's issuer, the `iss` of the
 *   `iss_sub` subject identifier a SET names a user by (#540). For the
 *   back-channel logout route (#624), a client's identity (`realm_id`,
 *   `client_id`), its back-channel logout metadata, the algorithm its logout
 *   tokens are signed with (`id_token_signed_response_alg`, #1241), and its
 *   realm's name, which the egress allowlist's entries name.
 * - `webhook_subscriptions`: `SELECT` on the columns the webhook route
 *   (#538) lists and delivers to (`EVENT_DELIVERY_COLUMNS`): where, which
 *   events, and whether it is enabled. Not its secret reference, its
 *   description or who created it. It changes a subscription only through
 *   `webhook_subscriptions_record_delivery` (migration 0094), which counts
 *   its failed events and disables it.
 *
 * Nothing else: no key table, no session or token table. The role holds no
 * private key (ADR-019 Decision 9); it asks the signer to sign.
 *
 * QAuth creates no database users: the operator does. The grants map of #498
 * (`database-users/grants-map.ts`) gives the `delivery` role these grants,
 * which `db:grants` and the migration runner apply to its user.
 */
export const EVENT_DELIVERY_GRANTS: Readonly<
  Record<string, readonly TablePrivilege[]>
> = Object.freeze({
  events: Object.freeze(['SELECT'] as const),
  event_deliveries: Object.freeze(['SELECT', 'INSERT', 'UPDATE'] as const),
  event_delivery_positions: Object.freeze([
    'SELECT',
    'INSERT',
    'UPDATE',
    'DELETE',
  ] as const),
  event_delivery_attempts: Object.freeze(['INSERT'] as const),
  ssf_streams: Object.freeze(['SELECT'] as const),
});

/** The columns the delivery role may read of tables it reads only in part, by table. */
export const EVENT_DELIVERY_COLUMNS: Readonly<
  Record<string, readonly string[]>
> = Object.freeze({
  realms: Object.freeze(['id', 'ssf_transmitter_enabled', 'issuer', 'name']),
  oauth_clients: Object.freeze([
    'id',
    'enabled',
    'suspended',
    'scopes',
    'realm_id',
    'client_id',
    'backchannel_logout_uri',
    'backchannel_logout_uri_source',
    'backchannel_logout_session_required',
    'id_token_signed_response_alg',
  ]),
  ssf_stream_subjects: Object.freeze([
    'stream_id',
    'event_subject_type',
    'event_subject_id',
    'ended_at',
  ]),
  ssf_poll_sets: Object.freeze(['stream_id', 'expires_at']),
  webhook_subscriptions: Object.freeze([
    'id',
    'realm_id',
    'url',
    'event_types',
    'categories',
    'enabled',
  ]),
});

/**
 * The functions the delivery role executes, by the signature `GRANT` spells:
 * an admin event's chain head and the row its own transaction wrote
 * (migration 0033), for the event of a subscription it disabled, the webhook
 * route's count of a subscription's finished events, and the append of that
 * one event (migration 0094, #538), and keeping a SET a receiver polls for
 * (migration 0143, #1659).
 */
export const EVENT_DELIVERY_FUNCTIONS: readonly string[] = Object.freeze([
  '"events_admin_chain_head"(uuid)',
  '"events_own_row"(uuid)',
  '"webhook_subscriptions_record_delivery"(uuid, uuid, boolean, bigint, integer)',
  '"events_append_webhook_subscription_disabled"(uuid, uuid, varchar, varchar, bigint, varchar, varchar, jsonb, varchar, varchar, varchar, varchar, varchar, varchar, jsonb, smallint, bytea, bytea)',
  '"ssf_poll_sets_store"(uuid, uuid, text, jsonb, bigint, bigint)',
]);

/**
 * The statements that give `role` exactly {@link EVENT_DELIVERY_GRANTS} on
 * those tables, `SELECT` on {@link EVENT_DELIVERY_COLUMNS} and `EXECUTE` on
 * {@link EVENT_DELIVERY_FUNCTIONS}: they first
 * revoke whatever else the role held on them (a table's `REVOKE ALL` takes
 * its column privileges too), so running them again gives the same grants.
 *
 * @param role - An existing database role, as the operator named it.
 */
export function eventDeliveryGrantStatements(role: string): string[] {
  const grantee = quoteRoleName(role, 'eventDeliveryGrantStatements');
  const tables = Object.entries(EVENT_DELIVERY_GRANTS);
  const columns = Object.entries(EVENT_DELIVERY_COLUMNS);
  return [
    ...[...tables, ...columns].map(
      ([table]) => `REVOKE ALL ON TABLE "${table}" FROM ${grantee}`
    ),
    ...tables.map(
      ([table, privileges]) =>
        `GRANT ${privileges.join(', ')} ON TABLE "${table}" TO ${grantee}`
    ),
    ...columns.map(
      ([table, names]) =>
        `GRANT SELECT (${names.map((name) => `"${name}"`).join(', ')}) ON TABLE "${table}" TO ${grantee}`
    ),
    `GRANT EXECUTE ON FUNCTION ${EVENT_DELIVERY_FUNCTIONS.join(', ')} TO ${grantee}`,
  ];
}
