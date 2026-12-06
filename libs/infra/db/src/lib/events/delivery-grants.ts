import { quoteRoleName, type TablePrivilege } from '../role-grants';

/**
 * Database grants for the delivery role (ADR-019 Decisions 7 and 8, issue
 * #460).
 *
 * The delivery role reads the event store and keeps its own queue:
 *
 * - `events`: `SELECT` only, to read each realm's stream and the event a
 *   delivery sends. It writes no event and deletes none.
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
 *   for (`EVENT_DELIVERY_COLUMNS`), which the fan-out filters on. Not the
 *   subject as the receiver sent it, which may be an email address or a
 *   phone number.
 * - `realms` and `oauth_clients`: `SELECT` on the columns that say whether a
 *   stream may receive events (`EVENT_DELIVERY_COLUMNS`): the realm's SSF
 *   switch, and whether its receiver is enabled, not suspended and still
 *   holds the `ssf:stream` scope; and the realm's issuer, the `iss` of the
 *   `iss_sub` subject identifier a SET names a user by (#540). For the
 *   back-channel logout route (#624), a client's identity (`realm_id`,
 *   `client_id`), its back-channel logout metadata, the algorithm its logout
 *   tokens are signed with (`id_token_signed_response_alg`, #1241), and its
 *   realm's name, which the egress allowlist's entries name.
 *
 * Nothing else: no key table, no session or token table. The role holds no
 * private key (ADR-019 Decision 9); it asks the signer to sign.
 *
 * QAuth creates no database users: the operator does. The grants map of #498
 * (`database-users/grants-map.ts`) gives the `delivery` role these grants,
 * which `db:grants` and the migration runner apply to its user.
 */
export const EVENT_DELIVERY_GRANTS: Readonly<Record<string, readonly TablePrivilege[]>> =
  Object.freeze({
    events: Object.freeze(['SELECT'] as const),
    event_deliveries: Object.freeze(['SELECT', 'INSERT', 'UPDATE'] as const),
    event_delivery_positions: Object.freeze(['SELECT', 'INSERT', 'UPDATE', 'DELETE'] as const),
    ssf_streams: Object.freeze(['SELECT'] as const),
  });

/** The columns the delivery role may read of tables it reads only in part, by table. */
export const EVENT_DELIVERY_COLUMNS: Readonly<Record<string, readonly string[]>> = Object.freeze({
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
  ssf_stream_subjects: Object.freeze(['stream_id', 'event_subject_type', 'event_subject_id']),
});

/**
 * The statements that give `role` exactly {@link EVENT_DELIVERY_GRANTS} on
 * those tables and `SELECT` on {@link EVENT_DELIVERY_COLUMNS}: they first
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
    ...[...tables, ...columns].map(([table]) => `REVOKE ALL ON TABLE "${table}" FROM ${grantee}`),
    ...tables.map(
      ([table, privileges]) => `GRANT ${privileges.join(', ')} ON TABLE "${table}" TO ${grantee}`
    ),
    ...columns.map(
      ([table, names]) =>
        `GRANT SELECT (${names.map((name) => `"${name}"`).join(', ')}) ON TABLE "${table}" TO ${grantee}`
    ),
  ];
}
