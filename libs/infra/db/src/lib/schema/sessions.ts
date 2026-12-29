import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  foreignKey,
  index,
  jsonb,
  pgTable,
  primaryKey,
  text,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { oauthClients, realms, users } from './core';
import { EPOCH_MS_NOW, JSONB_EMPTY_ARRAY } from './sql-helpers';

/**
 * Why a browser session ended: the values `sessions.revoked_reason` accepts
 * (issue #468). The CHECK `sessions_revoked_reason_valid` is built from this
 * list, so the two cannot drift.
 *
 * - `sign_out` — the user signed out of this session.
 * - `sign_out_everywhere` — the user signed out of every session (ADR-019
 *   Decision 3).
 * - `admin` — an admin ended it.
 * - `reset` — a password or credential reset ended the sessions created before
 *   it, or the account signed in again on a browser that held a session of it,
 *   which ends the older one (#548).
 * - `key_retired` — a key it rested on was retired: the cookie key that signed
 *   it, or a token-signing key retired in an emergency while the session was in
 *   use (#551).
 * - `browser_limit` — a sign-in would have left the browser with more account
 *   sessions than its cookie lists (five, #548), and this one was the least
 *   recently used.
 * - `idle` — the realm's idle limit (`sso_idle_timeout`) passed.
 * - `expired` — the absolute end (`expires_at`) passed.
 * - `account_disabled` — its account was disabled or deleted (#913): the
 *   operator's disablement ended it, or the auth server found the account so
 *   at the session's next use, including an account disabled after the
 *   session began and enabled again since (#748).
 */
export const SESSION_REVOKED_REASONS = [
  'sign_out',
  'sign_out_everywhere',
  'admin',
  'reset',
  'key_retired',
  'browser_limit',
  'idle',
  'expired',
  'account_disabled',
] as const;

export type SessionRevokedReason = (typeof SESSION_REVOKED_REASONS)[number];

/**
 * What a `sessions` row is (#1144; ADR-017 Decisions 8 and 10, amended
 * 2026-11-15):
 *
 * - `browser` — a browser's sign-in, held by its session cookie.
 * - `registration` — a logout-only session: a registration finished an
 *   authorization interaction, and nobody signed in. The browser never holds
 *   it, and it never satisfies an authorization request. It exists so the
 *   code's ID token has a `sid` that the account's session endings name in
 *   their back-channel logout tokens.
 * - `reset` — the same, for a password reset.
 * - `app_sign_in` — the logout-only session of a sign-in at the authorization
 *   challenge endpoint (ADR-017 Decision 10, amended 2026-12-18): a native
 *   app's backend signed the user in, and no browser was there to hold a
 *   session. It records the sign-in's `amr` and `auth_time`, as the code
 *   does, and serves what a registration's does: the code's `sid`, and the
 *   refresh family its code starts under the administrative consent (#958),
 *   which lives no longer than it.
 */
export const SESSION_KINDS = [
  'browser',
  'registration',
  'reset',
  'app_sign_in',
] as const;

export type SessionKind = (typeof SESSION_KINDS)[number];

/**
 * Browser sessions (ADR-019 Decision 3, issue #468): Postgres is their source
 * of truth, and Redis a cache in front of it. ADR-014 calls this the browser
 * login session.
 *
 * A row is one account signed in on one browser, in one realm. Its `id` is the
 * session's `sid`, a `uuidv7()`: the value an ID token's `sid` claim and
 * back-channel logout name.
 *
 * Every lookup takes the realm as well as the id (ADR-019 Decision 1). The
 * composite foreign key `sessions_user_realm_fk` targets `users (id,
 * realm_id)`, so a row can never pair a user with another realm's id.
 *
 * Not stored here: the cookie, the CSRF values and the consent scopes. They are
 * volatile per-flow values and stay in the cache.
 *
 * Revocation is a soft end: `revoked_at` and `revoked_reason` are set together
 * (`sessions_revoked_pair`) and the row stays until a purge deletes it.
 * The idle limit is the realm's (`sso_idle_timeout`), judged from
 * `last_seen_at` by the session service.
 */
export const sessions = pgTable(
  'sessions',
  {
    /** The session's `sid`. */
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The signed-in user. Must belong to `realm_id` (`sessions_user_realm_fk`). */
    userId: uuid('user_id').notNull(),
    /**
     * When the user authenticated, in epoch milliseconds: what `max_age` and
     * the ID token's `auth_time` claim read (OpenID Connect Core 1.0 §2). Set
     * by the caller, because it is the time of the authentication, not of the
     * insert.
     */
    authTime: bigint('auth_time', { mode: 'number' }).notNull(),
    /**
     * The authentication methods used (the `amr` claim, RFC 8176), such as
     * `["pwd"]` or `["hwk", "user"]`. A JSON array.
     */
    amr: jsonb('amr').notNull().default(JSONB_EMPTY_ARRAY).$type<string[]>(),
    /**
     * Whether the sign-in took a recovery code in place of a lost factor
     * (ADR-017 Decision 8, #663). A code adds no `amr` value, so the account
     * API's fresh-authentication guard reads it here, through the access
     * token's `sid`, to let the session rebind the factor it lost and nothing
     * else. `false` for every other sign-in, and for a row an older release
     * wrote.
     */
    recoveryCodeUsed: boolean('recovery_code_used').notNull().default(false),
    /**
     * The ids of the account's new credentials (#1064) that the session's
     * sign-in bound or proved: a passkey or an authenticator app bound after
     * a sign-in that proved only the password, still inside its window when
     * the session began. Removing such a credential while it is new ends
     * every session that names it, and the refresh families those sessions
     * opened; and a fresh sign-in that proved a factor only through one of
     * them is not the account's strongest factor. Empty for every other
     * sign-in, and for a row an older release wrote.
     */
    newCredentialIds: jsonb('new_credential_ids')
      .notNull()
      .default(JSONB_EMPTY_ARRAY)
      .$type<string[]>(),
    /**
     * The type of the upstream identity provider whose proof the session's
     * sign-in took (#1176; ADR-017, the `upstream` step): `oidc_<alias>` for
     * a generic OpenID Connect provider, or an AuthMethod plugin's type. An
     * upstream sign-in adds no `amr` value, so this is where the session says
     * it; every code minted under the session carries it to the ID token and
     * the access tokens as `qauth_upstream`. NULL for every other sign-in, and
     * for a row an older release wrote.
     */
    upstream: text('upstream'),
    /**
     * Whether the sign-in rests on the upstream provider's answer alone,
     * which did not show that the person signed in there just then: such a
     * session never counts as a recent sign-in. NULL for a sign-in with no
     * provider, and for a row an older release wrote, which is read as silent
     * when it names a provider and no `amr` value.
     */
    silentSignIn: boolean('silent_sign_in'),
    /**
     * The eIDAS level of assurance the authentication established:
     * `'substantial'` or `'high'`. NULL when nothing above `low` was
     * established, as on `authorization_codes.assurance_level`, so "no
     * assurance" has one representation.
     */
    assuranceLevel: text('assurance_level').$type<'substantial' | 'high'>(),
    /** The client address when the session was created. Not updated later. */
    ipAddress: varchar('ip_address', { length: 45 }),
    /** The `User-Agent` when the session was created. Not updated later. */
    userAgent: text('user_agent'),
    /** The absolute end, in epoch milliseconds. The session never outlives it. */
    expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
    revokedAt: bigint('revoked_at', { mode: 'number' }),
    revokedReason: text('revoked_reason').$type<SessionRevokedReason>(),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /**
     * When the session was last used, in epoch milliseconds. Writes are
     * throttled, so it may lag the last use by up to the throttle interval.
     */
    lastSeenAt: bigint('last_seen_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /**
     * What the row is ({@link SESSION_KINDS}, #1144): `browser` for a
     * browser's sign-in, and for every row an older release wrote. Any other
     * kind is a logout-only session, which the session service never hands
     * out as a browser session: no cookie names it and no authorization
     * request is decided for it. It lists and ends as a browser session
     * does, so every ending of the account's sessions sends its clients a
     * logout token with its `sid`. It lapses at its absolute end alone: no
     * browser uses it, so the realm's idle limit does not apply.
     */
    kind: text('kind').$type<SessionKind>().notNull().default('browser'),
  },
  (t) => [
    foreignKey({
      columns: [t.userId, t.realmId],
      foreignColumns: [users.id, users.realmId],
      name: 'sessions_user_realm_fk',
    }).onDelete('cascade'),
    // Serves the user foreign key's cascade, which must find revoked rows too.
    index('idx_sessions_user_id').on(t.userId),
    // A user's live sessions in a realm: listing, sign out everywhere.
    index('idx_sessions_realm_user_active')
      .on(t.realmId, t.userId)
      .where(sql`${t.revokedAt} IS NULL`),
    // From the table's first form (0000). Neither the sweep nor the purge
    // reads it: each has its own index below (#913).
    index('idx_sessions_expires_at').on(t.expiresAt),
    // The lapsed-session sweep (`revokeLapsedBatch`): live sessions in id
    // order, the order it locks and pages them in, so a batch starts at its
    // cursor and reads no ended row (#913).
    index('idx_sessions_active_id')
      .on(t.id)
      .where(sql`${t.revokedAt} IS NULL`),
    // The purge (`deleteEnded`): ended sessions by the time they ended, so a
    // run reads only the rows past the retention, never a live one (#913).
    index('idx_sessions_revoked_at')
      .on(t.revokedAt)
      .where(sql`${t.revokedAt} IS NOT NULL`),
    // The admin API's list of a realm's sessions (#1510), a page read from
    // either end of the index: the live ones by when they began, the ended
    // ones by when they ended.
    index('idx_sessions_realm_created_active')
      .on(t.realmId, t.createdAt, t.id)
      .where(sql`${t.revokedAt} IS NULL`),
    index('idx_sessions_realm_revoked')
      .on(t.realmId, t.revokedAt, t.id)
      .where(sql`${t.revokedAt} IS NOT NULL`),
    check('sessions_amr_is_array', sql`jsonb_typeof(${t.amr}) = 'array'`),
    check(
      'sessions_new_credential_ids_is_array',
      sql`jsonb_typeof(${t.newCredentialIds}) = 'array'`
    ),
    /** An upstream provider's type, in the form the `upstream` step's schema gives it (#1176). */
    check(
      'sessions_upstream_form',
      sql`${t.upstream} IS NULL OR ${t.upstream} ~ '^[a-z][a-z0-9_]{0,62}$'`
    ),
    check(
      'sessions_assurance_level_valid',
      sql`${t.assuranceLevel} IS NULL OR ${t.assuranceLevel} IN ('substantial', 'high')`
    ),
    check(
      'sessions_revoked_reason_valid',
      sql`${t.revokedReason} IN (${sql.raw(SESSION_REVOKED_REASONS.map((r) => `'${r}'`).join(', '))})`
    ),
    // Both directions: a revoked session always says why, and only a revoked
    // session carries a reason.
    check(
      'sessions_revoked_pair',
      sql`(${t.revokedAt} IS NULL) = (${t.revokedReason} IS NULL)`
    ),
    check(
      'sessions_kind_valid',
      sql`${t.kind} IN (${sql.raw(SESSION_KINDS.map((kind) => `'${kind}'`).join(', '))})`
    ),
  ]
);

/**
 * The clients a browser session has served (issue #468): one row per session
 * and client, written the first time the session authorizes that client, in
 * the transaction that mints the authorization code (issue #549). Back-channel
 * logout reads it to learn which clients to notify when the session ends.
 *
 * Revoking the session deletes its rows in the same transaction (the sessions
 * repository's `revoke`). Both foreign keys cascade: deleting the session or
 * the client deletes the row.
 */
export const sessionClients = pgTable(
  'session_clients',
  {
    sessionId: uuid('session_id')
      .notNull()
      .references(() => sessions.id, { onDelete: 'cascade' }),
    oauthClientId: uuid('oauth_client_id')
      .notNull()
      .references(() => oauthClients.id, { onDelete: 'cascade' }),
    firstSeenAt: bigint('first_seen_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    primaryKey({
      columns: [t.sessionId, t.oauthClientId],
      name: 'session_clients_pk',
    }),
    index('idx_session_clients_oauth_client_id').on(t.oauthClientId),
  ]
);

/**
 * The refresh-token families a logout-only session's codes started (#1144;
 * ADR-017 Decisions 8 and 10, amended 2026-11-15): one row per session and
 * family, written by the refresh-token repository in the transaction that
 * stores a family's first token, and only when the code that started it names
 * a logout-only session (any kind but `browser`). Ending that one session
 * reads it to revoke those families: a registration's or a reset's tokens
 * carry no `auth_time` for the sweep a browser session's end makes, and an
 * app sign-in's (#665) are found both ways. A family the administrative consent
 * started (#958, ADR-017 Decision 9) is linked to its code's session of any
 * kind: the refresh grant reads the link to refuse the family once that
 * session has ended or been purged.
 *
 * A table of its own, so the refresh rows name no session (#549; ADR-014
 * keeps a refresh-row `sid` for the Authority Tree's grant id). The session's
 * foreign key cascades: purging the session deletes its rows. `family_id`
 * names a family, not a row, so it has no foreign key; a purged family leaves
 * a row that revokes nothing. The primary key, led by `session_id`, is the
 * lookup by session and the index the cascade reads;
 * `idx_session_refresh_families_family_id` is the refresh grant's lookup by
 * family (#958).
 */
export const sessionRefreshFamilies = pgTable(
  'session_refresh_families',
  {
    sessionId: uuid('session_id')
      .notNull()
      .references(() => sessions.id, { onDelete: 'cascade' }),
    familyId: uuid('family_id').notNull(),
  },
  (t) => [
    primaryKey({
      columns: [t.sessionId, t.familyId],
      name: 'session_refresh_families_pk',
    }),
    index('idx_session_refresh_families_family_id').on(t.familyId),
  ]
);

export const sessionsRelations = relations(sessions, ({ one, many }) => ({
  realm: one(realms, { fields: [sessions.realmId], references: [realms.id] }),
  user: one(users, { fields: [sessions.userId], references: [users.id] }),
  clients: many(sessionClients),
}));

export const sessionClientsRelations = relations(sessionClients, ({ one }) => ({
  session: one(sessions, {
    fields: [sessionClients.sessionId],
    references: [sessions.id],
  }),
  oauthClient: one(oauthClients, {
    fields: [sessionClients.oauthClientId],
    references: [oauthClients.id],
  }),
}));
