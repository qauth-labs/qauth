# QAuth Database Module

This library provides database connectivity and management for the QAuth platform using PostgreSQL and Drizzle ORM.

## Overview

This library provides the complete database schema and connection management for QAuth, an OAuth 2.1/OIDC authentication server. It includes all necessary tables for user management, OAuth clients, tokens, sessions, audit logging, and multi-tenancy support.

## Features

- **Complete OAuth 2.1/OIDC Schema**: All tables needed for authentication and authorization
- **Multi-tenancy Support**: Realm-based isolation for multiple tenants
- **PostgreSQL Optimizations**: UUIDv7 primary keys, JSONB for flexible data, optimized indexes
- **Type Safety**: TypeScript enums for grant types, response types, and other constants
- **PostgreSQL connection management** with connection pooling
- **Drizzle ORM integration** with full schema definitions
- **Migration system** ready for use
- **Database connection utilities** and testing functions
- **Nx integration** for consistent tooling

## Setup

### 1. Environment Configuration

Copy `.env.example` to `.env` and configure your database connection:

```bash
cp .env.example .env
```

Update the following variables in your `.env` file:

```env
DATABASE_URL=postgresql://username:password@host:port/database
DB_POOL_MAX=20
DB_POOL_MIN=2
DB_POOL_IDLE_TIMEOUT=10000
DB_POOL_CONNECTION_TIMEOUT=2000
DB_STATEMENT_TIMEOUT=30000
DB_LOCK_TIMEOUT=10000
DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT=60000
DB_APPLICATION_NAME=qauth-auth-server
```

The last four are the auth server's time limits and its connections' name
([Database time limits](https://docs.qauth.dev/operate/database-limits/)).
`createDatabase` reads no environment: it sets the limits its caller passes as
`statementTimeoutMillis`, `lockTimeoutMillis` and
`idleInTransactionSessionTimeoutMillis`, and none by default. A repository
method whose statement may touch every row of a table, a realm or a client runs
it through `withLongStatement`, which raises the statement and lock limits for
that transaction.

### 2. Database Setup

**QAuth requires PostgreSQL 18 or later** for native `uuidv7()` support.

Ensure you have PostgreSQL 18+ running and create a database:

```sql
CREATE DATABASE qauth_dev;
```

**Why PostgreSQL 18+?**

- Native `uuidv7()` function (no extension needed)
- Better performance with time-ordered UUIDs
- Modern PostgreSQL features

## Usage

### Basic Database Connection

`@qauth-labs/infra-db` exports a **factory**, not singletons. Call
`createDatabase(config)` to build a `{ db, pool, close, testConnection }`
instance, then pass `db` to the repository factories.

```typescript
import { createDatabase, schema } from '@qauth-labs/infra-db';

const database = createDatabase({
  connectionString: 'postgresql://user:pass@host:5432/db',
  pool: { max: 20, min: 2 },
});

const { users, oauthClients, realms } = schema;
const isConnected = await database.testConnection();

// Use the Drizzle client directly
const allUsers = await database.db.select().from(users);
const realm = await database.db.query.realms.findFirst({
  where: (realms, { eq }) => eq(realms.name, 'my-realm'),
});

// Create a new OAuth client
const [newClient] = await database.db
  .insert(oauthClients)
  .values({
    realmId: realm.id,
    clientId: 'my-app',
    clientSecretHash: 'argon2id_hash_here',
    name: 'My Application',
    redirectUris: ['https://myapp.com/callback'],
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
  })
  .returning();

await database.close(); // graceful shutdown
```

> **Fastify app:** prefer the `@qauth-labs/fastify-plugin-db` plugin (below),
> which builds the database instance once and decorates
> `fastify.db` / `fastify.dbPool` / `fastify.repositories.*`. Route code should
> use those decorators rather than calling `createDatabase` directly.

### Repository Pattern

The library provides a repository pattern for type-safe database operations with
transaction support and proper error handling. Repositories are created via
**factory functions** that take the database client; there are **no singleton
repository exports**.

#### Using Repositories

```typescript
import { createDatabase } from '@qauth-labs/infra-db';
import {
  createUsersRepository,
  createUserCredentialsRepository,
  createUserAttributesRepository,
} from '@qauth-labs/infra-db';
import {
  buildPasswordCredentialData,
  selectTrustedAttribute,
} from '@qauth-labs/server-federation';
import {
  NotFoundError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';

const { db } = createDatabase({ connectionString: 'postgresql://…' });
const usersRepo = createUsersRepository(db);
const credentialsRepo = createUserCredentialsRepository(db);
const attributesRepo = createUserAttributesRepository(db);

// Registration is two writes, in one transaction: the identity anchor, then
// the credential. `users` carries no email or password (ADR-002 / #230).
try {
  const user = await usersRepo.create({ realmId: 'realm-123' });

  await credentialsRepo.create({
    userId: user.id,
    realmId: 'realm-123',
    providerType: 'password',
    // The normalized email — the duplicate-registration guard is the
    // (realm_id, provider_type, external_sub) unique index on this row.
    externalSub: 'user@example.com',
    // Keys are snake_case and load-bearing: the login path reads
    // `credential_data.password_hash`. Build it with the canonical helper
    // rather than by hand — `buildPasswordCredentialData(hash, emailVerified)`
    // from @qauth-labs/server-federation returns
    // `{ password_hash, email_verified }`.
    credentialData: buildPasswordCredentialData('argon2id_hash', false),
  });
} catch (error) {
  if (error instanceof UniqueConstraintError) {
    console.error('Credential already registered:', error.constraint);
  }
  throw error;
}

// Find user by ID (throws NotFoundError if not found)
try {
  const user = await usersRepo.findByIdOrThrow('user-123');
} catch (error) {
  if (error instanceof NotFoundError) {
    console.error('User not found');
  }
}

// Look an account up by its credential — this replaces the old findByEmail()
const credential = await credentialsRepo.findByRealmProviderSub(
  'realm-123',
  'password',
  'user@example.com'
);

// Fetch every VERIFIED row for a claim. This returns an ARRAY and applies no
// ordering — the ADR-002 trust order lives in application code, not in SQL.
const rows = await attributesRepo.findVerifiedByUserIdAndKey(
  'user-123',
  'email'
);

// Rank them with @qauth-labs/server-federation (wallet > oidc_* > self_reported)
const email = selectTrustedAttribute(rows);

// Update / delete
const updatedUser = await usersRepo.update('user-123', { enabled: false });
const deleted = await usersRepo.delete('user-123');
```

#### Repository Factory Functions

Each repository is a factory taking a default database client (required):

```typescript
import { createDatabase } from '@qauth-labs/infra-db';
import {
  createUsersRepository,
  createRealmsRepository,
} from '@qauth-labs/infra-db';

const { db } = createDatabase({ connectionString: 'postgresql://…' });

const usersRepo = createUsersRepository(db);
const realmsRepo = createRealmsRepository(db);
```

#### Transaction Support

All repository methods accept an optional transaction client (`tx?`) that
overrides the default `db`. Drive transactions through the Drizzle client:

```typescript
const { db } = createDatabase({ connectionString: 'postgresql://…' });
const usersRepo = createUsersRepository(db);
const realmsRepo = createRealmsRepository(db);

await db.transaction(async (tx) => {
  const realm = await realmsRepo.create({ name: 'my-realm' }, tx);
  // `users` takes no email/password — see the registration example above.
  const user = await usersRepo.create({ realmId: realm.id }, tx);
  await credentialsRepo.create(
    {
      userId: user.id,
      realmId: realm.id,
      providerType: 'password',
      externalSub: 'user@example.com',
      credentialData: buildPasswordCredentialData('hash', false),
    },
    tx
  );
  return { realm, user }; // both commit, or both roll back
});
```

#### Available Repositories

Each factory takes a `defaultDb: DbClient`. Methods below take an optional
`tx?: DbClient`.

- **`createUsersRepository(db)`**: Identity-anchor CRUD
  - `create()`, `findById()`, `findByIdOrThrow()`, `update()`, `updateLastLogin()`, `delete()`
  - Since ADR-002 / #230 the `users` table carries **no email or password columns**, so there is no `findByEmail()`, `findByEmailNormalized()` or `verifyEmail()`. Look an account up through `createUserCredentialsRepository(db).findByRealmProviderSub()` instead; duplicate registration is guarded by the credentials unique index, not by this insert.
- **`createUserCredentialsRepository(db)`**: Credential rows per authentication method (ADR-002 / ADR-003)
  - `create()`, `findById()`, `findByRealmProviderSub()`, `findByUserIdAndType()`, `findAllByUserId()`, `findAllByUserIdAndType()`, `findAllByRealmAndExternalSub()`, `updateCredentialData()`, `setEmailVerified()`, `updatePassword()`, `setDisabledAt()`, `clearDisabledAt()`, `acceptTotpStep()`, `upsertTotp()`
  - `findByRealmProviderSub(realmId, providerType, externalSub)` is the credential lookup that replaces the removed `findByEmail()`. It is not itself the duplicate guard — duplicates are caught by the `(realm_id, provider_type, external_sub)` **unique index**, which raises on insert even if this lookup is skipped or races.
  - `updatePassword(realmId, id, passwordData, tx?)` is the owner's password reset (#642): one statement that replaces the password's keys of a `password` credential's `credential_data` (`password_hash`, `email_verified`, `password_normalization`) with `passwordData`, keeps every other key and clears `disabled_at`. It returns `undefined` for a credential the realm does not hold, or one of another provider type, so a second factor's row is never touched.
  - `acceptTotpStep(realmId, userId, step, tx?)` takes a TOTP time step (#653): one UPDATE of the account's `totp` row (`external_sub` the user id) that only an enabled TOTP whose `credential_data.last_step` is lower passes, so a code is accepted once. `upsertTotp(input, tx?)` binds a TOTP: one INSERT whose `ON CONFLICT` rewrites only the account's own row, with the new `credential_data` (`{ secret, last_step }`, the secret a `data_at_rest` ciphertext) and no disabled mark.
- **`createUserAttributesRepository(db)`**: Normalized claims per user (ADR-002)
  - `upsertMany()`, `findVerifiedByUserIdAndKey()`, `setVerified()`
  - `findVerifiedByUserIdAndKey()` returns **every verified row** for that key as an array, in no particular order. It does **not** rank them — the ADR-002 trust order (`wallet > oidc_* > self_reported`) is enforced in application code by `rankAttributeSource()` / `selectTrustedAttribute()` in `libs/server/federation/src/claims/attribute-trust.ts`. Pair the two to resolve the `email` / `email_verified` claims.
- **`createOAuthConsentsRepository(db)`**: Consent grants and revocation
- **`createOid4vpRequestStatesRepository(db)`**: OID4VP request/response correlation
  - Realm-scoped, unique `state_hash`, single-use via `redeemed_at`. Unused unless `WALLET_FEDERATION_ENABLED` is on.
- **`createRealmKeysRepository(db)`**: Per-realm, per-purpose keys, envelope-encrypted (ADR-019 Decision 9)
  - `create()`, `findByKid()`, `listByRealm()`, `listPublicByRealm()`, `getWrappedForSigner()`, `updateStatus()`, `deleteByScope()`, `lockRealm(realmId, tx)`
  - `create({ key, publicJwk? })` writes the `realm_keys` row and, for a published purpose, its `realm_public_keys` row in one transaction, copying the mirror columns from the key row.
  - `updateStatus(realmId, kid, change)` moves one key a rotation step, `next` → `active` or `active` → `retired`, and only from that status. The status reaches the public row through its foreign key; a retirement also writes the public row's `unpublish_at`.
  - `deleteByScope(realmId, purpose, scopeId)` deletes the keys of one webhook subscription or upstream provider, with their public rows. It never matches an unscoped key.
  - `getWrappedForSigner(realmId, kid)` is the **only** method that returns `ciphertext`, `iv` and `wrapped_dek`. Every other method returns a `RealmKey` without them; a unit test fails when another method selects one.
  - `lockRealm(realmId, tx)` takes a transaction-scoped advisory lock on one realm's keys. The key boot step (#485) holds it, so nodes that start together import and create a realm's keys one at a time.
- **`createSessionsRepository(db)`**: Browser sessions (ADR-019 Decision 3, #468)
  - `create()`, `findById(realmId, id)`, `updateLastSeen(realmId, id, { minIntervalMs? })`, `revoke(realmId, id, reason)`, `listActiveForUser(realmId, userId)`
  - Every method that names a session or a user takes the realm id too, and its statement filters on it; a unit test fails when one stops doing so. A session of another realm is never found, touched, ended or listed. The database adds the rest: the composite foreign key `sessions_user_realm_fk` refuses a session whose realm is not its user's.
  - `create` leaves the id to the database (`uuidv7()`); it is the session's `sid`. `findById` returns the row whatever its state, for the session service to judge. `updateLastSeen` is one conditional `UPDATE` on a live row seen at least `minIntervalMs` ago, so nodes touching one session within the interval write once. `revoke` ends a session not yet revoked and returns it; a second call returns `undefined` and keeps the first reason.
- **`createRealmsRepository(db)`**: Realm CRUD, and the realm's hosts (ADR-019 Decision 1)
  - `create()`, `findById()`, `findByIdOrThrow()`, `findByName()`, `update()`, `delete()`
  - `findByHost(host)`, `createWithPrimaryHost(data, host)`, `assignIssuer(realmId, issuer, host)`, `addEndpointHost(realmId, host)`, `removeEndpointHost(realmId, host)`, `findOperator()`, `lockProvisioning(tx)`
  - Every host goes through `normaliseRealmHost()` from `@qauth-labs/shared-validation` (lower case, punycode, no port, no trailing dot), so any spelling of a stored host finds it and a host is stored only once. `findByHost` returns `{ realm, host }` and matches nothing for a value that cannot be a host. A duplicate host, of either kind and in any realm, is a `UniqueConstraintError` on `realm_hosts_pkey`.
  - `createWithPrimaryHost` writes the realm and its primary host in one transaction. The issuer is required and must sit on the primary host; a primary host is never an IP literal.
  - `assignIssuer` gives an existing realm, such as one from before migration 0025, its issuer and primary host in one transaction, under the same rules. Each is written only where the realm has none, so a second call with the same values changes nothing; a different issuer or primary host is a `BadRequestError`.
  - `lockProvisioning(tx)` takes a transaction-scoped advisory lock. The auth-server's default realm boot step (#484) holds it, so nodes that start together provision the realm one at a time.
  - An issuer is an `https` URL; plain `http` is accepted only on `localhost` or a name under it, for development. It holds no white space, control character or backslash, which the URL parser would drop or rewrite. Both rules are CHECKs on `realms.issuer` (`realms_issuer_scheme`, `realms_issuer_no_space_or_control`), so they also hold for an issuer set by `update`.
  - A realm's `issuer` and primary host are **permanent**: database triggers allow them to be set once, from nothing, and refuse every later change (SQLSTATE 23514, constraints `realms_issuer_permanent` and `realm_hosts_primary_permanent`). Deleting the realm still removes its hosts. The triggers are hand-written SQL in migration 0025, which `drizzle-kit push` does not create; use the migrations.
  - At most one realm has `isOperator: true` (`idx_realms_one_operator`).
  - The passkey RP ID (ADR-019 Decision 2, #467, #553) is two columns: `webauthn_rp_id`, NULL for the realm's primary host or an opted-in parent domain, and `webauthn_rp_id_locked_at`, the lock. `resolveRpId(realm)` from `@qauth-labs/shared-validation` gives the RP ID, never with a port.
  - `setWebAuthnRpId(realmId, rpId | null, tx?)` writes the setting while the realm is unlocked. The caller checks the value with the WebAuthn provider's rules (`resolveRelyingPartyId`: the `allowParentDomainRpId` opt-in, the label boundary, the Public Suffix List); this method refuses only a value that is not a host name, an IP literal, or a name that is not the primary host or a parent of it (`BadRequestError`). On a locked realm a value naming the locked RP ID changes nothing and any other is a `BadRequestError`. The auth-server's boot step stores `WEBAUTHN_RP_ID` through it.
  - `lockRpIdForEnrolment(tx, realmId)` sets `webauthn_rp_id_locked_at` where it is empty and returns `{ rpId, lockedAt, lockedNow }`, the RP ID to store the passkey under. The passkey enrolment calls it in the transaction that stores the credential, so the first passkey and the lock commit together. Two first enrolments that race lock once and get the same RP ID; once locked, a call takes no row lock. From the lock on, the trigger `realms_webauthn_rp_id_locked` (migration 0034) refuses any change of `webauthn_rp_id` or of the lock itself (SQLSTATE 23514), whoever writes it.
- **`createOAuthClientsRepository(db)`**: OAuth client CRUD
  - `create()`, `findById()`, `findByIdOrThrow()`, `findByClientId()`, `listByDeveloper()`, `upsertCimdClient()`, `update()`, `delete()`
  - `listByDeveloper(developerId, tx?)`: lists a developer's own clients, scoped strictly by `developer_id` and ordered newest-first. Dynamically registered (RFC 7591 / DCR) clients carry a null `developer_id` and are excluded.
  - `upsertCimdClient(data, tx?)`: idempotent `INSERT ... ON CONFLICT` for Client ID Metadata Document (CIMD) clients keyed by `(realm_id, client_id)`. On conflict it refreshes only the document-derived fields (name, description, redirect URIs, grant/response types, auth method, key set, metadata), can only narrow `enabled`, never names `suspended`, writes `provisioned_by_operator = false` (a CIMD client is never operator-provisioned) and bumps `updatedAt`; identity columns and the secret sentinel are left untouched, so concurrent authorize requests for the same metadata-document `client_id` collapse onto a single row instead of racing a find-then-create.
- **`createApiKeysRepository(db)`**: Static developer API-key CRUD (ADR-008 §6)
- **`createAuditLogsRepository(db)`**: Audit-log operations
  - `create()`, `findByUserId()`, `findByRealmId()`, `findByRealmAndUserId()`, plus realm-isolated filters
- **`createAdminAuditLogRepository(db, options?)`**: The append-only admin audit log (ADR-019 Decision 7, #448). It takes the root database, not a `DbClient`, because verification opens its own transaction.
  - `appendAdminAudit(tx, entry)` needs the caller's transaction (a `DbTransaction`, not the root database), so the row commits or rolls back with the change it records. It takes the target realm's chain lock (`pg_advisory_xact_lock`), masks the diff with `maskSecrets(change, annotations)` and appends the next row of the realm's chain. `options.afterAppend(tx, record)` runs right after the insert, in the same transaction; it is the hook for the event outbox writer.
  - `verifyAdminAuditChain(realmId)` checks the chain from the oldest retained row, anchored on the newest checkpoint after a prune, and returns the first row that breaks it (`sequence_mismatch`, `prev_hash_mismatch` or `row_hash_mismatch`).
  - `row_hash` is SHA-256 over the chain format's id, `qauth-admin-audit-chain/1-rc.0` (a release candidate until 1.0.0, ADR-018 §5), and a NUL byte, `prev_hash`, and the RFC 8785 canonical JSON (`canonicalizeJson`) of the row's other columns, under their column names (`computeAdminAuditRowHash`). The first row's `prev_hash` is 32 zero bytes.
  - A secret field is stored as `ADMIN_AUDIT_SECRET_MARKER`, never as a value. Annotate every secret a diff can carry, a set-up or reset link, code or token included.
  - Triggers in migration 0026 hold for every role whose statements fire them (SQLSTATE 23514, the constraint named): an inserted row must follow the realm's chain head (`admin_audit_log_follows_head`); no row is updated and neither table is truncated (`admin_audit_log_append_only`, `admin_audit_log_checkpoints_append_only`); a row is deleted only when a checkpoint covers it; a checkpoint names a row still in the log with its hash (`admin_audit_log_checkpoints_match`), moves forward (`admin_audit_log_checkpoints_forward`), covers an unbroken, linked run of rows (`admin_audit_log_checkpoints_unbroken`) and none younger than 90 days (`admin_audit_log_retention_floor`). The retention job removes rows with `SELECT admin_audit_log_prune(realm_id, through_seq)`, which writes the checkpoint and deletes the realm's rows up to that `seq`; `EXECUTE` on it is revoked from `PUBLIC`. Run `verifyAdminAuditChain` before a prune: the database checks the links, not the row hashes. A table owner or a superuser can disable a trigger, so only the per-role grants (#498) protect the log from the application's own database user. The triggers are hand-written SQL, which `drizzle-kit push` does not create; use the migrations.
  - The hash is unkeyed: a party that can rewrite a row and every row after it, or cut the newest rows, leaves a chain that verifies. A copy of each head kept outside the database, such as the outbox event that mirrors the row with its `seq` and `row_hash`, is what shows that.
  - `adminAuditLogWriterGrantStatements(role)` returns the statements that give a writing role `INSERT` and `SELECT` on the log and `SELECT` on the checkpoints, and nothing else. The grants map (#498) gives them to the `admin` role.
- **`createEventsRepository(db, options?)`**: The event store (ADR-019 Decision 8, #457): the transactional outbox and the event log in one append-only table, `events`. It takes the root database, which reads and `emitInOwnTransaction` use. See [Event store](#event-store) for the write rule, the read rule and the lag.
  - `emit(tx, event, options?)` writes one event in the caller's transaction (a `DbTransaction`, not the root database) and returns its id. It checks the event with `parseEvent` from `@qauth-labs/shared-events` first and throws `EventValidationError` on an unknown type, a payload that fails its schema or the payload rules, or a NUL character; nothing is written then. The repository makes the id (a UUIDv7) and the time, now unless `options.at` says when it happened, and takes the category from the registry. The insert reads nothing back, so a role granted only `INSERT` on `events` can write.
  - `emitInOwnTransaction(event)` is the same for a caller without a transaction: one `INSERT`, a transaction of its own.
  - `emitAdminEvent(tx, { realm, actor, operation, target, before, after, secretFields?, approvals?, client?, request? })` records one admin change as an `admin.change_applied` event in the caller's transaction (#459). It builds the diff from `before` and `after` with `shortenedAdminDiff` from `@qauth-labs/shared-events`: changed fields only, nested objects diffed, arrays whole, every secret field `***`. A change of more fields than one diff lists writes the first ones, and `omittedChanges` counts the rest. A command-line tool on the server host passes `operatorCliActor()`, which names the operating-system user.
  - An event of an `admin` type joins its realm's hash chain, whichever call writes it. See [Admin events and the hash chain](#admin-events-and-the-hash-chain).
  - `verifyChain(realmId, from?)` checks the realm's admin chain after `from` (by default the realm's retention anchor, or the chain's start before retention has deleted an admin row) and returns `{ ok: true, head }` or `{ ok: false, break: { id, seq, reason } }` for the first admin event that does not verify. `pnpm --dir libs/infra/db exec tsx src/scripts/verify-event-chain.ts --realm=<name>` runs it from the command line, and exits 0 when the chain verifies, 1 when it breaks, 2 on a usage error and 3 when the check could not run: the database unreachable or failing, or no realm and no event with the realm given (#827). The Nx target `infra-db:events:verify-chain` runs the same script, but Nx reports every failure as 1.
  - `readAfter(realmId, position, limit, filters?)` returns `{ events, next }`: the realm's events after `position`, oldest first in `(xid, seq)` order, at most `limit` (1 to 1000), each with its own `position`. `filters` narrows by `types`, `category`, `subjectId`, `clientId` and `fromTime`. Read on from `next`.
  - `readStream(realmId, from, limit, filters?, client?)` is the event API's read (#539): `from` is a position, `earliest` or `latest`, and it returns `{ expired: false, events, next }` or `{ expired: true }`. It reads through `events_read_page` and `events_read_window_end` (migrations 0084 and 0115: the latter's `events_read_page` adds the filters by actor, request address, admin target and end time, #706), so the `admin` role, which holds only `INSERT` on `events`, can serve it; the functions read below their own snapshot's horizon, whatever the caller asks. In one statement it reads the horizon, the newest retention mark of the categories the filters cover and the page: a position before that mark is expired, `earliest` starts after it, and `latest` starts at the horizon. One call scans at most `EVENT_STREAM_WINDOW` (5000) rows after its start: a filtered page that is short with the window full answers the window's last row as `next`; otherwise a short page answers the horizon, or the position it started from, whichever is later. Filters never move a position.
  - `oldestKept(realmId, client?)` answers the time of the oldest event each category of the realm still keeps, or `null` for a category that holds none (#706): how far back the event viewers reach after retention. It reads through `events_oldest_kept` (migration 0115), which `admin` executes.
  - `oldestUnreadEventAge()` returns how long, in seconds, the oldest committed event has been held back from readers. It returns no event, so it takes no realm.
  - A position (`EventPosition`) is opaque text that names its realm, `xid` and `seq`. It is not encrypted, and both numbers count for every realm, so it never leaves the server as it is: the event API answers it sealed (#1868). Releases before 0.4.2 answered it plain: `acceptsPlainPosition(position, client?)` says whether such a one, sent back from outside, may still be read, which it may up to the transaction of migration 0146 (`event_plain_cursor_limits`); a position the server unsealed needs no such check. Start a realm's stream with `eventStreamStart(realmId)`. A position of another realm, or one that does not parse, throws `EventPositionError`.
- **`createWebhookSubscriptionsRepository(db)`**: The webhook subscriptions of each realm (#537): `webhook_subscriptions`, written by the admin API. No method reads or writes a secret.
  - `pageDeliveries(realmId, subscriptionId, page, filters?, tx?)` returns `{ deliveries, scannedTo }`: a page of the subscription's delivery history (#538), newest first, each delivery with its event's type and its latest attempts. `filters` narrows by `status` and `eventTypes` (#1509). It reads through `event_deliveries_read_history` (migration 0125), which `admin` executes, as that role holds no `SELECT` on `events`. One read looks at no more than `WEBHOOK_DELIVERY_WINDOW` (5000) deliveries: `scannedTo` is the last of them when it reached that bound, and the reader reads on from there.
  - `latestDeliveries(realmId, ids, tx?)` returns where the newest delivery of each subscription stands, by subscription id.
- **`createEventDeliveriesRepository(db)`**: The delivery queue of the delivery role (ADR-019 Decision 8, #460): one `event_deliveries` row per destination and event. See [Event delivery](#event-delivery).
  - `fanOut({ kinds, destinations, now })` writes the rows for the events after each position, one per realm and route kind, and moves the position on, one stream at a time per node. It touches only the positions of the `kinds` the caller serves.
  - `dueDestinations(kinds, now)`, `claim({ picks, now, leaseMs, maxAttempts })`, `record(claim, outcome, now)` and `release(claims, now)` run the claims.
  - `minOffered(realmId)` returns the lowest position every destination has finished, for the retention job (#536).
- **`createUserSessionEpochsRepository(db)`**: Each user's session epoch (#642): `user_session_epochs`, one row per user, written by the owner's password reset in the transaction that replaces the password. A browser session created before it is absent, and a sign-in transaction that began before it ends; Redis caches it in front of Postgres.
  - `find(realmId, userId, tx?)` returns `{ epoch, advancedAt }`, or `undefined` for a user never reset (or not of the realm).
  - `advance({ realmId, userId, at }, tx?)` adds one to the counter (the first advance writes 1) and keeps the later of `at` and the stored time. It throws `NotFoundError` when the realm has no such user.
- **`createUserRecoveryCodesRepository(db)`**: Each account's recovery codes (#649): `user_recovery_codes`, one row per code of the account's current set, holding only the code's salted hash. The sign-in engine reads an account's unused codes and takes one, and marks a set confirmed (`confirmSet`); issuing a set replaces the old one. A set of an account whose primary identity is a passkey, with no address, also carries each code's lookup digest (#655), and `findByLookupDigest` names the account of an unused code by it.
  - `status(realmId, userId, tx?)` returns `{ issued, unused, confirmed }`: whether the account holds a set, used up or not, how many of its codes are unused, and whether the person confirmed they saved it (`false` while it holds none).
  - `findUnused(realmId, userId, tx?)` returns `{ id, codeHash }[]`, the account's unused codes.
  - `replaceSet({ realmId, userId, codeHashes, createdAt, keepConfirmed? }, tx?)` deletes the account's set and writes the new one in one transaction, after locking the user's row, so every code of the old set stops working and two replacements never leave two sets. It returns the new set's id: the id of one of its rows, which only this set holds. With `keepConfirmed` (the sign-in engine's own issuance), a set the person confirmed stays, nothing is written, and it returns `null`. It throws `NotFoundError` when the realm has no such user.
  - `confirmSet({ realmId, userId, setId, confirmedAt }, tx?)` marks the set `setId` confirmed, under the same lock of the user's row as a replacement, and returns whether `setId` is still the account's set. A set another one replaced is never confirmed in its place, and a set confirmed before keeps its time.
  - `markUsed({ realmId, userId, id, usedAt }, tx?)` sets `used_at` only while it is unset, in one statement, and returns whether this call took the code.
- **`createUserRequiredActionsRepository(db)`**: The actions users must take at their next sign-in (#635): `user_required_actions`, one row per user and action. The admin API and the account console's "this wasn't me" add them; the sign-in engine reads a user's pending actions and removes each once it is done.
  - `add({ realmId, userId, action, source }, tx?)` requires `action` of the user and returns `true` when it wrote a row, `false` when the user already owed it (the first row, with its `source` and `createdAt`, is kept). It throws `NotFoundError` when the realm has no such user, so no caller attaches an action to another realm's user.
  - `listForUser(realmId, userId, tx?)` returns `{ action, source, createdAt }[]`, oldest first.
  - `remove(realmId, userId, action, tx?)` returns whether it deleted a row.
- **`createRealmSessionRevocationsRepository(db)`**: The realm-wide sign-outs of the admin API (#1510): `realm_session_revocations`, one row per run with what it covers and how far it is. `start` counts the sessions it covers, `lockRunning`, `advance` and `complete` move it in the transaction that ends a batch of sessions, `takeOverIdle` hands an interrupted run to another node, and `coversSignIn` tells the token endpoint whether one ended the sign-in a device was approved in.
- **`createRealmUpstreamProvidersRepository(db)`**: The generic upstream OpenID Connect providers of each realm (#639): `realm_upstream_providers`, one row per provider. The admin API (#714) writes them; the sign-in pages and the upstream callback read them, and the account API, on the `api` role, reads their summaries (`listSummaries`, `findSummary`), which leave out the config (#1507).
  - `listByRealm(realmId, tx?)` returns the realm's providers by `display_order`, then `type`; `find(realmId, type, tx?)` returns one or `undefined`.
  - `create(data, tx?)` adds a provider and throws `UniqueConstraintError` when the realm already has one of the type.
  - `update(realmId, type, changes, { expectedVersion? }, tx?)` changes the display fields, `enabled`, `marksVerified` or `config`, raises `version` by one and stamps `updated_at`; it returns `undefined` when the realm has no such provider, or has it at another version. `delete(realmId, type, { expectedVersion? }, tx?)` returns whether it deleted a row.
  - `config` is stored as given: the caller seals the client secret with the realm's `data_at_rest` key first.
  - `lockTrust(realmId, type, 'use' | 'change', tx)` holds what the provider trusts until the transaction ends: shared for a sign-in about to write a link, alone for a write that changes the trust or deletes the provider. `countLinks(realmId, type, tx?)` counts the accounts linked to it, and `endLinks(realmId, type, tx)` deletes every link and returns them, through the function `upstream_provider_end_links` (migration 0124). A plugin's type works as well as a generic provider's.
- **`createUpstreamProviderIconsRepository(db)`**: The uploaded icons of each realm's upstream identity providers (#714): `upstream_provider_icons`, at most one per provider. `put(realmId, provider, icon, tx)` stores the PNG the admin API re-encoded, `find` answers what an icon is without its bytes, `findImage(realmId, provider, sha256, tx?)` the PNG of one digest, and `delete` removes it. The provider's own row names the icon by its digest.
- **`createUpstreamProviderMappersRepository(db)`**: The claim mappers of each realm's upstream identity providers (#713): `upstream_provider_mappers`. `create` and `update` check a mapper against the mapper language and the names of the realm's profile fields before they store it; every method names the mapper's provider, and a mapper of another provider or realm is not found. The admin API writes them; the upstream sign-in reads a provider's with `listByProvider`.
- **`createAgentsRepository(db)`**: The agents of each realm (ADR-014 §13, #1654): `agents`, each a record a person owns. `findById`, `findByHandle` and `listByOwner` read them. `isOfAnotherRealm(realmId, id, tx?)` says whether an id is an agent of another realm, for the record of a refused request alone (#1696). `create` and `update` check a root ceiling with `agentRootCeilingSchema` of `@qauth-labs/shared-validation`; `update` names the version it read and raises it. They answer `handle_taken` when an agent of the realm has the handle or had it once, and `update` answers `handle_fixed` once the agent was bound, also after the binding is removed. `countByOwner` and `countActiveByOwner` count a person's. Nothing here deletes an agent: `active: false` retires it, and it goes only with its owner's account, by the functions that delete one (`users.deleteOwnAccount`, which takes inactive agents alone, and `users.deleteAccount`; migration 0163, #1715). Its handle stays taken then too. `users.lockForDeletion` locks a person's agents after the account and before any token. `lockOwned` and `lock(realmId, id, tx)` lock one until the transaction ends, `lock` through the function `agents_lock` (migration 0162, #1704), since the roles `web` and `admin` may not change an agent.
- **`createAgentAvatarsRepository(db)`**: The agents' avatars (#1654): `agent_avatars`, at most one each. `put(realmId, agentId, avatar, expectedSha256, tx?)` stores a re-encoded PNG while the agent has the avatar of that digest, or none for `null`; `find` answers what an avatar is without its bytes, `findForAgents(realmId, agentIds, tx?)` the same for several agents at once, `findImage` the PNG, and `delete` removes it.
- **`createAgentBindingsRepository(db)`**: The identities the agents act as on other platforms (ADR-016 §1, #1654): `agent_bindings`, at most one per agent and platform. `create` answers `undefined` when the agent is bound on the platform already or the identity serves another agent; `find`, `listByAgent` and `delete` do the rest. `listPublicNames(realmId, agentId, tx?)` reads the agent's public name on each platform and nothing else of a binding, which is all the `admin` role may (#1730). A binding is never changed.
- **`createAgentTokenLedgerRepository(db)`**: The agent token ledger (ADR-014 §2, #1672): `agent_token_ledger`, one row for every token minted in an Authority Tree. A mint locks its tree's root row, then its parent's, and inserts in the same transaction.
  - `insert(row, tx?)` records a token; `findByJti(realmId, jti, tx?)` finds one, revoked and expired ones included; `findRoot(realmId, treeId, tx?)` finds the root row of a tree. `findPath(realmId, jti, tx?)` reads a token with every token it comes from, and the agent its tree roots in.
  - `findNode(realmId, { treeId, instanceJkt }, tx?)` returns the node a key has in a tree: its client, its parent, how deep it is, whether any of its tokens was revoked and when the last of them expires. `countLiveNodes(realmId, treeId, now, tx?)` counts the nodes of a tree that have a live token (#1694).
  - `lockRoot(realmId, treeId, tx)` and `lockByJti(realmId, jti, tx)` lock the row until the transaction ends.
  - `endTree({ realmId, treeId, nodeId?, jti?, endedBy, reason }, tx)` ends a node with everything below it, or without a node, or with the root's, the whole tree with its refresh tokens, and returns how many tokens it marked (#1702). It calls the function `agent_tree_end` (migration 0153), which also writes the row of `agent_tree_ends`. Take `refreshTokens.lockForRevocation(userId, tx)` first, in a READ COMMITTED transaction. `listRevoked({ now, tree?, person?, after?, limit })` pages through the revoked tokens that have not expired, for the denylist.
  - `endTreesOf({ realmId, userId, endedBy, reason, at }, tx)` does the same for every live tree of a person, by `tree_id`, and returns how many trees and nodes ended and when the last of their tokens expires (#1727). Before it take `users.lockForAgentSessionsRevoked`, `refreshTokens.lockForRevocation`, and, once `users.recordAgentSessionsRevoked` has stored the time in `users.agent_sessions_revoked_at` (migration 0157), `refreshTokens.lockClientsForRevocation`. A grant that starts a tree takes `refreshTokens.lockForIssue(userId, tx)` and reads that time after it. `refreshTokens.revokeAgentFamiliesOutsideTrees(userId, reason, tx)` revokes what agents hold in no tree.
  - `endTreesOfAgent({ realmId, agentId, endedBy, reason, at }, tx)` does it for every live tree that roots in one agent, and returns the same (#1704). Lock the agent's row first, then `refreshTokens.lockForRevocation` and `refreshTokens.lockClientsOfAgentForRevocation` for its owner. `countLiveTreesOfAgents({ realmId, now, ssoMaxLifespan }, agentIds, tx?)` counts the live trees of each agent, as `pageTrees` has a tree live, and `listRevokedOfAgent({ now, agent, after?, limit })` is `listRevoked` for one. All three call functions of migration 0162, which the `admin` role may execute too: it holds no grant on the ledger.
  - `pageLiveTreesOfAgent({ realmId, agentId, now, ssoMaxLifespan }, page, tx?)` pages through the live trees that root in one agent, the newest first, and `countLiveOfAgent(of, tx?)` counts those trees and their live nodes (#1730). Both call functions of migration 0164, the admin's view of the ledger: they return no key, scope, right or purpose of a node, and no `session_ref`.
  - `findUnusedRefresh(realmId, jti, tx?)` finds the row of a token that a refresh issued and from which no token was made; `revokeUnusedRefresh(realmId, jti, tx)` revokes that one alone, with the reason `refresh_repeated`, when the repeat of the refresh replaces it (#1729). Lock the root first. The node goes on: `findNode` and `pageNodes` do not take such a row for the end of it.
  - What a person reads of their own trees (#1713): `pageTrees(of, page)` gives them, the live ones first, and `findTree(of, treeId)` one; `pageNodes(realmId, treeId, page)` gives a tree's nodes by depth and then by start, each with its newest tokens, and how many nodes there are; `pageNodeTokens(realmId, { treeId, nodeId }, page)` every token of one. `describeEnd({ realmId, treeIds, endedBy, at }, tx)` says how many nodes a call of `endTree` or `endTreesOf` with that `at` ended. The nodes' keys and scopes are for that person alone, and for no log.
  - A client that is deleted or suspended, or whose `max_agent_mode` or `is_agent` is lowered, ends its nodes as the row is written, and an account its trees before it is deleted, whoever writes it (#1725): the triggers of migration 0158 call `agent_tree_end`. They take no token lock, so a writer takes them first. `oauthClients.delete`, an update of one of the three columns, `users.lockForDeletion` and `users.lockUnclaimed` do; a transaction that writes several clients calls `oauthClients.lockForNodesEnd(realmId, clientIds, tx)` before it writes the first. A mint that starts a node or a tree calls `oauthClients.lockForTreeToken(realmId, clientId, tx)`, which shares that lock and reads what the client may have under it, so it cannot give a node to a client that just lost its own. `countNodesEnding(realmId, [{ clientId, keeps }], tx?)` says how many live nodes such changes would end together, through the function `agent_nodes_ending`, which the admin role may run: `keeps` is the mode the client keeps, `'none'`, or `null` for a client that goes.
  - `deleteEndedTrees({ expiredBefore, now, limit })` deletes a batch of the trees whose every token expired before `expiredBefore` and which no live refresh token names, each whole and with its `agent_actions`; `deleteOldRows(…)` a batch of the old rows of the trees that go on, but no root and no row an unexpired one descends from. Each skips a tree whose root is locked, and returns how many rows it deleted. `deleteOldEnds({ expiredBefore, limit })` deletes a batch of the old rows of `agent_tree_ends`.
  - `listUnannounced({ tree?, person?, after?, limit })` pages through the ends nobody was told of yet, the oldest first, and `markAnnounced(id, at, tx)` marks one and says what it was, with each live token of a node that ended which another token may name (#1736). Store its security events in the same `tx`. It returns `undefined` for an end that is marked already.
- **`createAgentActionsRepository(db)`**: What agents did, as resource servers and the agents' own side report it (ADR-014 §7, #1678): `agent_actions`. Every row is its sender's claim: keep it out of the event store, the webhooks and the telemetry export, and let no decision rest on it.
  - `insert(report, tx?)` stores a report once for each transmitter, signer and `setJti` of the realm, and answers `stored`, `duplicate` or, for a token the realm's ledger does not have, `unknown_subject`. The tree, the agent and the person are the ledger's, and the time it was received is the database's: a caller gives none of them. Who may report on the token, and whether the event keeps its own rules, is for the caller to check first. It takes no lock on the ledger, so it holds off no end of the tree.
  - `pageByTree(realmId, treeId, { limit, after? }, tx?)` and `pageByRealm(realmId, { limit, after? }, tx?)` read a page, received last first; `after` is the last row of the page before. The time an action happened is the sender's word, so nothing is ordered or deleted by it.
  - `deleteOld({ receivedBefore, limit })` deletes a batch of the rows received before then. The rows of a tree go with it, in the ledger's `deleteEndedTrees`.
- **`createSsfPollSetsRepository(db)`**: The signed SETs that wait for the receivers of poll streams (#1659): `ssf_poll_sets`. The delivery role's `store` and `isFull` never read a SET back; `store` keeps one through the function `ssf_poll_sets_store`, only while the stream is an enabled poll stream. `read`, `signatures`, `acknowledge`, `fail`, `streamsWithSets` and `expire` serve the poll route and its expiry job: `read` says whether a SET is hybrid, and `signatures` returns the detached signatures of those named. `fail` and `expire` mark the delivery failed through the function `ssf_poll_sets_fail` (migration 0143).
- **`createSsfStreamsRepository(db)`**: The streams of the Shared Signals Framework transmitter (#410): `ssf_streams`, one per receiver and realm, and the subjects each receiver added (`ssf_stream_subjects`).
  - `create`, `find`, `list`, `update`, `remove` and `setStatus` name the realm and the receiver's client row, so a receiver reaches only its own stream; `create` returns `null` when the receiver already has one.
  - `addSubject(streamId, subject, maxSubjects)` returns `added`, `present`, `full`, or `missing` for a stream deleted meanwhile (the count and the insert run under the stream's row lock); `removeSubject` and `listSubjects` complete the set.
  - `listDestinations()` and `findForDelivery(streamId)` serve the SSF delivery route: streams of active receivers in realms whose `ssf_transmitter_enabled` is on, with the event store subjects of their subjects. `deliveryStatus(streamId, now)` reads the pending deliveries and the latest failed attempt, leaving out a row an attempt is running on.
  - `enqueueForEvent(tx, { streamId, eventId, now })` writes the delivery of an event addressed to one stream (a verification event) in the transaction that wrote the event, for a stream of the event's realm only.
  - `pendingByKind()` and `deliveryLagSeconds(now)` feed the metrics; `listForEvent(eventId)` returns an event's deliveries.
- **`createEventRetentionRepository(db)`**: The retention job's access to the event store (ADR-020 §3, #536). It needs the retention role's grants (`eventRetentionGrantStatements`): reads, and `EXECUTE` on `events_delete_expired` (migration 0147, #1866). No role holds `DELETE` on `events`.
  - `realms(fallback)` lists every realm that has events with its retention from the realm row, or `fallback` for a realm whose row is gone.
  - `offeredThrough(realmId, served?)` is `minOffered` with the destinations a node knows to be enabled: for a route kind in `served.kinds`, a destination that is not listed (disabled) holds nothing back; a kind not listed counts in full.
  - `deleteBatch({ realmId, category, before, through, limit })` deletes one batch of the realm's oldest rows of one category, older than `before` and at or before `through`, in a short transaction under the realm's retention lock (`busy` when another instance holds it). It checks the content of the admin rows and hands their `seq` to `events_delete_expired`, which applies the realm's own retention by the database's clock (admin rows never before 90 days, user rows never before 1), the order and links of the chain and the anchor itself, whatever its arguments say. Admin rows go only from the start of the chain, never its head, and only while each verifies; the last one deleted becomes the realm's anchor in `event_chain_anchors`, in the same transaction, and a row that breaks the chain stays (`chainBreak`). Every deleting statement also moves the category's mark in `event_retention_marks` forward to the newest row it deleted, by a trigger on `events`, in the same transaction (#539).
  - `oldestEventTimes()` returns the time of each category's oldest event, for the `qauth_events_oldest_age_seconds` gauge.
- **`createAuthorizationCodesRepository(db)`**: Authorization code lifecycle
  - `create()`, `findByCode()`, `findByCodeIncludingUsed()` (spent and expired codes too, so a second redemption is recognised as a replay), `markUsed()`
- **`createRefreshTokensRepository(db)`**: Refresh-token lifecycle + family revocation
  - `create()`, `findByTokenHashIncludingRevoked()`, `revoke()`, `revokeFamily(familyId, reason)`, `revokeFamilyByAuthorizationCode(codeId, reason, tx?)` (the family whose first token carries `authorization_code_id`; returns `{ familyId, revokedCount }`), `revokeAllForUserAndClient(userId, clientId, reason, tx?)` (returns `{ revokedCount, treeIds }`, the Authority Trees that end with it)
  - `revokeAllForUser(userId, reason, { trees }, tx?)`, `revokeFamiliesOfSignIns(userId, authTimes, reason, { trees }, tx?)` and `revokeFamiliesOfSession(userId, sessionId, reason, { trees }, tx?)`: a person's own sign-out and the answers to a danger both use them, so each call says what happens to the person's Authority Trees (#1726). `trees: 'spare'` leaves a family with a `tree_id` alone while its client has `is_agent`; `'end'` leaves none.
  - `lockRotation(token, tx)` says what a rotated token of an Authority Tree was rotated into (#1729): when, and the live token that names it as the one it replaced, both rows locked until the transaction ends. `undefined` once that one was used or the family has ended. The new token's `access_token_jti` names the access token it was issued with.
  - A transaction that leaves an Authority Tree no live refresh token ends the tree when it commits, whatever method or statement revoked the last one (#1711): the trigger `refresh_tokens_end_tree_at_commit` (migration 0155) calls `agent_tree_end` with the token's `revoked_reason`. A walk that fails fails the commit, so run such a transaction in READ COMMITTED. The denylist is not written here.
- **`createEmailVerificationTokensRepository(db)`**: Verification tokens
  - `create()`, `findByTokenHash()`, `markUsed()`, `deleteExpired()`

#### Error Handling

Repositories use error classes from `@qauth-labs/shared-errors` with HTTP status codes:

```typescript
import { createDatabase } from '@qauth-labs/infra-db';
import { createUsersRepository } from '@qauth-labs/infra-db';
import {
  NotFoundError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';

const { db } = createDatabase({ connectionString: 'postgresql://…' });
const usersRepo = createUsersRepository(db);

try {
  const user = await usersRepo.findByIdOrThrow('invalid-id');
} catch (error) {
  if (error instanceof NotFoundError) {
    // Handle not found
    console.error(`Entity ${error.message}`);
    // error.statusCode === 404
  }
}

try {
  // The unique index lives on `user_credentials`, so this is the write that
  // raises on a duplicate registration — not the `users` insert.
  await credentialsRepo.create({
    userId: 'user-123',
    realmId: 'realm-1',
    providerType: 'password',
    externalSub: 'existing@example.com',
    credentialData: buildPasswordCredentialData('…', false),
  });
} catch (error) {
  if (error instanceof UniqueConstraintError) {
    // Handle unique constraint violation
    console.error(`Constraint violated: ${error.constraint}`);
    // error.statusCode === 409
  }
}
```

#### Audit Log Realm Filtering

`audit_logs` is read-only since #458: the auth server records events in the
[event store](#event-store), and migration 0031 copied every audit row there.
The table and its repository stay until a contract migration drops them after
one release; until then its rows can still be read, filtered by realm:

```typescript
import { createDatabase } from '@qauth-labs/infra-db';
import { createAuditLogsRepository } from '@qauth-labs/infra-db';

const { db } = createDatabase({ connectionString: 'postgresql://…' });
const auditLogsRepo = createAuditLogsRepository(db);

// Get all audit logs for a realm (security: ensures realm isolation)
const realmLogs = await auditLogsRepo.findByRealmId('realm-123', {
  limit: 50,
  eventType: 'auth',
  success: true,
});

// Get audit logs for a specific user within a realm
const userLogs = await auditLogsRepo.findByRealmAndUserId(
  'realm-123',
  'user-456',
  {
    limit: 20,
    descending: true,
  }
);
```

**Security Note**: Realm filtering ensures that users can only access audit logs from their own realm, preventing cross-realm data leakage.

#### Event Store

The `events` table (migration 0029) is both the transactional outbox and the
event log (ADR-019 Decision 8). Each row is one envelope of the event contract
(`@qauth-labs/shared-events`), plus `seq` (an identity) and `xid` (the writing
transaction's id, `pg_current_xact_id()`).

**The write rule.** An event is written in the transaction of the change it
records, so both commit or neither does. A caller that has a transaction
passes it to `emit`. A caller without one, such as a change that is a single
statement or an event that records no change, calls `emitInOwnTransaction`,
which writes the event in a short transaction of its own. Never emit after the
change's transaction has committed: the change would stay and the event could
be lost.

The auth server does not call the repository directly: its routes call
`emitUserEvent` (`apps/auth-server/src/app/helpers/user-events.ts`, #458),
which fills the realm, the request, the subject, the client and the actor, and
passes the route's transaction when it has one.

**The audit log's rows.** Migration 0031 copied every `audit_logs` row into
`events`: the type from `LEGACY_EVENT_MAP`, the type's category, `created_at`
as the time, the realm of the row's user, else its client, else the one its
metadata names, else the operator realm. `data` holds only the members the
type declares, and a required member an old row could not supply gets a fixed
value (`unknown`, `false`, `[]`, `0` or the nil UUID). The copy is idempotent.

```typescript
import { createEventsRepository, eventStreamStart } from '@qauth-labs/infra-db';

const events = createEventsRepository(db);

// Sign-out: the tokens are revoked and the event recorded, or neither.
await db.transaction(async (tx) => {
  await refreshTokensRepo.revokeAllForUser(
    userId,
    'logout',
    { trees: 'end' },
    tx
  );
  await events.emit(tx, {
    type: 'urn:qauth:event:user.signed_out:v1-rc.0',
    realm: realmId,
    actor: { type: 'user', id: userId },
    subject: { type: 'user', id: userId },
    data: {},
  });
});

// A reader keeps its position and reads on from it.
let position = eventStreamStart(realmId);
const page = await events.readAfter(realmId, position, 100);
position = page.next;
```

**The read rule.** Every read takes a realm id; there is no read across realms,
and a read that leaves it out does not compile. `seq` alone cannot order a
reader: two transactions can commit in the opposite order of their `seq`
values, and a reader that had passed the later one would skip the earlier.
`readAfter` returns only rows whose `xid` is below the snapshot's xmin
(`pg_snapshot_xmin(pg_current_snapshot())`). Every transaction below it has
ended, so no row can still appear before the last one returned, and reading on
from `next` never skips or repeats an event. After a page shorter than the
limit, `next` is that horizon, so a filtered reader does not scan the same old
rows again.

**The lag.** The price of that rule is lag: a transaction left open holds back
every event written after it began, until it ends. That holds for any
transaction that has written something, on any database of the same Postgres
server. `oldestUnreadEventAge()` measures the wait, and the auth server
publishes it on `/metrics` as `qauth_events_oldest_unread_age_seconds`. Keep
transactions short, and never hold one open across a network call.

Migration 0029 is expand-only: one `CREATE TABLE` and its `CREATE INDEX`
statements. Migration 0032 adds the hash chain of admin events and the trigger
that refuses updates (below). Migration 0033 adds the two functions a writer
reads through and the trigger that keeps each row's `xid` its transaction's.

**No updates.** A trigger refuses every `UPDATE` on `events`, for every role
whose statements fire it, the owner included, even one that matches no row.
Only the retention job deletes (#536), through `events_delete_expired`, which
takes only rows whose retention has ended (#1866). A writing role is granted `INSERT` on
`events` and `EXECUTE` on `events_admin_chain_head` and `events_own_row`, and no
`SELECT` (#827): with it, a writer could read every realm's events, request IPs,
user agents and admin diffs included. `eventsWriterGrantStatements(role)`
returns the statements; the grants map (#498) gives `web` and `api` the same,
and `db:grants` applies them. QAuth creates no database users; while every role
connects as one user, that user owns the table, and the hash chain shows an
admin event it removed.

#### Admin events and the hash chain

Every admin change becomes an admin event (ADR-020 §3, ADR-019 Decision 7,
#459), written with `emitAdminEvent` in the transaction of the change. Admin
events are always on: no environment key and no realm setting turns them off.
Tests refuse by default: a configuration key, a realm column or a member a realm
`jsonb` column's type declares whose name holds an event word (`event`, `audit`,
`log`, `sink`, …) fails them unless an allow list gives the reason it turns
nothing off. The event's `data.diff` lists the changed fields with every secret
masked as `***`, and `data.approvals` both approvals of a two-admin operation.

```typescript
await db.transaction(async (tx) => {
  const before = await realmsRepo.findByIdOrThrow(realmId, tx);
  const after = await realmsRepo.update(realmId, change, tx);
  await events.emitAdminEvent(tx, {
    realm: realmId,
    actor: { type: 'user', id: adminId },
    operation: 'realms.policies.write',
    target: { type: 'realm', id: realmId },
    before: toJson(before),
    after: toJson(after),
    approvals,
  });
});
```

`before` and `after` must be plain JSON: convert a `Date` or a `Buffer` first.

A realm's admin events form one hash chain. Each admin row stores the `hash`
of the realm's admin row before it as `prev_hash` (32 zero bytes for the
first), and its own `hash` is SHA-256 over the chain format's id,
`qauth-event-chain/1-rc.0`, and a NUL byte, `prev_hash`, the row's `xid` as 8
bytes (unsigned, big-endian) and the RFC 8785 canonical JSON of its envelope
(`eventChainHash`). The format id is a release candidate until 1.0.0
(ADR-018 §5): a change to what the hash covers raises it. A changed row no longer hashes to its `hash`; a removed row
leaves the next row's `prev_hash` pointing at nothing. `xid` is not in the
envelope, but readers take rows in `(xid, seq)` order, so a row whose `xid` was
moved below a reader's position would be hidden from that reader: hashing it
makes that row break the chain (#827). The writer reads its transaction's id
(`pg_current_xact_id()`) before the insert, which leaves the column to its
default.

- **One chain per realm.** The writer holds the realm's advisory transaction
  lock from reading the chain head to the end of its transaction, so the chain
  runs in `seq` order. A unique index on `(realm_id, prev_hash)` lets no two
  rows follow one hash: a REPEATABLE READ or SERIALIZABLE writer that read a
  stale head gets a unique violation (23505) or a serialization failure
  (40001) instead of forking the chain; retry it. `emitInOwnTransaction` runs
  an admin event under READ COMMITTED.
- **Only at the head.** The trigger `events_admin_follows_head` refuses an
  admin row whose `prev_hash` is not the realm's head, or whose `seq` was not
  the identity's, so a role that can insert cannot make a row the head of a
  realm forever.
- **Its own transaction's `xid`.** The trigger `events_xid_from_transaction`
  refuses any row, admin or user, whose `xid` is not the inserting
  transaction's (#827), so a role that can insert cannot put a row behind a
  reader's position.
- **Emit last.** Because the lock lasts to the end of the transaction, write the
  admin event last. A transaction that writes admin events to several realms
  writes them in a fixed order, by realm id, or two such transactions can
  deadlock.
- **Checked on write.** The writer reads its row back, in a savepoint, and
  throws if the row does not hash as written; the savepoint undoes the insert,
  so a row the chain would reject never commits, even when the caller catches
  the error. The writer reads through two `SECURITY DEFINER` functions, not
  the table: `events_admin_chain_head(realm_id)` returns the realm's head
  hash, and `events_own_row(id)` returns the row only to the transaction that
  wrote it. A third, `events_oldest_unread_time()`, gives the auth server, a
  writer, the store's lag for `/metrics`. `verifyChain` and
  `events:verify-chain` read the table: run them as a role that may, such as
  the table owner, not as a writer.
- **What the chain shows.** The hash is unkeyed: whoever can rewrite a row and
  every row after it, or cut the newest rows, leaves a chain that verifies.
  Keep the head `verifyChain` returns outside the database, and verify from it
  later: `verifyChain(realmId, head)` first checks that the head's own row is
  still there with its hash (`anchor_missing`, `anchor_mismatch`), so a chain
  cut back to before it, or rewritten up to it, fails. It reads no row before
  the head: a single row changed there shows only in a run from the start, so
  run both. Rows after the kept head rewritten to the end, or cut, leave no
  break; keep each new head.
- **The `xid` is in the hash.** A full `pg_dump` and restore keeps each row's
  `xid` as data and loads the rows before it creates the triggers, so the
  chain still verifies. A `pg_restore --data-only` into a migrated schema is
  refused row by row by `events_xid_from_transaction`; it needs
  `--disable-triggers`, as the table owner. Rows chained by a build of `main`
  between #825 and #827 hashed without the `xid` and fail verification at the
  first of them; that database is for development, so reset it.
- **Grants.** Run `eventsWriterGrantStatements(role)` again for a role that
  got the writer grants from an earlier build: the statements revoke what the
  role held and grant `INSERT` and `EXECUTE` on the three functions.

#### Event delivery

The delivery role (`@qauth-labs/server-event-delivery`, #460) hands each event
to each destination of a route, at least once and with the same id, through
`createEventDeliveriesRepository`:

- **Fan-out.** Each realm with a destination of a route kind has a position
  for that kind in `event_delivery_positions`. `fanOut` reads the realm's
  events after it, below the horizon (the read rule of the
  [event store](#event-store)), and writes one row per destination of the kind
  whose type and category filters match, in the transaction that moves the
  position. A crash before the commit writes and moves nothing; a second run
  writes no row twice (`event_deliveries_event_destination_unique`). It takes a
  `pg_try_advisory_xact_lock` per realm and kind and leaves a stream another
  node holds. A stream seen for the first time starts at the horizon, and the
  position of a realm whose last destination of a kind went is removed: a new
  destination receives events from about the time it was added, not the
  realm's history. A node moves and removes only the positions of the kinds it
  serves, so nodes with different routes, as during a rollout, do not move
  each other's.
- **Claims and leases.** `claim` takes due rows of the destinations it is
  given with `FOR UPDATE SKIP LOCKED`, counts the attempt and leases each row:
  `locked_until` and `next_attempt_at` become the lease's end, so a worker that
  dies leaves rows that come due again. `record` writes an outcome only while
  the claim still holds the row (same attempt, lease not given back), so a
  worker whose lease ran out cannot overwrite a newer attempt. A due row whose
  attempts are used up was interrupted on its last one and ends `failed`
  (`attempt_interrupted`). A row whose event is stored in a later layout than
  this release reads is left to a node that reads it. A `hold` outcome, for a
  destination that holds its events for now, gives back the attempt the claim
  counted and keeps the last failure, so holds never use up the attempts.
- **Clock.** Every time in the queue is epoch milliseconds from the worker's
  clock, not the database's: the lease and the retry schedule run on one clock,
  and a test can drive them.
- **Retention.** `minOffered(realmId)` is the lowest position every
  destination has finished: before the realm's oldest unfinished row, and at
  most the lowest of its positions. A row is deleted with its event (`ON DELETE CASCADE`).
- **Subjects.** A destination may list `subjects`: it then gets only events
  whose `subject` (type and id) is one of them; an empty list matches none.
- **Grants.** `eventDeliveryGrantStatements(role)`: `SELECT` on `events`,
  `SELECT`, `INSERT` and `UPDATE` on `event_deliveries`, every row privilege
  on `event_delivery_positions`, `SELECT` on `ssf_streams`, and `SELECT` on
  `ssf_stream_subjects (stream_id, event_subject_type, event_subject_id, ended_at)`,
  `realms (id, ssf_transmitter_enabled, issuer)` and
  `oauth_clients (id, enabled, suspended, scopes)`. Nothing else: not the raw
  subject a receiver sent, which may be an email address.

#### Base Repository Interface

All repositories follow a consistent interface defined in `BaseRepository`:

```typescript
import { BaseRepository } from '@qauth-labs/infra-db';

// BaseRepository provides a contract for common CRUD operations
interface BaseRepository<TSelect, TInsert, TUpdate> {
  create(data: TInsert, tx?: DbClient): Promise<TSelect>;
  findById(id: string, tx?: DbClient): Promise<TSelect | undefined>;
  findByIdOrThrow(id: string, tx?: DbClient): Promise<TSelect>;
  update(id: string, data: TUpdate, tx?: DbClient): Promise<TSelect>;
  delete(id: string, tx?: DbClient): Promise<boolean>;
}
```

This interface ensures consistency across all repositories and reduces code duplication.

### Connection Pool Management

Pool access comes from the instance returned by `createDatabase`, not a
singleton:

```typescript
import { createDatabase } from '@qauth-labs/infra-db';

const database = createDatabase({ connectionString: 'postgresql://…' });

// Direct pool access if needed
const client = await database.pool.connect();
try {
  const result = await client.query('SELECT NOW()');
  console.log(result.rows[0]);
} finally {
  client.release();
}

// Graceful shutdown
await database.close();
```

## Available Nx Commands

This library provides several Nx targets for database management:

### Migration Commands

```bash
# Generate new migration files
nx run infra-db:db:generate

# Run pending migrations
nx run infra-db:db:migrate

# Push schema changes directly (dev only)
nx run infra-db:db:push
```

In a deployment, migrations are applied by the migration runner
(`apps/migration-runner`, issue #474), not by drizzle-kit: one bundled Node
program that takes a Postgres advisory lock (`qauth:migrations`), applies the
pending migrations in one transaction with drizzle's `migrate()` and logs each
with its duration; `--check` lists the pending ones and changes nothing. Its
work, and the auth server's boot check, live in `src/lib/migrations/`, which
the package also exports as `@qauth-labs/infra-db/migrations`, an entry point
that loads only `pg` and `drizzle-orm`:

- `runMigrations({ connectionString, migrationsFolder, log })` and
  `checkMigrations(...)`, what the runner and its `--check` run.
- `readMigrationStatus(db, entries)`: the pending migrations by drizzle's own
  rule (newer than the newest applied `created_at`), and how many applied ones
  the list does not know (a database ahead of the code).
- `waitForMigrations(db, entries, { waitMs })`: waits while the database is
  behind, then throws `MigrationsPendingError` naming the missing migrations.
- `MIGRATION_LOCK_NAME`, `acquireMigrationLock` and `releaseMigrationLock`,
  for any step that must not run beside a migration.

```bash
# Build and run the runner against DATABASE_URL, or only check
pnpm nx run migration-runner:migrate
pnpm nx run migration-runner:migrate -- --check
```

### The roles' database users

ADR-019 Decisions 8 and 9 give each service role a Postgres user of its own
(issue #498). `src/lib/database-users/grants-map.ts` is the map: for each
table, which role may `SELECT`, `INSERT`, `UPDATE` or `DELETE` it, the columns
`delivery` reads of tables it may not read whole, and the definer functions
each role may execute. Its unit test holds the rules that must not drift:
every table of the schema is in it, `realm_keys` is the signer's alone, only
the signer writes `realm_public_keys`, no role writes `audit_logs`, and each
role holds what the grant builders below give it.

```bash
# As the owner of the tables (the migration runner's user), name each role's user
DATABASE_URL=postgresql://qauth_owner:…@host:5432/qauth \
DB_USER_WEB=qauth_web DB_USER_API=qauth_api DB_USER_ADMIN=qauth_admin \
DB_USER_SIGNER=qauth_signer DB_USER_DELIVERY=qauth_delivery \
  pnpm nx run infra-db:db:grants            # apply; --check reports drift, --print the SQL
```

It creates no user and sets no password, and with no `DB_USER_*` set it does
nothing. It runs in one transaction under the migration lock, revokes what each
user held on the schema, grants the map, and commits only when every user holds
exactly that, `PUBLIC` and every role the user can reach (`SET ROLE` included)
counted. It refuses a user that is a superuser, owns the tables, has
`REPLICATION`, `CREATEROLE` or `BYPASSRLS`, belongs to a predefined role that
reads past the grants, or may create schemas. The migration runner applies
the same grants after its migrations. The package exports the module as
`@qauth-labs/infra-db/grants`, which loads only `pg`.

### Database Management

```bash
# Open Drizzle Studio for database management
nx run infra-db:db:studio

# Drop all tables (DANGER: use with caution)
nx run infra-db:db:drop
```

### Seeding

`db:seed-oauth-clients` seeds a realm's clients. It requires `DATABASE_URL` in the environment (or in the repo-root `.env`, read when it exists; a variable the environment sets wins). It is the auth server's `src/seed-oauth-clients.ts` (#533), which this library's target runs. For a client to develop with, see [A client for local work](#a-client-for-local-work).

```bash
# Idempotent OAuth-client provisioner (additive; production-safe)
# Reads a realm file (the seed manifest is one); applies its policies and
# clients through the realm-file import, in one transaction; generates a
# 32-byte secret for each client that authenticates with one; argon2id-hashes
# it; writes it once to a new file only you can read, `--secrets-file` or one the
# command names (the DB only keeps hashes; Nx stores what a target prints, so the
# secret is never on STDOUT here). A private_key_jwt or public client gets no secret. Existing client_ids are skipped unless
# `--rotate` (converge and re-issue the secret) or `--sync` (converge, keep the
# secret) is passed; `--dry-run` prints the plan and changes nothing. Every run
# writes one row to the realm's admin audit log.
nx run infra-db:db:seed-oauth-clients -- --manifest=/path/to/manifest.json [--rotate | --sync] [--dry-run] [--secrets-file=/path/to/secrets.txt]

# Import accounts from another identity provider (#648): Argon2id and PBKDF2
# hashes, one JSON record per line. A record may say which id the account keeps as
# its sub, and what the person has besides a password (#1343): an authenticator
# app (its key needs the server's KEK), upstream identities, required actions,
# roles, groups and attributes. The report maps each source subject to its sub and
# lists what the realm did not have for it; a record whose account exists is
# skipped; --dry-run writes only the report.
# --retire-imported-hashes, in place of the two files, replaces the PBKDF2
# hashes no sign-in has replaced yet with ones no password matches (#1342). The
# command is the auth server's `src/import-users.ts`; the guide
# is https://docs.qauth.dev/operate/importing-users/.
nx run infra-db:db:import-users -- --realm=<realm name> --file=/path/to/users.jsonl --report=/path/to/report.jsonl [--dry-run]

# Operator-only suspension of one client (or --lift to end it). Keep the single
# quotes: a client_id may be a URL its owner chose, and your shell reads what is
# not quoted
nx run infra-db:db:suspend-oauth-client -- '--realm=<realm name>' '--client-id=<client_id>' [--lift]

# Set (or --clear) an operator-provisioned client's verified domain; the secret stays
nx run infra-db:db:set-client-verified-domain -- '--realm=<realm name>' '--client-id=<client_id>' (--domain=<domain> | --clear)

# List the clients, per realm, with a redirect URI the consent screen cannot show or whose query carries an authorization response parameter (read-only)
nx run infra-db:db:list-unshowable-redirect-uris -- [--realm=<realm name>]
```

The targets above run through the executor in `tools/operator-tool`, which starts the script with the arguments as they were typed and no shell in between. A new operator tool uses it too, not `nx:run-commands`.

The manifest of `db:seed-oauth-clients` is a realm file (`urn:qauth:realm-file:v1-rc.0`, [The realm file](https://docs.qauth.dev/reference/realm-file/)), and a manifest written for an earlier release is one as it is: a manifest is the subset of the format without `format`, `policies` and a client's `environment`, which a file may add. Its smallest shape:

```json
{
  "realm": "default",
  "clients": [
    {
      "client_id": "example-service",
      "name": "Example Service",
      "grant_types": ["client_credentials"],
      "scopes": ["read:things"],
      "audience": ["https://api.example.com"]
    }
  ]
}
```

#### A client for local work

A realm needs no seed: the auth server creates the default one, `master` unless `DEFAULT_REALM_NAME` names another, at its first start on a migrated database. Start it once. Then save this as `local-clients.json` at the root of the repository, where Git ignores it, with your app's own redirect URI:

```json
{
  "realm": "master",
  "clients": [
    {
      "client_id": "dev-client",
      "name": "Development client",
      "grant_types": ["authorization_code", "refresh_token"],
      "redirect_uris": ["http://localhost:4200/callback"],
      "scopes": ["openid", "profile", "email", "offline_access"],
      "token_endpoint_auth_method": "none"
    }
  ]
}
```

```bash
# From the root of the repository
pnpm nx run infra-db:db:seed-oauth-clients -- --manifest="$PWD/local-clients.json"
```

`dev-client` is a public client: it has no secret and uses PKCE. For one with a secret, leave `token_endpoint_auth_method` out: the command makes the secret and names the file it is in. A second run changes no client, and `--sync` applies what you changed in the file.

#### How the seeder reads a manifest

The target realm must already exist. The schema is the realm file's (`@qauth-labs/realm-file`), whose sections reuse `src/scripts/seed-manifest.ts`'s; it lists the full set of optional fields (`description`, `response_types`, `redirect_uris`, `require_pkce`, `token_endpoint_auth_method`, …). Every object is strict: an unknown member, a `client_secret` among them, fails the whole file, and so does a `client_id` listed twice, a member of a key set beside `keys`, or a URL with a user name or password. A file holds no secret: the seeder generates every client secret.

How the seeder treats each `clients` entry (#533):

- **The realm lacks the client:** it is created, managed by the operator. A `client_id` kept for a client no realm file manages (the system client's, a CIMD `client_id`) is refused.
- **The realm holds it:** without a flag it is skipped, whoever manages it. With `--sync` a client the operator manages is converged on its entry, field by field, its secret hash unchanged; with `--rotate` it is converged and given a new secret too. Neither rewrites a client a developer owns, one that registered itself, a CIMD client, the system client or a service account's client: such an entry is refused by name and the rest is applied, and the seeder exits `1`. `--rotate` vouches for a client that is none of those and that no operator path is known to have written (`provisioned_by_operator` false): it marks it provisioned by the operator and converges it.
- **An entry converges whole.** A member the entry leaves out takes its default, as in any realm file: an entry without `environment` stores `production`, whatever the client held. A client an entry moves off a secret-based method has its secret retired (#1138): `--sync` writes a hash no secret matches over its old one, as `--rotate` does for every client without a secret. A client `--sync` moves onto a secret-based method holds no secret it can use: the seeder names it and exits `1`; run its entry with `--rotate` to issue one.
- **`policies`** go through the realm policy store, as the admin API's import applies them, against the policies version the plan was made on. A secret policy field is never set by a file. The realm's policies must be stored, which the auth server does at boot: on a realm no server has booted against, a file with `policies` is refused, since each field it leaves out would take the seeder's environment, not the server's.
- **`cimd_clients`, `resources` and `system_client`**, which the import does not plan yet, are applied as before, each entry converged on the file.

The run is one transaction: it commits whole, or nothing does, and the secrets are printed after the commit. It writes one row to the realm's admin audit log: actor kind `host_operator`, the operating-system user (name, uid, login uid, `SUDO_USER` as reported) and the host name, the arguments, the plan and what the run did beside it, never a secret; the row's operation is `realms.imports.apply`, or `realms.imports.plan` for a `--dry-run`. A run that fails changes nothing and writes a `failed` row in a transaction of its own, with who ran it, the mode and the name of the error. The seeder reads only the clients the file names, so a realm of any size is seeded. Each client created, changed or given a new secret is recorded as an event (`client.created`, `client.updated`, `client.secret_rotated`, …) with the actor `operator_cli`.

Only a `clients` entry that authenticates with a secret gets one (#1138): `token_endpoint_auth_method` `client_secret_basic`, `client_secret_post`, or none at all, which the seeder writes as `client_secret_basic`. The seeder prints that secret once, under the client's id, with its `fingerprint:` and `action:`. An entry with `private_key_jwt` or `none` gets no secret, on creation and on `--rotate`: its `client_secret_hash` is a hash no secret matches, as on such a client the admin API's `clients.create`, the system client's provisioner or a CIMD resolution writes, and the report names it on one line, `<client_id>: created, no secret (authenticates with private_key_jwt)`, with no `secret:` or `fingerprint:` line. QAuth 0.2.6 and earlier printed a secret for such an entry too. The auth server refuses that secret for a `private_key_jwt` or `none` client, but it would authenticate the client once its method changed to `client_secret_basic` or `client_secret_post`. To drop it, run the entry once more with `--rotate`: the rotation writes the hash no secret matches over it, and the old secret then verifies nowhere.

`post_logout_redirect_uris` lists where the end-session route may send the browser after a logout (OpenID Connect RP-Initiated Logout 1.0 §3.1, #675). The route matches a requested URI exactly, and each entry must pass the same rule as a redirect URI, but for the query rule of #929, which is a redirect URI's only. Without the list, `oauth_clients.post_logout_redirect_uris` is `[]` and the route never redirects. Dynamic registration and CIMD documents set it too.

`backchannel_logout_uri` is where QAuth POSTs a logout token when a session that signed in to the client ends (OpenID Connect Back-Channel Logout 1.0, #624), and `backchannel_logout_session_required: true` asks for `sid` in it. The URI must be an absolute `https` URL with a host, no user name or password and no fragment. A manifest entry is the operator's: the URI is stored with `admin` as its source (`oauth_clients.backchannel_logout_uri_source`), so the egress allowlist (`EGRESS_ALLOWLIST_PATH`) may open it for the client's realm. A URI dynamic registration or a CIMD document sets is the client's own: it must resolve to public addresses only, and the allowlist never opens it. A CIMD entry in the manifest cannot carry the field: its document does.

`webauthn_allowed_origins` lists the extra origins a native app's passkey ceremonies may come from (#467), in the form a browser writes in `clientDataJSON.origin`: an Android app's `android:apk-key-hash:<base64url SHA-256 of its signing certificate>`, or an `https` origin under the RP ID. The manifest is the only way to set `oauth_clients.webauthn_allowed_origins`: no route writes it, so a client cannot widen where its passkeys are accepted.

`client_credentials_scopes` lists the scopes the `client_credentials` grant may issue to the client, out of its `scopes` (#891). A `client_credentials` token names no user, so a client that also signs users in, such as a relying party that receives SSF events, lists only what it needs as itself (`["ssf:stream"]`), and the scopes its users grant it reach only the tokens a user granted: the token endpoint refuses any other scope on that grant with `invalid_scope`. Without the list the grant may issue any scope of `scopes`, as before. The manifest refuses a scope `scopes` does not hold, an empty list, and the list on a client without the `client_credentials` grant. No route or registration path sets `oauth_clients.client_credentials_scopes`: dynamic registration, CIMD documents and `/api/clients` leave it NULL, and no owner route can change it. A `cimd_clients` entry takes the list too (#956): a CIMD client's document may declare `client_credentials`, so for a CIMD client NULL means the grant issues no scope at all, and the entry's list opens it for the scopes it names, out of the entry's `scopes`. Every run writes a `cimd_clients` entry's list, or NULL when it has none, without `--rotate`, and a CIMD resolution never changes it. The seeder writes an existing client only with `--sync` or `--rotate`: add the list to the entry and run it with `--sync`, which keeps the client's secret. `--sync` and `--rotate` refuse an entry without the list for a client whose row has one (`client_credentials_scopes_dropped`), since writing the entry would lift it; to lift it on purpose, set the column to NULL first.

`dpop_bound_access_tokens: true` marks a client that always uses DPoP at the token endpoint (RFC 9449 §5.2, #480): while `DPOP_ENABLED` is on, the auth server refuses its token requests that carry no `DPoP` proof, whatever the grant. Omitted, it is `true` for a `native_backend` client (ADR-017 question 24, #716) and `false` for any other. Only the operator sets `oauth_clients.dpop_bound_access_tokens`, in the manifest, an import or the admin API: dynamic registration, CIMD documents and `/api/clients` leave it `false`.

`verified_domain` is the domain the operator verified for the client (ADR-019 Decision 6, #593), such as `notes.example.com`. Consent and every other screen that names the client show it first, above the name the client declares, and highlight its registrable domain. It is stored lower case and in ASCII form (`bücher.example` becomes `xn--bcher-kva.example`); a URL, a port, an IP address or a single label is refused. It counts only while the client is operator-provisioned, so an owner who changes the redirect URIs also takes it off the screens. Without it the screens say the app is unverified and show the host that receives the code. Setting it is a security operation of the admin API (`clients.update`, `qauth:admin:security`); until that ships, the manifest and `db:set-client-verified-domain` are the only ways to set `oauth_clients.verified_domain`: dynamic registration, CIMD documents and `/api/clients` leave it empty, and a CIMD entry may not carry it, because a CIMD client's verified domain is the host of its client id. The seeder writes an existing client only with `--sync` or `--rotate` (which also issues it a new secret). To set or clear the domain of an existing client without the manifest, run `db:set-client-verified-domain` (#914): it writes `verified_domain` and `updated_at` and nothing else, normalises the value as the manifest does, and refuses what the manifest refuses (a public suffix too, such as `co.uk` or a shared-hosting suffix such as `eu.org`). It refuses a CIMD client and a client that is not operator-provisioned, since the screens read the column only while `provisioned_by_operator` is true; `--clear` works on any client. Each change is recorded, in the same transaction, as a `client.verified_domain_changed` event (actor `operator_cli`, the operating-system user when there is one, with the domain before and after); the manifest's writes of the column record the same event (#533). A later `--sync` or `--rotate` writes the manifest entry's `verified_domain` over the value (an entry without one clears it), so put the domain in the manifest too. The database refuses a value that is not in the stored form (lower case, `xn--` labels, two or more labels, no port).

A redirect URI the consent screen cannot show (#593: a host that is not a DNS name of valid labels, such as one with an underscore; an IPv6 address that is not loopback; a scheme over 64 characters) is refused by every registration path and by the manifest, which a client stored before that may still hold. So is a redirect URI whose query carries a parameter of the authorization response, `code`, `state`, `iss`, `error`, `error_description` or `error_uri` (#929, OAuth 2.1 §2.3), and the manifest refuses one in `system_client` too; a post-logout redirect URI may still carry one. `db:list-unshowable-redirect-uris` lists those clients per realm, or for one `--realm`, with why each URI fails and who can replace it (#914). It only reads, and reads no column newer than migration 0023, so it runs against a 0.1 database before an upgrade. It exits 0 when there are none, 1 when it lists any, 2 on a usage error and 3 when it could not run; Nx turns every non-zero exit into 1, so a script that tells them apart runs `pnpm --dir libs/infra/db exec tsx src/scripts/list-unshowable-redirect-uris.ts`. The auth server's boot (on a process with the `web` role) names such clients too, with this command.

The seeder marks its clients `provisioned_by_operator = true`, and so is the system client the developer portal signs in as. Only such a client receives authorization error responses by automatic redirect (RFC 9700 §4.11.2); every client created through `POST /oauth/register`, a CIMD document or `POST /api/clients` gets them on an issuer page. A `--rotate` run vouches for a client that migration 0023's backfill left unmarked and that no developer, registration or document wrote: it sets the marker and converges the client on its entry.

`oauth_clients.enabled` is the client owner's switch: `PATCH /api/clients/:id` may set it either way. An operator who must keep a client off **suspends** it instead (`oauth_clients.suspended`, `suspended_at`). A suspended client is refused wherever a disabled one is, no route writes the column, and a CIMD re-resolution never touches it. `db:suspend-oauth-client` sets or lifts it in one transaction with a `client.suspended` / `client.suspension_lifted` event (actor `operator_cli`, the operating-system user when there is one); a suspension also revokes, in that transaction, every refresh token of the client (`client_suspended`) and spends its unredeemed authorization codes, so lifting it brings none back (#893). Suspending a client, by any `UPDATE`, also records when in `oauth_clients.not_valid_before`: migration 0085's triggers set it as the row changes and move it to the commit of the suspending transaction, keep it from moving back, and leave it as it is when the suspension lifts or `enabled` changes; a client suspended when 0085 ran has the time of the migration. The auth server refuses every refresh token, code and access token the client was issued before that time (#1111), and `UpdateOAuthClient` cannot name the column. The equivalent by hand, `UPDATE oauth_clients SET suspended = true, suspended_at = <epoch ms> WHERE client_id = '<client_id>'`, revokes nothing at once, but what it leaves is refused at its next use; lifting it with `--lift` (or the admin API's `clients.enable`) revokes what it left, since a suspended client obtains nothing. Lifting a suspension leaves `enabled` as it is. Migration 0023 suspends every client that was disabled when it ran, since the row does not record whether the operator or the owner disabled it.

## Project Structure

```
libs/infra/db/
├── src/
│   ├── lib/
│   │   ├── db.ts              # createDatabase factory + pool/Drizzle client
│   │   ├── admin-audit/       # canonicalizeJson (RFC 8785), maskSecrets, row hash, grants
│   │   ├── repositories/      # Repository pattern implementations
│   │   │   ├── index.ts        # Factory exports
│   │   │   ├── base.repository.ts  # Base repository interface
│   │   │   ├── admin-audit-log.repository.ts  # admin_audit_log (append-only, hash-chained)
│   │   │   ├── users.repository.ts
│   │   │   ├── realms.repository.ts
│   │   │   ├── oauth-clients.repository.ts
│   │   │   ├── oauth-consents.repository.ts
│   │   │   ├── refresh-tokens.repository.ts
│   │   │   ├── authorization-codes.repository.ts
│   │   │   ├── email-verification-tokens.repository.ts
│   │   │   ├── api-keys.repository.ts
│   │   │   ├── audit-logs.repository.ts
│   │   │   ├── realm-keys.repository.ts  # realm_keys / realm_public_keys (signer only)
│   │   │   ├── sessions.repository.ts    # sessions (realm-bound lookups)
│   │   │   └── integration-setup.ts
│   │   ├── schema/
│   │   │   ├── index.ts        # Main schema exports
│   │   │   ├── core.ts         # Core tables: realms, users, oauth_clients, api_keys
│   │   │   ├── tokens.ts       # email_verification_tokens, authorization_codes, refresh_tokens
│   │   │   ├── consents.ts     # oauth_consents
│   │   │   ├── sessions.ts     # sessions, session_clients (ADR-019 Decision 3)
│   │   │   ├── audit.ts        # audit_logs (read-only since #458)
│   │   │   ├── admin-audit.ts  # admin_audit_log, admin_audit_log_checkpoints (ADR-019 Decision 7)
│   │   │   ├── roles.ts        # roles, user_roles (currently unused)
│   │   │   ├── keys.ts         # realm_keys, realm_public_keys (ADR-019 Decision 9)
│   │   │   ├── enums.ts        # PostgreSQL enum types
│   │   │   └── sql-helpers.ts  # EPOCH_MS_NOW, JSONB_EMPTY_ARRAY, bytea
│   │   └── types/              # Repository/database type definitions
│   ├── scripts/
│   │   ├── seed-manifest.ts           # The seed manifest's section schemas, which the realm file reuses
│   │   ├── client-suspension.ts       # Operator suspension logic
│   │   └── suspend-oauth-client.ts    # Operator suspension CLI
│   ├── index.ts               # Public API: createDatabase, schema, factories, types
│   └── qauth-schema.dbml      # Database schema visualization (DBML format)
├── drizzle/                   # Migration files (0000_young_vermin.sql … 00NN)
│   └── meta/                  # Migration metadata / snapshots
├── drizzle.config.ts          # Drizzle configuration
├── project.json               # Nx project configuration
└── README.md                  # This file
```

## Schema Overview

### Core Tables

- **realms**: Multi-tenancy support, each realm is an isolated tenant
- **users**: Pure identity anchor. Since migration 0011 (ADR-002, #230) it carries **no** `email`, `email_normalized` or `password_hash` — all credential data lives in `user_credentials`
- **user_credentials**: One row per authentication method per user (`password`, `wallet`, …), keyed by `(realm_id, provider_type, external_sub)` — the sole duplicate-registration guard
- **user_attributes**: Normalized claims (email, name, …) with a source and verification state; resolved in the ADR-002 trust order `wallet > oidc_* > self_reported`
- **user_required_actions**: What a user must do at the next sign-in (#635, migration 0059): `update_password`, `setup_mfa`, `setup_passkey` or `complete_profile`, with who asked (`admin` or `user_report`). One row per `(user_id, action)`; the user must belong to the row's realm (`(user_id, realm_id)` → `users`), and the user's or the realm's deletion deletes the rows
- **realm_session_revocations**: A realm-wide sign-out an admin or an emergency key retirement asked for (#1510, migration 0127): its bounds (`active_since`, `created_through`), who asked, and its progress (`state`, `total`, `ended`, `families`, `cursor`). The realm's deletion deletes the rows. The same migration adds two `SECURITY DEFINER` functions the `admin` role alone runs: `realm_keys_metadata` answers what each key of a realm is, never its material nor what wraps it, and `session_logout_deliveries` answers where the back-channel logout of named ended sessions stands
- **user_session_epochs**: Each user's session epoch (#642, migration 0062): `epoch`, how many times the owner's password reset advanced it, and `advanced_at`, when it last did, in epoch ms on the auth server's clock. One row per user, none before the first reset; the user must belong to the row's realm (`(user_id, realm_id)` → `users`), and the user's or the realm's deletion deletes the row
- **user_recovery_codes**: Each account's recovery codes (#649, migration 0064): one row per code of the current set, 10 to a set, with `code_hash` (the code's salted hash from the password hasher, never the code), `created_at`, `used_at` (unset while the code is unused) and `confirmed_at` (unset until the person confirmed they saved the set; the sign-in engine replaces a set nobody confirmed), in epoch ms on the auth server's clock; `lookup_digest` (0066, #655) is the code's lookup digest, only in the sets of an account with no address, which a code alone finds (NULL in every other set). A new set replaces the old one; the user must belong to the row's realm (`(user_id, realm_id)` → `users`), and the user's or the realm's deletion deletes the rows
- **realm_upstream_providers**: A realm's generic upstream OIDC providers (#639, migration 0060): `type` (`oidc_` plus a lower-case alias, one per realm), `display_name`, `display_order`, `hidden` (off the sign-in list, still reachable by direct routing), `enabled`, `marks_verified` (ADR-020 §3) and `config` (the stored provider config, its client secret sealed). The realm's deletion deletes the rows
- **upstream_provider_mappers**: The claim mappers of a realm's upstream identity providers (#713, migration 0121): each attached to one generic provider (`provider_type`, with the realm the key of `realm_upstream_providers`) or one AuthMethod plugin (`plugin_id`), never both, with a `name` unique there, a `definition` (the mapper: claim path, attribute, transform) and a `version`. Deleting the provider deletes them; a plugin state written for another package or type drops them
- **oauth_clients**: OAuth 2.1 client registrations with PKCE support

### Token Tables

- **email_verification_tokens**: Email verification tokens with expiration, pointed at a `credential_id`
- **authorization_codes**: OAuth authorization codes with PKCE challenges, plus `auth_time` (0013) and `assurance_level` (0016, ADR-010); `session_id` (0042, #549) names the browser session behind the code, the ID token's `sid`, and a deleted session sets it to NULL; `amr` (0065, #662) holds the RFC 8176 methods the browser session proved, NULL or a non-empty list and only beside an `auth_time`, for the ID token's and the access token's `amr`; `upstream` (0103, #1176) holds the type of the upstream provider whose proof the sign-in took, copied from the browser session, only beside an `auth_time`, for the tokens' `qauth_upstream`
- **refresh_tokens**: Refresh tokens with rotation support; `auth_time` and `amr` (0065, #662) hold the sign-in behind the family, copied from the code and kept by every rotation, for the access tokens' `auth_time` and `amr` (NULL when no sign-in backs the family or it predates 0065); `upstream` (0103, #1176), the code's upstream provider, kept the same way, for the access tokens' `qauth_upstream`

### Federation Tables

- **oid4vp_request_states**: OID4VP request/response correlation — realm-scoped, unique `state_hash`, a DCQL query, expiry and single-use `redeemed_at`. Unused unless `WALLET_FEDERATION_ENABLED` is on

### Key Tables (ADR-019 Decision 9)

- **realm_keys**: Each realm's keys, one row per key, per purpose and (for webhook and upstream client-assertion keys) per `scope_id`. The material is stored envelope-encrypted (`ciphertext`, `iv`, `wrapped_dek`, with `kek_ref` naming the KEK and `aad_version` the associated-data layout). `status` is `next`, `active`, `retired` or `compromised`; a partial unique index allows one `active` key per realm, purpose, scope and algorithm, and `kid` is unique per realm. Only the signer's database user may read it once the per-role grants (#498) are applied
- **realm_public_keys**: The public JWK of every published key, keyed by `(realm_id, kid)`. Its foreign key to the `realm_keys` row covers `purpose`, `algorithm` and `status` with `ON UPDATE CASCADE`, so a status change on the key row (a compromise included) reaches the public row in the same statement; change the status on `realm_keys` only. Every role may read it for the JWKS and for verification. Symmetric purposes have no row here: CHECKs require a `kty` other than `oct` and refuse private JWK members

### Event Store (ADR-019 Decision 8)

- **events**: One row per event, written in the transaction of the change it records: the envelope's `id` (a UUIDv7, unique), realm, category, type, time, actor, subject, client, request and `data`, plus `seq` (an identity), `xid` (the writing transaction, `xid8`) and `schema_version` (the row layout, 1). Readers take a realm's rows in `(xid, seq)` order below their snapshot's xmin (`idx_events_realm_position`). Also indexed by `(realm_id, type)`, by `subject_id` and by `(realm_id, category, time)` for retention (#536). No foreign keys: an event outlives the realm, user or client it names
- **event_chain_anchors**: Per realm, the `seq` and `hash` of the last admin row the retention job deleted: the oldest admin row left carries that hash as its `prev_hash`, and `verifyChain` starts there. Written by the job in the transaction that deletes the rows, and only moved forward (#536)
- **event_retention_marks**: Per realm and category (`user`, `admin`), the `xid` and `seq` of the newest event deleted. Written only by the trigger `events_move_retention_marks` (migration 0084), as the table's owner, in every statement that deletes events, the retention job's or any other, and only moved forward; the event API answers a cursor before the mark of a category it reads `cursor_expired` (#539). The `admin` role reads it; no role writes it
- **event_plain_cursor_limits**: One row, written by migration 0146: the `xid` of the migration's own transaction. The event API refuses a cursor in the plain form of releases before 0.4.2 that names a later one (#1868), as nothing authenticates that form. The `admin` role reads it; no role writes it

- **event_deliveries**: One row per destination (`destination_kind`, `destination_id`) and event (`event_id`, `ON DELETE CASCADE`), unique on that triple: status (`pending`, `delivered`, `failed`), attempt count, `next_attempt_at`, `locked_until` (the lease), last status code and error class, and the event's realm, position (`event_xid`, `event_seq`) and time. Partial indexes on pending rows serve the claims, `minOffered` and the lag (#460)
- **event_delivery_positions**: The fan-out's position in each realm's stream, per route kind that has a destination there; keyed by `(realm_id, destination_kind)` (#460)

### Admin Audit Tables (ADR-019 Decision 7)

- **admin_audit_log**: One row per admin operation, written in the transaction of the change. Keyed by `(realm_id, seq)`: one hash chain per target realm, `seq` from 1 without a gap, each row carrying the previous row's hash (`prev_hash`) and its own (`row_hash`). It records the actor kind (`human_admin`, `service_account`, `break_glass_operator`, `host_operator`), the actor and the actor's realm, the full act chain when the actor acted for a user, the operation id and class, its effects and outcome, the diff with secrets masked, the approvals, the request digest, the trace id and the time. No foreign keys: a realm's record outlives the realm row. Append-only by trigger; a writing role is granted `INSERT` and `SELECT` only
- **admin_audit_log_checkpoints**: The `seq` and `row_hash` of the last row each prune removed, so the oldest retained row still verifies. Written by `admin_audit_log_prune()`; a trigger accepts a checkpoint only over an unbroken run of rows at least 90 days old. Append-only too
- **admin_roles**: A realm's custom admin roles (migration 0043, ADR-019 Decision 7, #510): a name unique in the realm, never a built-in role's, and permission ids from the auth server's catalog; disabled, never deleted while a grant names it. Read by realm id first (#489)
- **admin_grants**: Which account administers which realm through which role (migration 0043, #510): a built-in role by name or a custom role by id, one target realm or every realm (NULL), the creator, and the creation, revocation and last security-change times in epoch ms. The triggers `admin_grants_realm_rule` (only an operator-realm account holds a grant on every realm or another realm; a custom role only within its realm), `admin_grants_insert_live` (written live, at the database's time) and `admin_grants_revoke_only` (revoked, never changed) hold for every writer. Read by realm id first: the realm a grant covers, or its account's realm; revoked only from its account's realm (#489)

### Additional Tables

- **sessions**: Browser sessions (ADR-019 Decision 3, #468): one row per account signed in on one browser, in one realm. The `id` (`uuidv7()`) is the session's `sid`. Holds the authentication (`auth_time`, `amr`, `assurance_level`, and `upstream`, the type of the upstream provider whose proof the sign-in took, 0103, #1176), the address and user agent at creation, `last_seen_at`, the absolute end `expires_at`, and `revoked_at` with `revoked_reason` (set together). `(user_id, realm_id)` references `users (id, realm_id)`, so a session never names a user of another realm. Not stored here: the cookie, the CSRF values and the consent scopes. The auth server writes it through the session service (#469) at every browser sign-in and reads it whenever it resolves the session cookie (#488)
- **session_clients**: The clients a session has served, keyed by `(session_id, oauth_client_id)`, for back-channel logout. Written in the transaction that mints an authorization code, under a share lock on the live session (`recordClient`, #549); read by session, by user or by client within a realm, for live sessions only. Revoking the session deletes its rows and returns them; deleting the session or the client deletes them too
- **audit_logs**: The audit log of the releases before the event store; read-only since #458, its rows copied into `events`
- **api_keys**: Environment-gated static developer API keys (ADR-008 §6)
- **roles**: Role-based access control (currently unused)
- **user_roles**: User-role assignments

### Key Features

- **UUIDv7 Primary Keys**: Time-ordered UUIDs for better index performance
- **JSONB Columns**: Flexible storage for metadata, policies, and arrays
- **PostgreSQL Enums**: Type-safe enums for grant types, response types, auth methods
- **Optimized Indexes**: Composite indexes, partial indexes for active records
- **Multi-tenancy**: All data scoped to realms for isolation

## Development

### Adding New Schemas

1. Create schema files in `src/lib/schema/`
2. Export them from `src/lib/schema/index.ts`
3. Generate migrations using `nx run infra-db:db:generate`
4. Review the generated migration file in `drizzle/` directory
5. Run migrations using `nx run infra-db:db:migrate`

### Schema Visualization

The database schema is available in DBML format at `src/qauth-schema.dbml`. You can:

- View it on [dbdiagram.io](https://dbdiagram.io) for visual representation
- Use it for documentation purposes
- Import it into database design tools

### Testing Database Connection

```typescript
import { createDatabase } from '@qauth-labs/infra-db';

const database = createDatabase({ connectionString: 'postgresql://…' });
const isConnected = await database.testConnection();
if (!isConnected) {
  throw new Error('Failed to connect to database');
}
```

## Fastify Integration

For Fastify applications, use the [`@qauth-labs/fastify-plugin-db`](../../fastify/plugins/db/README.md) plugin which wraps this library and provides:

- Automatic database connection lifecycle management
- Fastify instance decoration with `fastify.db` (Drizzle ORM) and `fastify.dbPool` (connection pool)
- Integration with Fastify's `onReady` and `onClose` hooks
- TypeScript type definitions for Fastify

**Example with Fastify**:

```typescript
import Fastify from 'fastify';
import { databasePlugin } from '@qauth-labs/fastify-plugin-db';

const fastify = Fastify();

// Register the database plugin
await fastify.register(databasePlugin);

// Use Drizzle ORM via fastify.db
import { schema } from '@qauth-labs/infra-db';
const { users, oauthClients } = schema;

fastify.get('/users', async (request, reply) => {
  const allUsers = await fastify.db.select().from(users);
  return { users: allUsers };
});

// Or use connection pool directly
fastify.get('/health', async (request, reply) => {
  const result = await fastify.dbPool.query('SELECT NOW()');
  return { timestamp: result.rows[0].now };
});
```

The Fastify plugin automatically manages the database connection lifecycle, so you don't need to manually call `database.close()` when using the plugin.

## Schema Design Principles

### Performance Optimizations

- **UUIDv7 Primary Keys**: Time-ordered UUIDs provide better B-tree index performance
- **BIGINT Timestamps**: Epoch milliseconds for efficient storage and queries
- **JSONB for Arrays**: Efficient storage and querying of arrays (grant_types, scopes, etc.)
- **Composite Indexes**: Optimized for common query patterns
- **Partial Indexes**: Index only active/valid records (e.g., `WHERE used = false`)

### Type Safety

- **PostgreSQL Enums**: Database-level validation for grant types, response types, auth methods
- **TypeScript Types**: Full type safety with Drizzle ORM
- **JSONB Types**: Typed JSONB columns for metadata and policies

### Security

- **Password Hashing**: Argon2id for user passwords and client secrets
- **Token Hashing**: SHA-256 hashes for refresh tokens (never store plain tokens)
- **Audit Logging**: Comprehensive logging of all security events
- **Multi-tenancy**: Complete data isolation between realms

## Future Enhancements

- Advanced query optimizations
- Read replicas support

## Related Libraries

- [`@qauth-labs/shared-errors`](../../shared/errors/README.md): Error classes used by repositories
- [`@qauth-labs/fastify-plugin-db`](../../fastify/plugins/db/README.md): Fastify plugin wrapper for this library

## Dependencies

- `drizzle-orm`: TypeScript ORM for PostgreSQL
- `pg`: PostgreSQL client for Node.js
- `drizzle-kit`: Database toolkit and migration generator
- `dotenv`: Environment variable management

## License

Apache-2.0
