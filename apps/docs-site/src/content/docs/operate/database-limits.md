---
title: Database time limits
description: The time limits QAuth gives its Postgres connections — on a statement, a wait for a lock and an idle transaction — what happens when one is reached, the longer limits of the migration runner, and what to change behind a connection pooler.
sidebar:
  order: 8
lastVerified: '2026-12-24'
---

The auth server works through a small pool of Postgres connections
(`DB_POOL_MAX`, 20 by default). A query that never ends, or a transaction
nobody finishes, would keep its connection for good, and the locks it holds
with it. So the server asks Postgres to end work that takes too long.

## The server's limits

| Setting                                  | Default | What Postgres ends                                                                               |
| ---------------------------------------- | ------- | ------------------------------------------------------------------------------------------------ |
| `DB_STATEMENT_TIMEOUT`                   | `30000` | A statement that runs longer (`statement_timeout`)                                               |
| `DB_LOCK_TIMEOUT`                        | `10000` | A statement that waits longer for a lock (`lock_timeout`)                                        |
| `DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT` | `60000` | A transaction that sits longer with no statement running (`idle_in_transaction_session_timeout`) |

The values are in milliseconds, for each statement, each wait and each pause on
its own; no limit covers a whole transaction. A time spent waiting for a lock
counts toward the statement too, so a lock limit above the statement limit has
no effect.

- **`0` sets no limit.** What the database, or the user the server connects as,
  sets for itself then applies.
- A blank value is the same as an unset one: the default applies.
- A limit that is a parameter of the connection string
  (`DATABASE_URL=…?lock_timeout=5000`) wins over the setting. One inside its
  `options` parameter (`…?options=-c lock_timeout=5000`) does not.
- The settings belong to the node: two nodes may have different ones.

## What happens at a limit

| Limit            | Postgres                                | The server                                                                                          |
| ---------------- | --------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Statement        | Cancels the statement, SQLSTATE `57014` | The request fails with a `500`, its transaction rolls back, and the pool has its connection back    |
| Lock             | Cancels the statement, SQLSTATE `55P03` | The same                                                                                            |
| Idle transaction | Closes the connection, SQLSTATE `25P03` | The transaction rolls back and its request fails; the pool opens a new connection when it needs one |

The admin API's `realms.delete` and `realms.sandbox.create` answer `503` with
`Retry-After` in place of the `500` when they waited too long for another change
of a realm, such as a large realm's deletion.

The server's log carries Postgres's message: `canceling statement due to
statement timeout`, `canceling statement due to lock timeout`, or, for an idle
transaction, `PostgreSQL: connection lost while in use: terminating connection
due to idle-in-transaction timeout`. A background job that meets a limit counts as a
failed run and runs again at its next interval
([Background jobs](/operate/observability/#background-jobs)). A boot step that
meets one stops the boot, so let your platform start the server again.

Before you raise a limit, find what holds the lock or runs that long. The
server's connections show `DB_APPLICATION_NAME` (`qauth-auth-server` by
default), so give nodes or roles names of their own to tell them apart:

```sql
SELECT pid, application_name, state, wait_event_type,
       now() - xact_start AS transaction_age, left(query, 80) AS query
  FROM pg_stat_activity
 WHERE application_name LIKE 'qauth%'
 ORDER BY xact_start NULLS LAST;
```

### Statements that may take longer

Some statements read or write every row a table, a realm or a client holds, and
cut off they would never finish. Others must not give up behind them, such as
the end of a person's sessions. The server gives each of these an hour, to run
and to wait for a lock, or your limit when that is longer or `0`:

- the hourly deletion of expired codes, tokens and requests, and the sweep of
  SSF subjects;
- the deletion of a realm or a client, and the end of every link to an upstream
  provider;
- the revocation of every code or refresh token of a realm or a client, and the
  counts a key's retirement shows first;
- the end of sessions: a person's, a client's or a realm's.

### Host commands

The commands an operator runs on the host, such as `db:import-users`,
`db:seed-oauth-clients` and `keys:rewrap`, set no limit of their own: they run as
long as their work takes. Stopping one with Ctrl-C does not stop a statement it
has already sent: Postgres notices that the client is gone only when the
statement ends. Find its `pid` with the query above, without the `WHERE`, and end
it with `SELECT pg_terminate_backend(<pid>);`.

## The migration runner's limits

A migration may rewrite or index a whole table, so the
[migration runner](/operate/upgrades/#2-run-the-migration-runner-of-the-new-version)
has limits of its own, which you set in its environment, not the server's:

| Setting                                            | Default               | Limits                                    |
| -------------------------------------------------- | --------------------- | ----------------------------------------- |
| `DB_MIGRATION_STATEMENT_TIMEOUT`                   | `3600000` (an hour)   | One statement of a migration              |
| `DB_MIGRATION_LOCK_TIMEOUT`                        | `120000` (2 minutes)  | One wait for a lock                       |
| `DB_MIGRATION_IDLE_IN_TRANSACTION_SESSION_TIMEOUT` | `600000` (10 minutes) | A pause between two statements of the run |

`0` sets no limit, and any other value that is not a whole number of
milliseconds is a usage error (exit `2`). A run that meets a limit exits `1`,
names the migration and rolls the whole run back, so nothing of it was applied:

```text
Migration 0127_realm_keys_and_sessions failed: canceling statement due to lock timeout (55P03)
The run rolled back: no migration of this run was applied.
```

- **At the lock limit**, another session held a table the migration changes, such
  as a long purge or revocation. Run the runner again, at a quieter time if it
  happens twice. Think before you
  raise this limit: while a migration waits to lock a table, every query on that
  table waits behind it, and the server's queries fail at `DB_LOCK_TIMEOUT`.
- **At the statement limit**, the table is larger than an hour's work. Raise
  `DB_MIGRATION_STATEMENT_TIMEOUT`, or set it to `0`, for that run.
- The wait for **another runner's** lock has no limit: a second runner waits as
  long as the first one works.

What the runner does after the migrations (the system client, the account
console's client and the database users' grants) has no limit of its own.
`drizzle-kit`, which `infra-db:db:migrate` runs in development, reads none of
these settings.

## Behind a connection pooler

The server and the runner send the limits as each connection starts. PgBouncer
refuses a connection that starts with a setting it does not track: the server
then stops at boot with `unsupported startup parameter: statement_timeout`.
QAuth needs a pooler in session mode either way
([Background jobs](/operate/observability/#background-jobs)). Two ways to go on:

- **Set the limits on the database user**, and the settings of the server to
  `0`, so it sends none:

  ```sql
  ALTER ROLE <user> SET statement_timeout = '30s';
  ALTER ROLE <user> SET lock_timeout = '10s';
  ALTER ROLE <user> SET idle_in_transaction_session_timeout = '60s';
  ```

- **List the three names in PgBouncer's `ignore_startup_parameters`.** PgBouncer
  then accepts the connection and drops the values, so no limit applies unless
  the database user has one.

Connect the migration runner to Postgres itself, not through the pooler: its own
limits then win over those of the user.

## See also

- [Configuration](/operate/configuration/#database-and-redis-1) — every database
  setting of the server.
- [Upgrades](/operate/upgrades/) — the migration runner and its exit codes.
- [Topology](/operate/topology/#database-users) — a database user per service
  role.
