/**
 * `@qauth-labs/infra-db/system-client`: the provisioners of the clients an
 * operator's configuration writes, for the migration runner and the seed
 * manifest, and nothing else: the system client (issue #631) and the account
 * console's client (issue #684).
 *
 * A separate entry point for the reason `./migrations` is one: the migration
 * runner is bundled into one file with no `node_modules`, and this module
 * reaches only `pg`, `drizzle-orm`, the event contract and the shared
 * validation rules, while the package root also loads the native password
 * hashing.
 */
export * from './lib/system-client/account-console-client';
export * from './lib/system-client/provision';
