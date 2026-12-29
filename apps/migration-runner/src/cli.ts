import {
  type AccountVerificationArgs,
  describeAccountVerificationResult,
  verifyAccountAt,
} from '@qauth-labs/infra-db/account-verification';
import {
  applyDatabaseUserGrants,
  type DatabaseUserAssignment,
  DatabaseUserGrantsError,
  databaseUsersFromEnv,
  describeDatabaseUserGrants,
} from '@qauth-labs/infra-db/grants';
import {
  checkMigrations,
  describeDatabaseError,
  describePending,
  type MigrationEntry,
  MigrationJournalError,
  type MigrationLimits,
  migrationLimitsFromEnv,
  MigrationRunError,
  runMigrations,
} from '@qauth-labs/infra-db/migrations';
import {
  ACCOUNT_CONSOLE_CLIENT_ENV,
  accountConsoleClientConfigFromEnv,
  DEFAULT_REALM_NAME,
  DEFAULT_SYSTEM_CLIENT_ID,
  describeAccountConsoleClientResult,
  describeSystemClientResult,
  type OperatorClientResult,
  operatorEnvValue,
  provisionAccountConsoleClientAt,
  provisionSystemClientAt,
  SYSTEM_CLIENT_ENV,
  systemClientConfigFromEnv,
} from '@qauth-labs/infra-db/system-client';

/**
 * The migration runner's command line (issue #474, ADR-018 §5): parse the
 * arguments, run or check, print what happened and choose the exit code.
 * `main.ts` only wires it to the process.
 *
 * One command beside the run (#1052): `verify-account --realm <name> --user
 * <id>` records an operator's verification of an account on a database
 * whose migrations are applied, for a deployment that has no admin API set
 * up yet.
 */

/** The runner's exit codes, so a deployment tells a failed run from one that could not start. */
export const RUNNER_EXIT = Object.freeze({
  /** Every migration is applied: this run applied the pending ones, or none were. */
  current: 0,
  /** A migration failed and the run rolled back; with `--check`, migrations are pending. */
  failedOrPending: 1,
  /** The arguments or a variable are wrong, or `DATABASE_URL` is not set; nothing was read. */
  usage: 2,
  /** The run could not start: the database unreachable, or the migrations folder unreadable. */
  cannotRun: 3,
  /**
   * Every migration is applied, but the system client configured by the
   * `SYSTEM_CLIENT_*` environment could not be provisioned (#631).
   */
  systemClientFailed: 4,
  /**
   * Every migration is applied, but the grants of the roles' database users
   * named by the `DB_USER_*` environment could not be applied (#498). They
   * are as they were before the run. It wins over
   * {@link RUNNER_EXIT.systemClientFailed} when both fail; stderr names both.
   */
  grantsFailed: 5,
  /**
   * `verify-account` (#1052): the account was not verified, because the realm
   * holds no such account, there is no such realm, or the account is
   * disabled. Nothing was changed.
   */
  accountRefused: 6,
  /**
   * Every migration is applied, but the account console's client configured
   * by the `ACCOUNT_CONSOLE_CLIENT_*` environment could not be provisioned
   * (#684). {@link RUNNER_EXIT.grantsFailed} and
   * {@link RUNNER_EXIT.systemClientFailed} win over it; stderr names each.
   */
  accountConsoleClientFailed: 7,
} as const);

export const RUNNER_USAGE =
  'Usage: node main.js [--check] [--migrations-folder=<dir>]\n' +
  '       node main.js verify-account --realm <name> --user <id>\n' +
  '       Applies the pending QAuth database migrations to DATABASE_URL, under a lock:\n' +
  '       a second runner waits, then finds nothing to do.\n' +
  '       --check                    report the pending migrations and change nothing\n' +
  '       --migrations-folder=<dir>  apply the migrations of <dir> instead of the ones\n' +
  '                                  shipped beside this program\n' +
  '       Exits 0 when the database is current, 1 when a migration failed (the run rolled\n' +
  '       back) or, with --check, when migrations are pending, 2 on a usage error and 3\n' +
  '       when the run could not start.\n' +
  '\n' +
  '       DB_MIGRATION_STATEMENT_TIMEOUT (default 3600000), DB_MIGRATION_LOCK_TIMEOUT (default\n' +
  '       120000) and DB_MIGRATION_IDLE_IN_TRANSACTION_SESSION_TIMEOUT (default 600000) limit,\n' +
  '       in milliseconds, how long one statement of the run may take, how long it may wait\n' +
  '       for a lock, and how long the transaction may sit idle; 0 sets no limit. The wait\n' +
  '       for another runner has none.\n' +
  '\n' +
  "       With SYSTEM_CLIENT_REDIRECT_URI set (the developer portal's callback), a run also\n" +
  '       provisions the system client once the migrations are applied: private_key_jwt\n' +
  "       with the portal's public keys, SYSTEM_CLIENT_JWKS_URI or SYSTEM_CLIENT_JWKS (one\n" +
  "       of them), the first-party profile web_redirect, that callback, the portal's\n" +
  "       sign-in page on the callback's origin as the post-logout redirect URI, and the\n" +
  "       developer API's audience and scopes. SYSTEM_CLIENT_ID (default system) and\n" +
  '       DEFAULT_REALM_NAME (default master) name the row, as on the auth server. A realm\n' +
  '       the auth server has not created yet is reported and skipped.\n' +
  '       Exits 4 when the migrations are applied but the system client could not be\n' +
  '       provisioned.\n' +
  '\n' +
  '       With ACCOUNT_CONSOLE_CLIENT_JWKS_URI or ACCOUNT_CONSOLE_CLIENT_JWKS set (one of them,\n' +
  "       the account console's public keys), a run also provisions the account console's\n" +
  '       client: private_key_jwt, the first-party profile web_redirect, the callback and the\n' +
  '       signed-out page under ACCOUNT_CONSOLE_URL (required with them), and the account\n' +
  "       API's audience and scopes. ACCOUNT_CONSOLE_CLIENT_ID (default account-console)\n" +
  '       names the row, as on the console, in the realm ACCOUNT_CONSOLE_REALM (default\n' +
  '       DEFAULT_REALM_NAME, or master). Exits 7 when the migrations are applied but that\n' +
  '       client could not be provisioned.\n' +
  '\n' +
  '       With DB_USER_WEB, DB_USER_API, DB_USER_ADMIN, DB_USER_SIGNER and DB_USER_DELIVERY\n' +
  '       set (the database users the operator created for the service roles), a run also\n' +
  '       gives each of them exactly the grants of its roles once the migrations are\n' +
  '       applied, as the owner of the tables DATABASE_URL connects as. None of them set\n' +
  '       is a single deployment, whose one user holds every grant: nothing is granted.\n' +
  '       Exits 5 when the migrations are applied but the grants could not be, whether\n' +
  '       or not the system client was provisioned: each failure is reported on stderr.\n' +
  '\n' +
  "       verify-account records an operator's verification of the account <id> of the\n" +
  "       realm <name>, for a deployment with no admin API set up (the admin API's\n" +
  '       users.verify does it with an approval): the account counts as verified for\n' +
  '       sign-in and for owning an agent, and an unclaimed account is claimed;\n' +
  '       email_verified is not changed. The verification names the operating-system\n' +
  '       user that ran it, and a user.verified event records it. It runs only on a\n' +
  '       database whose migrations are applied, and changes nothing else. Exits 0 when\n' +
  '       the account is verified (an account an operator verified before keeps that\n' +
  '       verification), 1 when migrations are pending, 2 on a usage error, 3 when it\n' +
  '       could not run and 6 when the realm holds no such account or it is disabled.';

export interface RunnerArgs {
  readonly check: boolean;
  readonly help: boolean;
  readonly migrationsFolder?: string;
}

/** The account `verify-account` verifies, or a request for its usage. */
export type VerifyAccountArgs =
  | ({ readonly help: false } & AccountVerificationArgs)
  | { readonly help: true };

/** A user id: `users.id` is a uuid column, and a malformed one must not reach Postgres. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Parse the arguments after `verify-account`: `--realm <name>` and `--user
 * <id>`, each also as `--realm=<name>` and `--user=<id>`, once each, the user
 * a UUID. Null on anything else, so the caller prints the usage instead of
 * guessing.
 */
export function parseVerifyAccountArgs(
  argv: readonly string[]
): VerifyAccountArgs | null {
  const values: { realm?: string; user?: string } = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '--help' || arg === '-h') return { help: true };
    const flag = (['realm', 'user'] as const).find(
      (name) => arg === `--${name}` || arg.startsWith(`--${name}=`)
    );
    if (flag === undefined || values[flag] !== undefined) return null;
    const value = arg.includes('=')
      ? arg.slice(arg.indexOf('=') + 1)
      : argv[++i];
    if (value === undefined || value === '' || value.startsWith('--'))
      return null;
    values[flag] = value;
  }
  if (
    values.realm === undefined ||
    values.user === undefined ||
    !UUID.test(values.user)
  ) {
    return null;
  }
  return {
    help: false,
    realm: values.realm,
    userId: values.user.toLowerCase(),
  };
}

/** Parse `process.argv`. Null on an unknown or malformed flag. */
export function parseRunnerArgs(argv: readonly string[]): RunnerArgs | null {
  let check = false;
  let help = false;
  let migrationsFolder: string | undefined;
  for (const arg of argv.slice(2)) {
    if (arg === '--check') check = true;
    else if (arg === '--help' || arg === '-h') help = true;
    else if (arg.startsWith('--migrations-folder=')) {
      migrationsFolder = arg.slice('--migrations-folder='.length);
      if (migrationsFolder === '') return null;
    } else return null;
  }
  return {
    check,
    help,
    ...(migrationsFolder === undefined ? {} : { migrationsFolder }),
  };
}

/** Where the runner writes. */
export interface RunnerIo {
  readonly out: (line: string) => void;
  err(line: string): void;
}

/** Why the run or the check could not start, in one line. */
function reasonOf(error: unknown): string {
  return error instanceof MigrationJournalError
    ? error.message
    : describeDatabaseError(error);
}

/** The session's time limits (#1548), or null once their problems are printed. */
function readLimits(
  env: NodeJS.ProcessEnv,
  io: RunnerIo
): MigrationLimits | null {
  const config = migrationLimitsFromEnv(env);
  if (config.valid) return config.limits;
  for (const problem of config.problems) io.err(problem);
  io.err('Nothing was done.');
  return null;
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

function aheadNote(unknownApplied: number): string {
  return unknownApplied === 0
    ? ''
    : ` The database also has ${plural(unknownApplied, 'migration')} newer than this ` +
        "runner's, from a newer release; nothing was done about them.";
}

function pendingLine(
  pending: readonly MigrationEntry[],
  known: number
): string {
  return `The database lacks ${pending.length} of ${plural(known, 'migration')}: ${describePending(pending)}.`;
}

/**
 * Run the command: apply the pending migrations, or with `--check` report
 * them. Returns the exit code.
 */
export async function runRunner(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  defaultMigrationsFolder: string,
  io: RunnerIo
): Promise<number> {
  if (argv[2] === 'verify-account') {
    return runVerifyAccount(argv.slice(3), env, defaultMigrationsFolder, io);
  }
  const args = parseRunnerArgs(argv);
  if (args === null) {
    io.err(RUNNER_USAGE);
    return RUNNER_EXIT.usage;
  }
  if (args.help) {
    io.out(RUNNER_USAGE);
    return RUNNER_EXIT.current;
  }
  const connectionString = env['DATABASE_URL'];
  if (!connectionString) {
    io.err('DATABASE_URL must be set in the environment.');
    return RUNNER_EXIT.usage;
  }
  // Read before anything runs, so a half-written configuration changes
  // nothing (#631).
  const systemClient = systemClientConfigFromEnv(env);
  if (systemClient.configured === 'invalid') {
    for (const problem of systemClient.problems)
      io.err(`System client: ${problem}`);
    io.err(
      `Set ${SYSTEM_CLIENT_ENV.redirectUri} with exactly one of ${SYSTEM_CLIENT_ENV.jwksUri} and ` +
        `${SYSTEM_CLIENT_ENV.jwks}, or none of them. Nothing was done.`
    );
    return RUNNER_EXIT.usage;
  }
  // The account console's client (#684), read before anything runs too.
  const accountConsoleClient = accountConsoleClientConfigFromEnv(env);
  if (accountConsoleClient.configured === 'invalid') {
    for (const problem of accountConsoleClient.problems) {
      io.err(`Account console client: ${problem}`);
    }
    io.err(
      `Set ${ACCOUNT_CONSOLE_CLIENT_ENV.url} with exactly one of ${ACCOUNT_CONSOLE_CLIENT_ENV.jwksUri} ` +
        `and ${ACCOUNT_CONSOLE_CLIENT_ENV.jwks}, or neither key. Nothing was done.`
    );
    return RUNNER_EXIT.usage;
  }
  // One row cannot be both clients: the console's provisioning would rewrite
  // the system client, a run that provisions it too would rewrite it twice,
  // and each rewrite of its profile revokes its tokens. The system client is
  // named the same whether or not this run provisions it.
  const systemClientId =
    systemClient.configured === true
      ? systemClient.spec.client_id
      : (operatorEnvValue(env, SYSTEM_CLIENT_ENV.clientId) ??
        DEFAULT_SYSTEM_CLIENT_ID);
  const systemClientRealm =
    systemClient.configured === true
      ? systemClient.realm
      : (operatorEnvValue(env, SYSTEM_CLIENT_ENV.realm) ?? DEFAULT_REALM_NAME);
  if (
    accountConsoleClient.configured === true &&
    accountConsoleClient.realm === systemClientRealm &&
    accountConsoleClient.spec.client_id === systemClientId
  ) {
    io.err(
      `Account console client: ${ACCOUNT_CONSOLE_CLIENT_ENV.clientId} names the system client ` +
        `"${systemClientId}" in realm "${systemClientRealm}". Give the account ` +
        'console a client id of its own. Nothing was done.'
    );
    return RUNNER_EXIT.usage;
  }
  // The roles' database users (#498), read before anything runs too.
  const databaseUsers = databaseUsersFromEnv(env);
  if (databaseUsers.configured === 'invalid') {
    for (const problem of databaseUsers.problems)
      io.err(`Database users: ${problem}`);
    io.err('Nothing was done.');
    return RUNNER_EXIT.usage;
  }
  const limits = readLimits(env, io);
  if (limits === null) return RUNNER_EXIT.usage;
  const target = {
    connectionString,
    migrationsFolder: args.migrationsFolder ?? defaultMigrationsFolder,
    limits,
  };

  if (args.check) {
    try {
      const status = await checkMigrations(target);
      if (status.pending.length > 0) {
        io.out(
          `${pendingLine(status.pending, status.known)} ` +
            'Run the migration runner without --check to apply them.'
        );
        return RUNNER_EXIT.failedOrPending;
      }
      io.out(
        `The database is current: all ${plural(status.known, 'migration')} are applied.` +
          aheadNote(status.unknownApplied)
      );
      return RUNNER_EXIT.current;
    } catch (error) {
      io.err(`Cannot check the migrations: ${reasonOf(error)}`);
      return RUNNER_EXIT.cannotRun;
    }
  }

  const started = performance.now();
  try {
    const report = await runMigrations({ ...target, log: io.out });
    if (report.applied.length === 0) {
      io.out(
        `The database is current: all ${plural(report.known, 'migration')} are applied. ` +
          'Nothing to do.' +
          aheadNote(report.unknownApplied)
      );
    } else {
      io.out(
        `Applied ${plural(report.applied.length, 'migration')} in ` +
          `${Math.round(performance.now() - started)} ms. The database is current.` +
          aheadNote(report.unknownApplied)
      );
    }
  } catch (error) {
    if (error instanceof MigrationRunError) {
      io.err(error.message);
      io.err('The run rolled back: no migration of this run was applied.');
      return RUNNER_EXIT.failedOrPending;
    }
    io.err(`Cannot run the migrations: ${reasonOf(error)}`);
    return RUNNER_EXIT.cannotRun;
  }

  const systemClientProvisioned =
    systemClient.configured === true
      ? await provisionTheSystemClient(
          connectionString,
          systemClient.realm,
          systemClient.spec,
          io
        )
      : RUNNER_EXIT.current;
  // Provisioned whether or not the system client was: each is its own row.
  const consoleClientProvisioned =
    accountConsoleClient.configured === true
      ? await provisionTheAccountConsoleClient(
          connectionString,
          accountConsoleClient.realm,
          accountConsoleClient.spec,
          io
        )
      : RUNNER_EXIT.current;
  const provisioned =
    systemClientProvisioned === RUNNER_EXIT.current
      ? consoleClientProvisioned
      : systemClientProvisioned;
  // Granted whether or not the system client was provisioned: the grants are
  // what lets the roles reach a table this run added.
  if (databaseUsers.configured !== true) return provisioned;
  const granted = await grantTheDatabaseUsers(
    connectionString,
    databaseUsers.users,
    io
  );
  return granted === RUNNER_EXIT.current ? provisioned : granted;
}

/**
 * `verify-account` (#1052): record an operator's verification of one account,
 * on a database whose migrations are all applied (an older schema has no
 * column for it). Returns the exit code.
 */
async function runVerifyAccount(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  migrationsFolder: string,
  io: RunnerIo
): Promise<number> {
  const args = parseVerifyAccountArgs(argv);
  if (args === null) {
    io.err(RUNNER_USAGE);
    return RUNNER_EXIT.usage;
  }
  if (args.help) {
    io.out(RUNNER_USAGE);
    return RUNNER_EXIT.current;
  }
  const connectionString = env['DATABASE_URL'];
  if (!connectionString) {
    io.err('DATABASE_URL must be set in the environment.');
    return RUNNER_EXIT.usage;
  }
  const limits = readLimits(env, io);
  if (limits === null) return RUNNER_EXIT.usage;
  try {
    const status = await checkMigrations({
      connectionString,
      migrationsFolder,
      limits,
    });
    if (status.pending.length > 0) {
      io.err(
        `${pendingLine(status.pending, status.known)} ` +
          'Run the migration runner to apply them, then verify the account. Nothing was changed.'
      );
      return RUNNER_EXIT.failedOrPending;
    }
  } catch (error) {
    io.err(`Cannot check the migrations: ${reasonOf(error)}`);
    return RUNNER_EXIT.cannotRun;
  }
  try {
    const result = await verifyAccountAt(connectionString, args);
    const line = describeAccountVerificationResult(result, args);
    if (result.status === 'verified' || result.status === 'already_verified') {
      io.out(line);
      return RUNNER_EXIT.current;
    }
    io.err(line);
    return RUNNER_EXIT.accountRefused;
  } catch (error) {
    io.err(`Cannot verify the account: ${describeDatabaseError(error)}`);
    return RUNNER_EXIT.cannotRun;
  }
}

/**
 * Issue #498: give each role's database user exactly the grants of its roles,
 * once the migrations are applied, so a table this release added reaches the
 * roles that use it before they start.
 */
async function grantTheDatabaseUsers(
  connectionString: string,
  users: DatabaseUserAssignment,
  io: RunnerIo
): Promise<number> {
  try {
    const report = await applyDatabaseUserGrants({ connectionString }, users);
    io.out(
      "Granted each role's database user exactly the grants of its roles:"
    );
    for (const line of describeDatabaseUserGrants(report)) io.out(`  ${line}`);
    return RUNNER_EXIT.current;
  } catch (error) {
    io.err(
      error instanceof DatabaseUserGrantsError
        ? error.message
        : `The migrations are applied, but the grants could not be: ${describeDatabaseError(error)}`
    );
    io.err("The database users' grants are as they were before this run.");
    return RUNNER_EXIT.grantsFailed;
  }
}

/**
 * ADR-017 phase F0 (#631): provision the developer portal's system client from
 * the `SYSTEM_CLIENT_*` environment, once the migrations are applied. A realm
 * the auth server has not created yet (a new deployment, whose auth server
 * boots after this runner) is reported and skipped: the run still succeeds,
 * and the next run provisions it.
 */
async function provisionTheSystemClient(
  connectionString: string,
  realm: string,
  spec: Parameters<typeof provisionSystemClientAt>[2],
  io: RunnerIo
): Promise<number> {
  try {
    const result = await provisionSystemClientAt(connectionString, realm, spec);
    const line = describeSystemClientResult(result);
    if (result.status === 'refused') {
      io.err(line);
      return RUNNER_EXIT.systemClientFailed;
    }
    if (result.status === 'realm_not_found') io.err(line);
    else io.out(line);
    return RUNNER_EXIT.current;
  } catch (error) {
    io.err(
      `The migrations are applied, but the system client could not be provisioned: ${describeDatabaseError(error)}`
    );
    return RUNNER_EXIT.systemClientFailed;
  }
}

/**
 * #684: provision the account console's client from the
 * `ACCOUNT_CONSOLE_CLIENT_*` environment, once the migrations are applied. A
 * realm that does not exist yet is reported and skipped, as for the system
 * client.
 */
async function provisionTheAccountConsoleClient(
  connectionString: string,
  realm: string,
  spec: Parameters<typeof provisionAccountConsoleClientAt>[2],
  io: RunnerIo
): Promise<number> {
  let result: OperatorClientResult;
  try {
    result = await provisionAccountConsoleClientAt(
      connectionString,
      realm,
      spec
    );
  } catch (error) {
    io.err(
      `The migrations are applied, but the account console's client could not be provisioned: ${describeDatabaseError(error)}`
    );
    return RUNNER_EXIT.accountConsoleClientFailed;
  }
  const line = describeAccountConsoleClientResult(result);
  if (result.status === 'refused') {
    io.err(line);
    return RUNNER_EXIT.accountConsoleClientFailed;
  }
  if (result.status === 'realm_not_found') io.err(line);
  else io.out(line);
  return RUNNER_EXIT.current;
}
