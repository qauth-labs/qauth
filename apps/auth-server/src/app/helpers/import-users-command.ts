import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { type FileHandle, open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';
import {
  defaultsFromEnv,
  realmPolicyPlugin,
} from '@qauth-labs/fastify-plugin-realm-policy';
import { TOTP_SECRET_BYTES } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { signerPlugin } from '@qauth-labs/fastify-plugin-signer';
import {
  passwordEnvSchema,
  webauthnEnvSchema,
} from '@qauth-labs/server-config';
import { IMPORT_HASH_LIMITS } from '@qauth-labs/shared-validation';
import Fastify, { type FastifyInstance } from 'fastify';

import { createAdvisoryJobLock } from '../jobs/advisory-lock';
import type { JobLease } from '../jobs/job-runner';
import { ADMIN_ROLE_CATALOG } from './admin-roles';
import type { BreakGlassOperator } from './break-glass';
import { hostOperator } from './break-glass-host';
import {
  type ImportCounts,
  importUsers,
  type ReportEntry,
} from './import-users';
import {
  createImportStore,
  type ImportEnvironment,
} from './import-users-store';
import {
  createRetirementStore,
  retireImportedHashes,
} from './retire-imported-hashes';
import { totpCipher } from './totp-sign-in';

/**
 * THE USER IMPORT'S COMMAND (issue #648): `db:import-users`, run on a host
 * that holds the database credentials. Its arguments, the files it reads and
 * writes, and the process it runs in; the run itself is `import-users.ts`,
 * one line of the file `import-users-record.ts`. With
 * `--retire-imported-hashes` (#1342) it ends an import instead
 * (`retire-imported-hashes.ts`).
 *
 * It prints counts and never a record: the file holds password hashes and
 * TOTP secrets. An
 * error of the database driver is printed by its innermost message, since
 * the ones around it quote the statement's parameters.
 */

/** Exit codes. */
export const IMPORT_EXIT = Object.freeze({
  /**
   * Every record is an account now, or was one already; in a dry run, would
   * be. Of a retirement: no PBKDF2 hash is left; in a dry run, they are counted.
   */
  done: 0,
  /**
   * The run ended, and the report lists records that were refused or skipped,
   * or accounts that lack something their record holds.
   */
  incomplete: 1,
  /**
   * A usage error, no `DATABASE_URL`, no such realm, a file that cannot be
   * opened, or another import running in the realm: nothing was written.
   */
  usage: 2,
  /** The run stopped. The batches before are done: run the command again. */
  stopped: 3,
});

export const IMPORT_USAGE = `Usage: import-users --realm=<name> --file=<path> --report=<path> [--dry-run]
       import-users --realm=<name> --retire-imported-hashes [--dry-run]
       Set DATABASE_URL in the environment.

Imports accounts from another identity provider into a realm, directly on the database: with a
password, with identities at the realm's upstream providers, or both. Argon2id and PBKDF2 hashes
are taken over; a record with any other is listed in the report. An account's first sign-in
replaces a PBKDF2 hash with Argon2id.

  --realm=<name>    The realm the accounts are created in.
  --file=<path>     The records, one JSON object per line:
                      email            the address, which becomes the sign-in identifier
                      identity_proved  whether the source proved the account's primary identity;
                                       only then is the address verified here
                      password_hash    in the PHC string format, with unpadded base64: Argon2id, or
                                       $pbkdf2-sha256$i=<iterations>[,pad=<n>]$<salt>$<hash>
                                       (also pbkdf2-sha1 and pbkdf2-sha512), of
                                       ${IMPORT_HASH_LIMITS.pbkdf2Iterations.min.toLocaleString('en-US')} to ${IMPORT_HASH_LIMITS.pbkdf2Iterations.max.toLocaleString('en-US')} iterations;
                                       optional when upstream_links has an identity
                      source_subject   optional: the account's identifier at the source
                      id               optional: a UUID in lower case, which the account keeps as
                                       its sub; without it the account gets a new one
                      first_name       optional: the person's names
                      last_name
                      enabled          optional: false creates the account disabled
                      totp_secret      optional: the 20-byte secret of an authenticator app with
                                       HMAC-SHA-1, 6 digits and 30 seconds, in unpadded base32
                      upstream_links   optional: [{"alias", "subject", "issuer"?}], the person's
                                       sub at the realm's provider oidc_<alias>
                      required_actions optional: what the next sign-in asks for, of
                                       update_password, setup_mfa, setup_passkey, complete_profile
                      roles            optional: [{"role", "client_id"?}], roles of the realm or
                                       of a client
                      groups           optional: every group of the account by name; without it the
                                       account joins the realm's default groups
                      attributes       optional: {"<field>": "<value>"}, fields of the realm's user
                                       profile schema
  --report=<path>   Where the report is written, one JSON object per record: what became of it,
                    the source subject with the account's sub, and what the realm did not have for
                    it (left_out). A file that exists is never overwritten.
  --retire-imported-hashes
                    Import nothing. Replace every PBKDF2 hash that is left in the realm with one
                    no password matches: those people must reset their password. Each is recorded
                    as a user.imported_password_retired event. Takes no --file and no --report.
                    Set PASSWORD_MEMORY_COST, PASSWORD_TIME_COST and PASSWORD_PARALLELISM as the
                    server has them.
  --dry-run         Write the report of what a run would do, and nothing to the database. With
                    --retire-imported-hashes: count the hashes.

A record with a totp_secret needs the server's key-encryption key: set KEK_PROVIDER, KEK and the
other KEK variables as the server that signs has them. A record that asks for setup_passkey needs
WEBAUTHN_ENABLED as the server has it.

A record whose account exists is skipped, so the command can be run again. Each imported account
is recorded as a user.imported event, with the operating-system user, and the roles and groups of
each batch are counted in an admin.access_imported event. One import or retirement runs in a realm
at a time.
Exit codes: 0 every record is imported (every PBKDF2 hash is retired), 1 some were refused or
skipped, or lack something of their record (see the report), 2 a usage error, no DATABASE_URL or
another import running in the realm (nothing was written), 3 the run stopped (what was done stays:
run it again).`;

/**
 * The name of the lock an import holds on its realm for the whole run. A run
 * reads once which source subjects were imported before, so two runs side by
 * side could give one source subject two accounts.
 */
export const importLockName = (realmId: string): string =>
  `import-users:${realmId}`;

/** What a hash of the server costs, as the server reads it: the cost of a retired one. */
const PASSWORD_COST_SCHEMA = passwordEnvSchema.pick({
  PASSWORD_MEMORY_COST: true,
  PASSWORD_TIME_COST: true,
  PASSWORD_PARALLELISM: true,
});

/** Whether the server takes passkeys, as the server reads it. */
const PASSKEY_SCHEMA = webauthnEnvSchema.pick({ WEBAUTHN_ENABLED: true });

/** Arguments the command does not take; the message ends with the usage. */
export class ImportUsageError extends Error {
  constructor(problem: string) {
    super(`${problem}\n\n${IMPORT_USAGE}`);
    this.name = 'ImportUsageError';
  }
}

/** What the command was asked to do: import a file, or end an import (#1342). */
export type ImportCommand =
  | {
      readonly action: 'import';
      readonly realm: string;
      readonly file: string;
      readonly report: string;
      readonly dryRun: boolean;
    }
  | {
      readonly action: 'retire';
      readonly realm: string;
      readonly dryRun: boolean;
    };

/**
 * Read the command's arguments.
 *
 * @returns `'help'` for `--help` or `-h`
 * @throws ImportUsageError for an unknown option or a missing one
 */
export function parseImportArguments(
  argv: readonly string[]
): ImportCommand | 'help' {
  let values;
  try {
    ({ values } = parseArgs({
      args: [...argv],
      options: {
        realm: { type: 'string' },
        file: { type: 'string' },
        report: { type: 'string' },
        'retire-imported-hashes': { type: 'boolean' },
        'dry-run': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
      strict: true,
    }));
  } catch (error) {
    throw new ImportUsageError(
      error instanceof Error ? error.message : String(error)
    );
  }
  if (values.help === true) return 'help';
  const { realm, file, report } = values;
  const dryRun = values['dry-run'] === true;
  if (!realm) throw new ImportUsageError('Name the realm: --realm=<name>.');
  if (values['retire-imported-hashes'] === true) {
    if (file !== undefined || report !== undefined) {
      throw new ImportUsageError(
        '--retire-imported-hashes imports nothing: it takes no --file and no --report.'
      );
    }
    return { action: 'retire', realm, dryRun };
  }
  if (!file)
    throw new ImportUsageError('Name the file of records: --file=<path>.');
  if (!report)
    throw new ImportUsageError(
      'Name the file to write the report to: --report=<path>.'
    );
  return { action: 'import', realm, file, report, dryRun };
}

/** Where the command writes. */
export interface ImportIo {
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
}

/** What the process takes beside its arguments. */
export interface ImportProcessOptions {
  /** Who runs the command. Default: the operating system's answer. */
  readonly operator?: () => BreakGlassOperator;
  /** The repository's `.env`, read before the environment when it exists. */
  readonly envFile?: string;
  readonly batchSize?: number;
}

/**
 * One line that says why something failed: the innermost error's message and
 * code. A driver wrapper's own message quotes the statement and its
 * parameters, a password hash among them, so one with no cause is not quoted.
 */
export function importFailure(error: unknown): string {
  let current = error;
  while (current instanceof Error && current.cause instanceof Error)
    current = current.cause;
  if (current instanceof AggregateError && current.errors[0] instanceof Error) {
    current = current.errors[0];
  }
  if (!(current instanceof Error)) return 'an unknown error';
  if ('params' in current || 'query' in current)
    return 'a database statement failed';
  const { code } = current as { readonly code?: unknown };
  const message = current.message === '' ? current.name : current.message;
  return typeof code === 'string' && !message.includes(code)
    ? `${message} (${code})`
    : message;
}

/** The report's lines: one JSON object per record. */
export function reportLines(entries: readonly ReportEntry[]): string {
  return entries.map((entry) => `${JSON.stringify(entry)}\n`).join('');
}

/** The run in numbers: one line, then one per reason. */
function printCounts(counts: ImportCounts, io: ImportIo): void {
  const statuses = [
    [counts.would_import, 'would be imported'],
    [counts.imported, 'imported'],
    [counts.already_imported, 'already imported'],
    [counts.skipped, 'skipped'],
    [counts.refused, 'refused'],
  ] as const;
  const some = statuses.filter(([count]) => count > 0);
  io.out(
    some.length === 0
      ? 'No records.'
      : `${some.map(([count, status]) => `${count} ${status}`).join(', ')}.`
  );
  for (const [reason, count] of counts.reasons) io.out(`  ${reason}: ${count}`);
  if (counts.incomplete === 0) return;
  io.out(
    `${counts.incomplete} of the accounts without something their record holds (left_out in the report):`
  );
  for (const [reason, count] of counts.leftOut) io.out(`  ${reason}: ${count}`);
}

/**
 * The file's lines (JSON Lines: split at U+000A alone, since a JSON string may
 * hold U+2028 raw), read as they are asked for. `FileHandle.readLines()` is no
 * substitute: it reads from the moment it is called and drops every line that
 * comes before the first one is asked for, and the run asks the database first.
 *
 * @throws TypeError for bytes that are not UTF-8, rather than import a record
 *   with a replacement character in it
 */
export async function* readImportLines(
  input: FileHandle
): AsyncGenerator<string, void, undefined> {
  // Drops a leading byte order mark.
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let rest = '';
  for await (const chunk of input.createReadStream()) {
    const lines = (
      rest + decoder.decode(chunk as Buffer, { stream: true })
    ).split('\n');
    rest = lines.pop() as string;
    yield* lines;
  }
  rest += decoder.decode();
  if (rest !== '') yield rest;
}

/** Open a file, or say why not. */
async function openFile(
  path: string,
  flags: 'r' | 'wx',
  io: ImportIo
): Promise<FileHandle | undefined> {
  try {
    // The report maps people to accounts: readable by its owner only.
    return await open(path, flags, 0o600);
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException;
    io.err(
      code === 'EEXIST'
        ? `${path} exists, and a report is never overwritten: name another file.`
        : `Cannot open ${path}: ${code ?? 'unknown error'}.`
    );
    return undefined;
  }
}

/**
 * Run the command as its own process: `argv` is the arguments after the
 * script's name, `environ` the process environment.
 *
 * @returns the exit code ({@link IMPORT_EXIT})
 */
export async function runImportProcess(
  argv: readonly string[],
  environ: Record<string, string | undefined>,
  io: ImportIo,
  options: ImportProcessOptions = {}
): Promise<number> {
  let command;
  try {
    command = parseImportArguments(argv);
  } catch (error) {
    if (!(error instanceof ImportUsageError)) throw error;
    io.err(error.message);
    return IMPORT_EXIT.usage;
  }
  if (command === 'help') {
    io.out(IMPORT_USAGE);
    return IMPORT_EXIT.done;
  }
  // A variable the environment sets wins over the file's.
  if (options.envFile !== undefined && existsSync(options.envFile)) {
    process.loadEnvFile(options.envFile);
  }
  const databaseUrl = environ['DATABASE_URL']?.trim();
  if (!databaseUrl) {
    io.err('DATABASE_URL must be set in the environment.');
    return IMPORT_EXIT.usage;
  }

  return command.action === 'retire'
    ? runRetirement(command, databaseUrl, environ, io, options)
    : runImport(command, databaseUrl, environ, io, options);
}

/** The database and nothing else: no route and no listening port. */
async function connect(
  server: FastifyInstance,
  databaseUrl: string
): Promise<void> {
  await server.register(databasePlugin, {
    // One connection holds the realm's import lock, and the run uses the others.
    config: { connectionString: databaseUrl, pool: { max: 3, min: 0 } },
    adminRoleCatalog: ADMIN_ROLE_CATALOG,
    repositories: [
      'realms',
      'users',
      'userCredentials',
      'userAttributes',
      'userRequiredActions',
      'realmUpstreamProviders',
      'roles',
      'groups',
      'events',
    ],
  });
}

/**
 * The cipher the server seals TOTP secrets with (#1343), made at the first
 * record that has one: only those need the key-encryption key, which the
 * host of an import otherwise never sees. It seals one secret of nobody's
 * first, so a key that is not the server's is known before any account is
 * written, in a dry run too.
 */
function totpSealing(
  server: FastifyInstance,
  realmId: string,
  environ: Record<string, string | undefined>,
  io: ImportIo
): Pick<ImportEnvironment, 'totpCipher'> & {
  readonly close: () => Promise<void>;
} {
  let signing: FastifyInstance | undefined;
  let cipher: ReturnType<ImportEnvironment['totpCipher']> | undefined;
  const open: ImportEnvironment['totpCipher'] = async () => {
    try {
      signing = Fastify({ logger: { level: 'warn' } });
      await signing.register(signerPlugin, {
        db: server.db,
        kekEnv: environ,
        // It encrypts and signs nothing.
        enabledSignatureAlgorithms: ['EdDSA'],
        hybridSigning: false,
      });
      await signing.ready();
      const made = totpCipher(signing);
      await made.seal({
        realmId,
        userId: randomUUID(),
        secret: randomBytes(TOTP_SECRET_BYTES),
      });
      return made;
    } catch (error) {
      io.err(
        `No TOTP secret can be sealed here (${importFailure(error)}), so every record with one is ` +
          'refused. Set KEK_PROVIDER, KEK and the other KEK variables as the server that signs has them.'
      );
      return null;
    }
  };
  return {
    totpCipher: () => (cipher ??= open()),
    close: async () => {
      await signing?.close();
    },
  };
}

/**
 * The realm the run works in, with its import lock unless the run is dry: a
 * dry run writes no account, so it needs none. `undefined`, with the reason
 * printed, when there is no such realm or another run holds the lock.
 */
async function takeRealm(
  server: FastifyInstance,
  { realm: name, dryRun }: ImportCommand,
  io: ImportIo
): Promise<
  { readonly id: string; readonly lease: JobLease | null } | undefined
> {
  const realm = await server.repositories.realms.findByName(name);
  if (realm === undefined) {
    io.err(`Realm "${name}" not found. Nothing was written.`);
    return undefined;
  }
  if (dryRun) return { id: realm.id, lease: null };
  const lease = await createAdvisoryJobLock(
    server.dbPool,
    server.log
  ).tryAcquire(importLockName(realm.id));
  if (lease === null) {
    io.err(
      `Another import into realm "${name}" is running. Nothing was written.`
    );
    return undefined;
  }
  return { id: realm.id, lease };
}

async function runImport(
  command: Extract<ImportCommand, { action: 'import' }>,
  databaseUrl: string,
  environ: Record<string, string | undefined>,
  io: ImportIo,
  options: ImportProcessOptions
): Promise<number> {
  const { realm: realmName, dryRun } = command;
  const passkeys = PASSKEY_SCHEMA.safeParse(environ);
  if (!passkeys.success) {
    io.err('Not a valid setting: WEBAUTHN_ENABLED. Nothing was written.');
    return IMPORT_EXIT.usage;
  }
  const reportPath = resolve(command.report);
  const input = await openFile(resolve(command.file), 'r', io);
  if (input === undefined) return IMPORT_EXIT.usage;

  const server = Fastify({ logger: { level: 'warn' } });
  let report: FileHandle | undefined;
  let counts: ImportCounts | undefined;
  let lease: JobLease | null = null;
  let sealing: ReturnType<typeof totpSealing> | undefined;
  try {
    await connect(server, databaseUrl);
    // The realm's user profile schema is one of its policies, and no variable seeds it.
    await server.register(realmPolicyPlugin, {
      seeds: defaultsFromEnv({}),
      realms: server.repositories.realms,
    });
    await server.ready();
    const realm = await takeRealm(server, command, io);
    if (realm === undefined) return IMPORT_EXIT.usage;
    lease = realm.lease;
    const lockLost = lease?.lost;
    const written = (report = await openFile(reportPath, 'wx', io));
    if (written === undefined) return IMPORT_EXIT.usage;

    const operator = (options.operator ?? (() => hostOperator(environ)))();
    sealing = totpSealing(server, realm.id, environ, io);
    const store = createImportStore(server, realm.id, operator.name, {
      passkeys: passkeys.data.WEBAUTHN_ENABLED,
      totpCipher: sealing.totpCipher,
    });
    counts = await importUsers({
      lines: readImportLines(input),
      store: {
        ...store,
        create: async (accounts) => {
          // The lock went with its connection: another import may run by now.
          lockLost?.throwIfAborted();
          return store.create(accounts);
        },
      },
      report: (entries) => written.appendFile(reportLines(entries)),
      dryRun,
      ...(options.batchSize === undefined
        ? {}
        : { batchSize: options.batchSize }),
      progress: (sofar) => {
        counts = sofar;
      },
    });
    io.out(
      dryRun
        ? `Dry run of an import into realm "${realmName}": nothing was written to the database.`
        : `Import into realm "${realmName}":`
    );
    printCounts(counts, io);
    io.out(`Report: ${reportPath}`);
    return counts.skipped + counts.refused + counts.incomplete > 0
      ? IMPORT_EXIT.incomplete
      : IMPORT_EXIT.done;
  } catch (error) {
    io.err(`The import stopped: ${importFailure(error)}`);
    if (counts !== undefined) {
      printCounts(counts, io);
      io.err(`Report of what was done before it stopped: ${reportPath}`);
    }
    if (!dryRun && report !== undefined) {
      io.err(
        'Run the command again with another --report file: a record already imported is skipped.'
      );
    }
    return IMPORT_EXIT.stopped;
  } finally {
    await report?.close();
    await input.close();
    await lease?.release();
    await sealing?.close();
    await server.close();
  }
}

/**
 * The end of an import (#1342): replace every PBKDF2 hash that is left in the
 * realm with one no password matches, as Argon2id at the server's own cost,
 * so a sign-in to such an account costs what every other does.
 */
async function runRetirement(
  command: Extract<ImportCommand, { action: 'retire' }>,
  databaseUrl: string,
  environ: Record<string, string | undefined>,
  io: ImportIo,
  options: ImportProcessOptions
): Promise<number> {
  const { realm: realmName, dryRun } = command;
  const cost = PASSWORD_COST_SCHEMA.safeParse(environ);
  if (!cost.success) {
    const names = [
      ...new Set(cost.error.issues.map(({ path }) => String(path[0]))),
    ];
    io.err(`Not a valid setting: ${names.join(', ')}. Nothing was written.`);
    return IMPORT_EXIT.usage;
  }

  const server = Fastify({ logger: { level: 'warn' } });
  let retired: ReadonlyMap<string, number> | undefined;
  let lease: JobLease | null = null;
  try {
    await connect(server, databaseUrl);
    await server.register(passwordPlugin, {
      hashConfig: {
        memoryCost: cost.data.PASSWORD_MEMORY_COST,
        timeCost: cost.data.PASSWORD_TIME_COST,
        parallelism: cost.data.PASSWORD_PARALLELISM,
      },
    });
    await server.ready();
    const realm = await takeRealm(server, command, io);
    if (realm === undefined) return IMPORT_EXIT.usage;
    lease = realm.lease;
    const lockLost = lease?.lost;
    // Another cost than the server's would tell these accounts apart by the
    // time a wrong password takes, and no later run changes it: say it first.
    io.out(
      `The new hashes cost what these settings say, which must be the server's: ${Object.entries(
        cost.data
      )
        .map(([name, value]) => `${name}=${value}`)
        .join(', ')}.`
    );

    const operator = (options.operator ?? (() => hostOperator(environ)))();
    const store = createRetirementStore(server, realm.id, operator.name);
    retired = await retireImportedHashes({
      store: {
        ...store,
        retire: async (accounts) => {
          // The lock went with its connection: an import may run by now.
          lockLost?.throwIfAborted();
          return store.retire(accounts);
        },
      },
      dryRun,
      ...(options.batchSize === undefined
        ? {}
        : { batchSize: options.batchSize }),
      progress: (sofar) => {
        retired = sofar;
      },
    });
    io.out(
      dryRun
        ? `Dry run of retiring the imported hashes of realm "${realmName}": nothing was written to the database.`
        : `Imported hashes of realm "${realmName}":`
    );
    printRetired(retired, dryRun, io);
    return IMPORT_EXIT.done;
  } catch (error) {
    io.err(`The retirement stopped: ${importFailure(error)}`);
    if (!dryRun && retired !== undefined) {
      printRetired(retired, dryRun, io);
      io.err('Run the command again: a hash already retired is left as it is.');
    }
    return IMPORT_EXIT.stopped;
  } finally {
    await lease?.release();
    await server.close();
  }
}

/** How many hashes were retired: one line, then one per format. */
function printRetired(
  counts: ReadonlyMap<string, number>,
  dryRun: boolean,
  io: ImportIo
): void {
  const total = [...counts.values()].reduce((sum, count) => sum + count, 0);
  io.out(
    total === 0
      ? 'No PBKDF2 hash is left.'
      : `${total} ${dryRun ? 'would be retired' : 'retired'}.`
  );
  for (const [format, count] of counts) io.out(`  ${format}: ${count}`);
}
