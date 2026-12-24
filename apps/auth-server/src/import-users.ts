/**
 * The user import (`db:import-users`, issue #648): creates accounts from
 * another identity provider in a realm, directly on the database, and
 * writes a report that maps each source subject to its `sub`. Argon2id and
 * PBKDF2 hashes are taken over, and a first sign-in replaces a PBKDF2 one
 * (#1342). An authenticator app, upstream identities, required actions, roles,
 * groups and profile values come with the account (#1343). With `--retire-imported-hashes` it replaces the PBKDF2 hashes that
 * are left with ones no password matches.
 *
 * Run it on a host that holds the database credentials, with `DATABASE_URL`,
 * and with the server's KEK variables when a record has a TOTP secret:
 *
 * ```console
 * # From the repository root (relative paths are read from libs/infra/db):
 * pnpm nx run infra-db:db:import-users -- --realm=<name> --file=/abs/users.jsonl --report=/abs/report.jsonl [--dry-run]
 * # From apps/auth-server in a checkout:
 * pnpm exec tsx src/import-users.ts --realm=<name> --file=/abs/users.jsonl --report=/abs/report.jsonl
 * # From /app in the auth-server image, whose tsx is global:
 * tsx src/import-users.ts --realm=<name> --file=/abs/users.jsonl --report=/abs/report.jsonl
 * # Any of them, once enough people have signed in:
 * tsx src/import-users.ts --realm=<name> --retire-imported-hashes [--dry-run]
 * ```
 *
 * The command is `app/helpers/import-users-command.ts`.
 */
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { IMPORT_EXIT, importFailure, runImportProcess } from './app/helpers/import-users-command';

// The repository's root in a checkout. The image holds no workspace, so no
// .env is read there: the container's environment is the configuration.
const checkout = resolve(__dirname, '../../..');

// A run that never settles, with nothing left to wait for, is no success.
process.exitCode = IMPORT_EXIT.stopped;

runImportProcess(
  process.argv.slice(2),
  process.env,
  {
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
  },
  existsSync(join(checkout, 'pnpm-workspace.yaml')) ? { envFile: join(checkout, '.env') } : {}
).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    // No stack: a driver error's text can quote a record.
    process.stderr.write(`import-users: ${importFailure(error)}\n`);
    process.exitCode = IMPORT_EXIT.stopped;
  }
);
