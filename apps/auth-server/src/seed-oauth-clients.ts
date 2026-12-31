/**
 * The seed script (`db:seed-oauth-clients`, issue #533): applies a realm file
 * (`urn:qauth:realm-file:v1-rc.0`) to the realm it names, directly on the
 * database. A seed manifest is a realm file: its `policies` and `clients`
 * go through the realm-file import, its `cimd_clients`, `resources` and
 * `system_client` each entry converged on the file.
 *
 * By default it creates each client the realm lacks and skips each it holds.
 * `--rotate` converges each listed client the operator manages and gives it a
 * new secret, printed once with a fingerprint; `--sync` converges it and keeps
 * its secret; `--dry-run` prints the plan and changes nothing. Every run is
 * recorded in the realm's admin audit log, with the operating-system user and
 * the host. Nx stores what a target prints, so through Nx the secrets go to a
 * file its owner alone can read, `--secrets-file` or one the command names.
 *
 * Run it on a host that holds the database credentials, with `DATABASE_URL`:
 *
 * ```console
 * # From the repository root (relative paths are read from libs/infra/db):
 * pnpm nx run infra-db:db:seed-oauth-clients -- --manifest=/abs/path/clients.json [--rotate | --sync] [--dry-run] [--secrets-file=/abs/path/secrets.txt]
 * # From apps/auth-server in a checkout:
 * pnpm exec tsx src/seed-oauth-clients.ts --manifest=/abs/path/clients.json
 * # From /app in the auth-server image:
 * node seed-oauth-clients.js --manifest=/abs/path/clients.json
 * ```
 *
 * The run and its report are `app/admin/imports/seed.ts` and
 * `app/helpers/seed-oauth-clients-command.ts`.
 */
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { describeCommandError } from './app/helpers/command-error';
import { runSeedProcess } from './app/helpers/seed-oauth-clients-command';

// The repository's root in a checkout. The image holds no workspace, so no
// .env is read there: the container's environment is the configuration.
const checkout = resolve(__dirname, '../../..');

runSeedProcess(
  process.argv.slice(2),
  process.env,
  {
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
  },
  // The repository's .env, which the seed always read in a checkout.
  existsSync(join(checkout, 'pnpm-workspace.yaml'))
    ? { envFile: join(checkout, '.env') }
    : {}
).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(
      `seed-oauth-clients: ${describeCommandError(error)}\n`
    );
    process.exitCode = 1;
  }
);
