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
 * the host.
 *
 * Run it on a host that holds the database credentials, with `DATABASE_URL`:
 *
 * ```console
 * # From the repository root (relative paths are read from libs/infra/db):
 * pnpm nx run infra-db:db:seed-oauth-clients -- --manifest=/abs/path/clients.json [--rotate | --sync] [--dry-run]
 * # From apps/auth-server in a checkout, or /app in the auth-server image:
 * pnpm exec tsx src/seed-oauth-clients.ts --manifest=/abs/path/clients.json
 * ```
 *
 * The run and its report are `app/admin/imports/seed.ts` and
 * `app/helpers/seed-oauth-clients-command.ts`.
 */
import { resolve } from 'node:path';

import { runSeedProcess } from './app/helpers/seed-oauth-clients-command';

runSeedProcess(
  process.argv.slice(2),
  process.env,
  {
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
  },
  // The repository's .env, which the seed always read in a checkout.
  { envFile: resolve(__dirname, '../../../.env') }
).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(
      `seed-oauth-clients: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`
    );
    process.exitCode = 1;
  }
);
