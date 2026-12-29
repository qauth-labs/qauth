/**
 * The CI job: `tsx admin-ci/src/main.ts check realms/master.json`.
 *
 *   export <file>   write the realm's configuration to <file> (a new file), to commit
 *   check <file>    compare <file> with the realm: exit 0 when they match,
 *                   1 when they differ (each difference printed), 2 on an error
 *
 * QAUTH_ISSUER            the operator realm's issuer
 * QAUTH_ADMIN_URL         the admin API, as the server's ADMIN_API_BASE_URL names it
 * QAUTH_REALM_ID          the id of the realm to check
 * QAUTH_CLIENT_ID         the service account's client_id
 * QAUTH_PRIVATE_KEY_FILE  its private JWK, made where the job runs; QAuth holds the public half
 *
 * The service account needs the `viewer` role on the realm and nothing more:
 * every call here is a read. On a CI platform that issues workload tokens,
 * sign in with `method: 'workload_token'` instead and keep no key at all
 * (`libs/sdk/admin/examples/ci-realm-import/src/main.ts`).
 */
import { readFile, writeFile } from 'node:fs/promises';

import { AdminError, createAdminClient } from '@qauth-labs/admin';

import { checkRealmDrift, exportRealm } from './drift-check.js';

/**
 * The service account's private JWK. A file that is not JSON is refused with
 * a fixed message: a parser's error quotes the text around the fault, which
 * here is the key itself, and this job's output goes to a CI log.
 */
async function readPrivateKey(path: string): Promise<JsonWebKey> {
  const text = await readFile(path, 'utf8');
  try {
    return JSON.parse(text) as JsonWebKey;
  } catch {
    throw new Error('QAUTH_PRIVATE_KEY_FILE does not hold a JSON Web Key');
  }
}

const USAGE = 'usage: admin-ci (export | check) <realm file>';

function setting(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') throw new Error(`set ${name}`);
  return value;
}

async function main(argv: readonly string[]): Promise<number> {
  const [command, path] = argv;
  if ((command !== 'export' && command !== 'check') || path === undefined) {
    console.error(USAGE);
    return 2;
  }
  const client = createAdminClient({
    baseUrl: setting('QAUTH_ADMIN_URL'),
    auth: {
      method: 'private_key_jwt',
      issuer: setting('QAUTH_ISSUER'),
      clientId: setting('QAUTH_CLIENT_ID'),
      privateKey: await readPrivateKey(setting('QAUTH_PRIVATE_KEY_FILE')),
      // Ask for what the job needs and no more.
      scopes: ['qauth:admin:read'],
    },
  });
  const realmId = setting('QAUTH_REALM_ID');

  if (command === 'export') {
    const file = await exportRealm({ client, realmId });
    // `wx`: never overwrite a file; the job writes a new one and a human commits it.
    await writeFile(path, `${JSON.stringify(file, null, 2)}\n`, { flag: 'wx' });
    console.log(`wrote realm ${realmId} to ${path}`);
    return 0;
  }

  const file = JSON.parse(await readFile(path, 'utf8')) as Record<
    string,
    unknown
  >;
  const report = await checkRealmDrift({ client, realmId, file });
  for (const warning of report.warnings) console.log(`warning: ${warning}`);
  if (report.inSync) {
    console.log(`realm ${realmId} matches ${path}`);
    return 0;
  }
  console.log(`realm ${realmId} differs from ${path} (plan ${report.digest}):`);
  for (const difference of report.differences) console.log(`  ${difference}`);
  return 1;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    // The SDK's errors carry no token, proof or key, and name the trace id.
    console.error(error instanceof AdminError ? error.message : error);
    process.exitCode = 2;
  }
);
