/**
 * The CI job's entry point: `node dist/main.js realms/acme.json`. It reads its
 * settings from the environment, gets a workload token from its CI platform
 * each time it needs an admin token, and applies the realm file. The README
 * has a workflow that runs it.
 */
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';

import { AdminError, createAdminClient } from '@qauth-labs/admin';

import { applyRealmFile } from './apply-realm-file.js';

const setting = (name: string): string => {
  const value = process.env[name];
  if (value === undefined || value === '') throw new Error(`set ${name}`);
  return value;
};

/**
 * A workload token from the CI platform, for `audience`: the audience the
 * operator realm's `admin.workloadIssuers` entry names.
 *
 * - A platform that mints the token on request (example: GitHub Actions,
 *   with `permissions: id-token: write`) sets ACTIONS_ID_TOKEN_REQUEST_URL
 *   and ACTIONS_ID_TOKEN_REQUEST_TOKEN; each call asks for a fresh token.
 * - A platform that hands the job a token in a variable (e.g. GitLab CI/CD's
 *   `id_tokens`) puts it in QAUTH_WORKLOAD_TOKEN: it is exchanged once, so
 *   keep the job's admin work within the admin token's life.
 */
export async function workloadToken(audience: string): Promise<string> {
  const requestUrl = process.env['ACTIONS_ID_TOKEN_REQUEST_URL'];
  if (requestUrl === undefined || requestUrl === '')
    return setting('QAUTH_WORKLOAD_TOKEN');
  const url = new URL(requestUrl);
  url.searchParams.set('audience', audience);
  const response = await fetch(url, {
    headers: {
      authorization: `bearer ${setting('ACTIONS_ID_TOKEN_REQUEST_TOKEN')}`,
    },
  });
  if (!response.ok)
    throw new Error(
      `the CI platform gave no workload token: HTTP ${response.status}`
    );
  const { value } = (await response.json()) as { value?: unknown };
  if (typeof value !== 'string')
    throw new Error('the CI platform gave no workload token');
  return value;
}

async function main(path: string | undefined): Promise<void> {
  if (path === undefined)
    throw new Error('usage: node dist/main.js <realm file>');
  const audience = setting('QAUTH_WORKLOAD_AUDIENCE');
  const client = createAdminClient({
    baseUrl: setting('QAUTH_ADMIN_URL'),
    auth: {
      method: 'workload_token',
      issuer: setting('QAUTH_ISSUER'),
      // A function: a workload token is exchanged once, so each admin token
      // the job needs gets a fresh one.
      workloadToken: () => workloadToken(audience),
      scopes: ['qauth:admin:read', 'qauth:admin:write', 'qauth:admin:security'],
    },
  });
  // Where the secrets of the clients the import creates go: a new file only
  // the job's user reads, which a later step moves to a secret store. Never
  // the job's log.
  const given = process.env['QAUTH_CLIENT_SECRETS_FILE'];
  const secretsFile = given === undefined || given === '' ? undefined : given;
  if (secretsFile !== undefined && existsSync(secretsFile)) {
    throw new Error(
      `QAUTH_CLIENT_SECRETS_FILE names a file that exists: name a new one`
    );
  }
  const file = JSON.parse(await readFile(path, 'utf8')) as Record<
    string,
    unknown
  >;
  const result = await applyRealmFile({
    client,
    realmId: setting('QAUTH_REALM_ID'),
    file,
    reason: process.env['QAUTH_IMPORT_REASON'] ?? `CI applies ${path}`,
    report: (line) => console.log(line),
    ...(secretsFile === undefined
      ? {}
      : {
          keepSecrets: async (secrets) => {
            await writeFile(
              secretsFile,
              `${JSON.stringify(secrets, null, 2)}\n`,
              {
                mode: 0o600,
                flag: 'wx',
              }
            );
            console.log(
              `kept ${secrets.length} client secret(s) in QAUTH_CLIENT_SECRETS_FILE`
            );
          },
        }),
  });
  console.log(
    result.applied ? `done: ${result.changes} change(s)` : 'nothing to apply'
  );
}

if (process.argv[1]?.endsWith('main.js')) {
  main(process.argv[2]).catch((error: unknown) => {
    // The SDK's errors carry no token or proof, and name the trace id.
    console.error(error instanceof AdminError ? error.message : error);
    process.exitCode = 1;
  });
}
