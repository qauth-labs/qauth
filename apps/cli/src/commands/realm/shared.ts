import { readFile } from 'node:fs/promises';

import type { FlagValues } from '../../args';
import { CliError } from '../../errors';
import { AdminClient } from '../../remote/admin-client';
import { REMOTE_FLAGS, remoteOptionsOf } from '../../remote/options';
import type { Runtime } from '../../runtime';

/**
 * What the realm commands share: the realm flag, the admin API's paths of a
 * realm's file and imports, the scopes each command asks for, and reading a
 * realm file from disk.
 */

/** The admin scopes, as the token request names them (ADR-019 Decision 7). */
export const ADMIN_SCOPES = Object.freeze({
  read: 'qauth:admin:read',
  write: 'qauth:admin:write',
  security: 'qauth:admin:security',
});

/**
 * What `export` and `diff` ask for: they read. The token carries the scopes
 * the service account's grants reach, out of those asked for.
 */
export const READ_SCOPE = ADMIN_SCOPES.read;

/**
 * What `import` asks for: its dry run reads, and its apply writes, and needs
 * `qauth:admin:security` for a security change. A workload token is
 * exchanged once, so the run's one token is asked for every scope the
 * import may need; the server still authorizes each change.
 */
export const IMPORT_SCOPE = [
  ADMIN_SCOPES.read,
  ADMIN_SCOPES.write,
  ADMIN_SCOPES.security,
].join(' ');

/**
 * What `split` asks for: the split is a security operation, and its approval
 * is filed and read in the same run. Asked for as the import's scopes are;
 * the server still authorizes the split.
 */
export const SPLIT_SCOPE = IMPORT_SCOPE;

/** The flags every realm command takes. */
export const REALM_FLAGS = Object.freeze({
  realm: { type: 'string' },
  ...REMOTE_FLAGS,
} as const);

/** The admin API's path of the realm `realmId` (a UUID the caller checked). */
export const realmPath = (realmId: string): string =>
  `/admin/v1-rc.0/realms/${realmId}`;

/** The admin client of a realm command, from its flags and the environment. */
export function adminClientOf(
  values: FlagValues,
  runtime: Runtime,
  scope: string
): AdminClient {
  const remote = remoteOptionsOf(
    {
      ...(typeof values['admin-url'] === 'string'
        ? { 'admin-url': values['admin-url'] }
        : {}),
      ...(typeof values['issuer'] === 'string'
        ? { issuer: values['issuer'] }
        : {}),
      ...(typeof values['client-id'] === 'string'
        ? { 'client-id': values['client-id'] }
        : {}),
      ...(typeof values['key-file'] === 'string'
        ? { 'key-file': values['key-file'] }
        : {}),
    },
    runtime.env
  );
  return new AdminClient(runtime, remote, scope);
}

/**
 * The realm file at `path`, as JSON. The server checks it against the
 * format; here it only has to be one JSON object. No message quotes it.
 *
 * @throws CliError when it cannot be read or is not a JSON object
 */
export async function readRealmFile(
  path: string
): Promise<Record<string, unknown>> {
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (error) {
    throw new CliError(
      `The realm file ${path} cannot be read (${(error as NodeJS.ErrnoException).code ?? 'error'}).`
    );
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new CliError(`The realm file ${path} is not JSON.`);
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new CliError(`The realm file ${path} is not a JSON object.`);
  }
  return value as Record<string, unknown>;
}

/** `text`, ending in one line break. */
export const asLines = (text: string): string =>
  text.endsWith('\n') ? text : `${text}\n`;
