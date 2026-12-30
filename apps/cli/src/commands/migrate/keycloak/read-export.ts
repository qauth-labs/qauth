import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';

import type { z } from 'zod';

import { CliError } from '../../../errors';
import { printable } from '../../../text';
import {
  type KeycloakRealm,
  type KeycloakUser,
  realmModel,
  usersFileModel,
} from './export-model';

/**
 * Reads a Keycloak export (#1337): what `kc.sh export` writes with `--file`
 * (one realm, or an array of them) or `--dir`, and the admin console's partial
 * export. A directory holds one `<realm>-realm.json` a realm and, by the
 * `--users` strategy, its users in that file, in one file beside it or in
 * pages (`<realm>-users-<n>.json`, `<realm>-federated-users-<n>.json`).
 *
 * An export holds secrets in clear, so no message quotes what a file holds:
 * not the parser's, which quotes the text around a syntax error.
 */

/** One page of users, as one file of the export holds them. */
export interface KeycloakUsersPage {
  readonly users: readonly KeycloakUser[];
  /** Users of a user storage provider (LDAP, Kerberos), of whom Keycloak keeps only some data. */
  readonly federatedUsers: number;
}

/** An export of one realm. */
export interface KeycloakExport {
  /** The realm as its model reads it. */
  readonly realm: KeycloakRealm;
  /** The realm as the file holds it: every member, for the report. */
  readonly raw: Readonly<Record<string, unknown>>;
  /** The realm's users, one file at a time: a directory export pages them because there can be many. */
  users(): AsyncGenerator<KeycloakUsersPage>;
}

/** The issues of a file named in an error; the rest are counted. */
const MAX_NAMED_ISSUES = 5;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const codeOf = (error: unknown): string =>
  (error as NodeJS.ErrnoException).code ?? 'error';

async function readJson(path: string): Promise<unknown> {
  let content: string;
  try {
    content = await readFile(path, 'utf8');
  } catch (error) {
    throw new CliError(
      `The export could not be read from ${printable(path)} (${codeOf(error)}).`
    );
  }
  try {
    // A file saved by an editor may start with a byte order mark.
    return JSON.parse(content.replace(/^\uFEFF/, ''));
  } catch {
    throw new CliError(
      `${printable(path)} is not JSON, so it is no Keycloak export.`
    );
  }
}

/** `value` as `model` reads it. */
function parsed<T extends z.ZodType>(
  model: T,
  value: unknown,
  path: string
): z.output<T> {
  const result = model.safeParse(value);
  if (result.success) return result.data;
  const { issues } = result.error;
  const named = issues
    .slice(0, MAX_NAMED_ISSUES)
    .map((issue) => {
      const where = issue.path.map(String).join('.') || 'the file';
      // Only a type issue's message is sure to name types alone.
      return `  ${printable(where)}: ${issue.code === 'invalid_type' ? issue.message : 'not what Keycloak writes'}`;
    })
    .join('\n');
  const more =
    issues.length > MAX_NAMED_ISSUES
      ? `\n  and ${issues.length - MAX_NAMED_ISSUES} more`
      : '';
  throw new CliError(
    `${printable(path)} is not a Keycloak export:\n${named}${more}`
  );
}

const namesOf = (names: readonly string[]): string =>
  names.length === 0 ? 'none' : names.map(printable).join(', ');

/** The realm `name` among those the file at `path` holds. */
function realmOf(
  content: unknown,
  name: string,
  path: string
): Record<string, unknown> {
  const realms = (Array.isArray(content) ? content : [content]).filter(
    (entry): entry is Record<string, unknown> =>
      isRecord(entry) && typeof entry['realm'] === 'string'
  );
  if (realms.length === 0) {
    throw new CliError(
      `${printable(path)} holds no realm, so it is no Keycloak export.`
    );
  }
  const found = realms.filter((entry) => entry['realm'] === name);
  const [realm] = found;
  if (realm === undefined) {
    throw new CliError(
      `${printable(path)} holds no realm ${printable(name)}. Its realms: ${namesOf(realms.map((entry) => entry['realm'] as string))}.`
    );
  }
  if (found.length > 1) {
    throw new CliError(
      `${printable(path)} holds the realm ${printable(name)} more than once.`
    );
  }
  const members = Object.keys(realm);
  if (
    members.every((member) =>
      ['realm', 'users', 'federatedUsers'].includes(member)
    )
  ) {
    throw new CliError(
      `${printable(path)} holds only users of the realm: give the directory of the export, which holds the realm's file too.`
    );
  }
  return realm;
}

const REALM_FILE_SUFFIX = '-realm.json';

/** The users files of the realm `name` among the files of a directory export, in page order. */
function usersFilesOf(files: readonly string[], name: string): string[] {
  const pages: { readonly file: string; readonly page: number }[] = [];
  for (const kind of ['users', 'federated-users']) {
    const prefix = `${name}-${kind}-`;
    const found = files
      .filter(
        (file) =>
          file.startsWith(prefix) &&
          /^\d+\.json$/.test(file.slice(prefix.length))
      )
      .map((file) => ({
        file,
        page: Number.parseInt(file.slice(prefix.length), 10),
      }))
      .sort((a, b) => a.page - b.page);
    pages.push(...found);
  }
  return pages.map(({ file }) => file);
}

/**
 * The realm `name` of the export at `path`, a file or a directory.
 *
 * @throws CliError when the export cannot be read, is not Keycloak's, or does
 *   not hold the realm
 */
export async function readKeycloakExport(
  path: string,
  name: string
): Promise<KeycloakExport> {
  let realmPath = path;
  let usersPaths: string[] = [];
  try {
    if ((await stat(path)).isDirectory()) {
      const files = await readdir(path);
      const realmFile = files.find(
        (file) => file === `${name}${REALM_FILE_SUFFIX}`
      );
      if (realmFile === undefined) {
        const names = files
          .filter((file) => file.endsWith(REALM_FILE_SUFFIX))
          .map((file) => file.slice(0, -REALM_FILE_SUFFIX.length))
          .sort();
        throw new CliError(
          `${printable(path)} holds no file ${printable(`${name}${REALM_FILE_SUFFIX}`)}. Its realms: ${namesOf(names)}.`
        );
      }
      realmPath = join(path, realmFile);
      usersPaths = usersFilesOf(files, name).map((file) => join(path, file));
    }
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw new CliError(
      `The export could not be read from ${printable(path)} (${codeOf(error)}).`
    );
  }

  const raw = realmOf(await readJson(realmPath), name, realmPath);
  const realm = parsed(realmModel, raw, realmPath);

  return {
    realm,
    raw,
    async *users() {
      yield {
        users: realm.users ?? [],
        federatedUsers: realm.federatedUsers?.length ?? 0,
      };
      for (const usersPath of usersPaths) {
        const file = parsed(
          usersFileModel,
          await readJson(usersPath),
          usersPath
        );
        if (file.realm !== name) {
          throw new CliError(
            `${printable(usersPath)} holds users of the realm ${printable(file.realm)}, not ${printable(name)}.`
          );
        }
        yield {
          users: file.users ?? [],
          federatedUsers: file.federatedUsers?.length ?? 0,
        };
      }
    },
  };
}
