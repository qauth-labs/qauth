import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * TEST SUPPORT — a Keycloak export and what `qauth migrate keycloak` makes of
 * it, for the suites that hold the result to what Keycloak gave: the roles of
 * each person (#1338), the claims of their token (#1340) and their account
 * (#1341).
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');

/** A user of a Keycloak export, as far as their roles go. */
export interface KeycloakPerson {
  readonly id: string;
  readonly username?: string;
  readonly serviceAccountClientId?: string;
}

/** A role as the realm file names one. */
export interface RoleReference {
  readonly role: string;
  readonly client_id?: string;
}

/** What became of one element of an export. */
export interface ReportLine {
  readonly element: string;
  readonly status: string;
}

/** What `apps/cli` makes of an export (`migrate/keycloak/convert.ts`), as far as the suites read it. */
export interface KeycloakConversion {
  readonly file: Readonly<Record<string, unknown>> & {
    readonly policies: { readonly userProfile?: unknown };
    readonly clients?: readonly Record<string, unknown>[];
    readonly mappers?: readonly {
      readonly client_id?: string;
      readonly scope?: string;
      readonly definition: Readonly<Record<string, unknown>>;
    }[];
    readonly groups?: readonly {
      readonly group: string;
      readonly roles?: RoleReference[];
    }[];
  };
  readonly report: {
    readonly realm: readonly ReportLine[];
    readonly clients: readonly {
      readonly client_id: string;
      readonly lines: readonly ReportLine[];
    }[];
  };
  /** The records for `db:import-users`. */
  readonly users: readonly Readonly<Record<string, unknown>>[];
  assignmentsOf(
    person: KeycloakPerson,
    options: { readonly federated: boolean }
  ): {
    readonly groups: readonly string[];
    readonly roles: readonly RoleReference[];
  };
}

/** The exports of Keycloak the CLI's own tests convert (#1337). */
export const KEYCLOAK_EXPORTS = join(
  REPO_ROOT,
  'apps',
  'cli',
  'fixtures',
  'keycloak'
);

/** The realm `acme` of the Keycloak export `source`, converted by the CLI's own code, loaded by its path. */
export async function convertKeycloakExport(
  source: string,
  options = { newIds: false, maxPaddingLength: 0 }
): Promise<KeycloakConversion> {
  const directory = join(
    REPO_ROOT,
    'apps',
    'cli',
    'src',
    'commands',
    'migrate',
    'keycloak'
  );
  const load = (name: string) =>
    import(
      /* @vite-ignore */ pathToFileURL(join(directory, name)).href
    ) as Promise<unknown>;
  const { readKeycloakExport } = (await load('read-export.ts')) as {
    readKeycloakExport: (path: string, realm: string) => Promise<unknown>;
  };
  const { convertKeycloakRealm } = (await load('convert.ts')) as {
    convertKeycloakRealm: (
      source: unknown,
      options: unknown
    ) => Promise<KeycloakConversion>;
  };
  return convertKeycloakRealm(
    await readKeycloakExport(join(KEYCLOAK_EXPORTS, source), 'acme'),
    options
  );
}

/** The people of the realm `acme` in the export `source`, and whether each is one of a user storage provider. */
export function peopleOf(
  source: string
): [name: string, person: KeycloakPerson, federated: boolean][] {
  const path = join(KEYCLOAK_EXPORTS, source);
  const paths = source.endsWith('.json')
    ? [path]
    : readdirSync(path).map((name) => join(path, name));
  return paths
    .flatMap(
      (file) =>
        [JSON.parse(readFileSync(file, 'utf8'))].flat() as Record<
          string,
          unknown
        >[]
    )
    .filter((document) => document['realm'] === 'acme')
    .flatMap((document) =>
      ['users', 'federatedUsers'].flatMap((member) =>
        ((document[member] ?? []) as KeycloakPerson[]).map((user) => ({
          user,
          federated: member === 'federatedUsers',
        }))
      )
    )
    .filter(({ user }) => user.serviceAccountClientId === undefined)
    .map(({ user, federated }) => [
      user.username ?? user.id.replace(/^.*:/, ''),
      user,
      federated,
    ]);
}
