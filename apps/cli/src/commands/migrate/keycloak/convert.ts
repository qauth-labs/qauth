import {
  parseRealmFile,
  type RealmFile,
  RealmFileError,
  serializeRealmFile,
} from '@qauth-labs/realm-file';
import { DEFAULT_DISPLAY_NAME_FIELD } from '@qauth-labs/shared-user-profile';

import { CliError } from '../../../errors';
import {
  BUILT_IN_CLIENTS,
  clientSecrets,
  convertClient,
  type ConvertedClient,
} from './clients';
import type { KeycloakRealm } from './export-model';
import { convertIdentityProviders } from './identity-providers';
import { convertMappers } from './mappers';
import { convertPolicies } from './policies';
import type { KeycloakExport } from './read-export';
import {
  accountForElements,
  ClientLines,
  countUsers,
  isPartialExport,
  realmSecrets,
} from './realm-elements';
import { realmAttributeRule, realmRule } from './realm-rules';
import { elementOf, type MigrationReport, reportOf } from './report';
import { type ConvertedAccess, convertRolesAndGroups } from './roles-groups';
import { Ledger, type RuleLookup } from './rules';
import { convertScopes } from './scopes';
import { convertUsers, type UserOptions, type UserRecord } from './users';
import { clearSecrets, withholding } from './values';

/** What an export becomes: the realm file, the people, and what became of each element of the export. */
export interface Conversion {
  readonly file: RealmFile;
  /** The file as `realm.json` holds it, in the format's canonical order. */
  readonly text: string;
  /** The people `db:import-users` can import, each with their ways to sign in. */
  readonly users: readonly UserRecord[];
  /** How many people the export holds. */
  readonly people: number;
  readonly report: MigrationReport;
  /** The roles and groups a user of the export gets in QAuth. */
  readonly assignmentsOf: ConvertedAccess['assignmentsOf'];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The rule for the realm's `attributes`, where Keycloak writes some of its settings a second time. */
const attributeRuleOf =
  (raw: Readonly<Record<string, unknown>>): RuleLookup =>
  (name) =>
    Object.hasOwn(raw, name)
      ? () => ({
          status: 'dropped',
          detail:
            'Keycloak writes this setting twice: see the realm’s own member of this name.',
        })
      : realmAttributeRule(name);

/**
 * The document as a realm file, through the format's own parser: what it
 * takes, an import reads. The rules write only what it takes, so a refusal is
 * a defect of the converter. Its message names where, not what: the parser's
 * may quote a value.
 */
function realmFileOf(document: unknown): RealmFile {
  try {
    // A setting no rule wrote is left out, as in a file, and takes its default.
    return parseRealmFile(JSON.parse(JSON.stringify(document)));
  } catch (error) {
    if (!(error instanceof RealmFileError)) throw error;
    const where = error.issues.map((issue) => issue.pointer || '/').join(', ');
    throw new CliError(
      `The export became a realm file that is not valid, at ${where}. This is a defect of qauth: please report it. Nothing was written.`
    );
  }
}

/**
 * Every secret of the export in clear, whosever it is: each output may go to
 * another reader. One that is a `client_id` too is public, as every sign-in
 * shows it.
 */
function secretsOf(realm: KeycloakRealm): string[] {
  const clients = realm.clients ?? [];
  const ids = new Set(clients.map((client) => client.clientId));
  const all = clearSecrets([
    ...realmSecrets(realm),
    ...clients.flatMap(clientSecrets),
  ]);
  return [...new Set(all)].filter((secret) => !ids.has(secret));
}

/** Convert the clients of the export, in its order. */
function convertClients(
  { realm, raw }: KeycloakExport,
  secrets: readonly string[],
  keptSubs: ReadonlySet<string>
) {
  const context = {
    adminPermissionsClient: realm.adminPermissionsClient?.clientId ?? undefined,
    isMaster: realm.realm === 'master',
    keptSubs,
    secrets,
  };
  const rawClients = Array.isArray(raw['clients'])
    ? (raw['clients'] as unknown[])
    : [];
  const converted = new Map<string, ConvertedClient>();
  (realm.clients ?? []).forEach((client, index) => {
    if (converted.has(client.clientId)) {
      throw new CliError(
        'The export lists a clientId twice, which Keycloak never writes: export the realm again.'
      );
    }
    const rawClient = rawClients[index];
    converted.set(
      client.clientId,
      convertClient(
        client,
        isRecord(rawClient) ? rawClient : client,
        index,
        context
      )
    );
  });
  return converted;
}

/**
 * Convert an export of a Keycloak realm (#1337): its settings to the realm
 * policies, its clients to `clients`, its roles and groups (#1338) to `roles`
 * and `groups`, and its client scopes and protocol mappers (#1340) to `scopes`
 * and `mappers`, its identity providers (#1339) to `identityProviders`, and its
 * people to records for `db:import-users` (#1341, #1343), with
 * a line for every member of the realm and of each client. It calls neither
 * Keycloak nor QAuth.
 */
export async function convertKeycloakRealm(
  source: KeycloakExport,
  options: UserOptions = { newIds: false, maxPaddingLength: 0 }
): Promise<Conversion> {
  const { realm, raw } = source;
  const ledger = new Ledger();
  const count = await countUsers(source);
  const partial = isPartialExport(realm, count);
  const secrets = secretsOf(realm);
  const clientLines = new ClientLines(realm);

  ledger.add('realm', {
    status: 'mapped',
    value: realm.realm,
    target: 'realm',
    detail: 'The name only advises: the import names the realm it goes to.',
  });
  const policies = convertPolicies(realm, ledger);
  const converted = convertClients(
    source,
    secrets,
    options.newIds ? new Set() : count.idsOfClients
  );
  const clients = [...converted.values()];
  const idsOf = (is: (client: ConvertedClient) => boolean): string[] =>
    [...converted]
      .filter(([, client]) => is(client))
      .map(([clientId]) => clientId);
  const { roles, groups, assignmentsOf } = convertRolesAndGroups(
    realm,
    ledger,
    clientLines,
    {
      converted: new Set(idsOf((client) => client.entry !== undefined)),
      own: new Set([...BUILT_IN_CLIENTS, ...idsOf((client) => client.builtIn)]),
    },
    secrets
  );
  accountForElements(realm, ledger, clientLines, count, partial, secrets);

  // The clients' lines are in their own part of the report, but for what only
  // the operator should read, and the version is in its head.
  ledger.claim('clients');
  for (const { forRealm } of clients) ledger.addAll('clients', forRealm);
  ledger.claim('keycloakVersion');

  // A scope is open to the clients in the file, and a mapper reads both.
  const scopes = convertScopes(realm, clients, ledger, secrets);
  const mappers = convertMappers(
    realm,
    clients,
    scopes.outcomes,
    groups ?? [],
    ledger,
    {
      ofPeople: count.attributes,
      secrets,
    }
  );
  // Their mappers write profile fields, beside the ones the token mappers read.
  const identityProviders = convertIdentityProviders(
    realm,
    mappers.fields,
    ledger,
    secrets
  );
  const users = await convertUsers(source, count, ledger, secrets, options, {
    assignmentsOf,
    hasGroups: groups !== undefined,
    fields: mappers.fields,
  });

  ledger.addAll(
    'attributes',
    new Ledger().settle(realm.attributes ?? {}, attributeRuleOf(raw), (name) =>
      elementOf('attributes', name)
    )
  );

  const file = realmFileOf({
    realm: realm.realm,
    policies: {
      ...policies,
      // A converted realm is a new one: it asks people for their display name
      // (#1094), beside the fields its mappers read.
      userProfile: {
        fields: [DEFAULT_DISPLAY_NAME_FIELD, ...mappers.fields.all],
      },
    },
    ...(scopes.entries.length === 0 ? {} : { scopes: scopes.entries }),
    clients: clients.flatMap(({ entry }) => {
      if (entry === undefined) return [];
      const names = scopes.ofClient.get(entry.client_id) ?? [];
      return [names.length === 0 ? entry : { ...entry, scopes: names }];
    }),
    ...(mappers.entries.length === 0 ? {} : { mappers: mappers.entries }),
    roles,
    groups,
    ...(identityProviders.length === 0 ? {} : { identityProviders }),
  });
  return {
    file,
    text: serializeRealmFile(file),
    users,
    people: count.people,
    report: reportOf(
      {
        realm: realm.realm,
        keycloakVersion: realm.keycloakVersion ?? null,
        export: partial ? 'partial' : 'full',
      },
      ledger.settle(raw, realmRule).map(withholding(secrets)),
      [...converted].map(([clientId, { report }]) =>
        report(clientLines.of(clientId))
      )
    ),
    assignmentsOf,
  };
}
