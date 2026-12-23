import {
  parseRealmFile,
  type RealmFile,
  RealmFileError,
  serializeRealmFile,
} from '@qauth-labs/realm-file';

import { CliError } from '../../../errors';
import { type ClientEntry, clientSecrets, convertClient } from './clients';
import type { KeycloakRealm } from './export-model';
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
import { type ClientReport, elementOf, type MigrationReport, reportOf } from './report';
import { Ledger, type RuleLookup } from './rules';
import { clearSecrets, withholding } from './values';

/** What an export becomes: the realm file, and what became of each element of the export. */
export interface Conversion {
  readonly file: RealmFile;
  /** The file as `realm.json` holds it, in the format's canonical order. */
  readonly text: string;
  readonly report: MigrationReport;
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
          detail: 'Keycloak writes this setting twice: see the realm’s own member of this name.',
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
  const all = clearSecrets([...realmSecrets(realm), ...clients.flatMap(clientSecrets)]);
  return [...new Set(all)].filter((secret) => !ids.has(secret));
}

/**
 * Convert an export of a Keycloak realm (#1337): its settings to the realm
 * policies and its clients to `clients`, with a line for every member of the
 * realm and of each client. It calls neither Keycloak nor QAuth.
 */
export async function convertKeycloakRealm(source: KeycloakExport): Promise<Conversion> {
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
  accountForElements(realm, ledger, clientLines, count, partial);

  // The clients' lines are in their own part of the report, and the version in its head.
  ledger.claim('clients');
  ledger.claim('keycloakVersion');

  const context = {
    adminPermissionsClient: realm.adminPermissionsClient?.clientId ?? undefined,
    isMaster: realm.realm === 'master',
    secrets,
  };
  const rawClients = Array.isArray(raw['clients']) ? (raw['clients'] as unknown[]) : [];
  const entries: ClientEntry[] = [];
  const reports: ClientReport[] = [];
  const seen = new Set<string>();
  (realm.clients ?? []).forEach((client, index) => {
    if (seen.has(client.clientId)) {
      throw new CliError(
        'The export lists a clientId twice, which Keycloak never writes: export the realm again.'
      );
    }
    seen.add(client.clientId);
    const rawClient = rawClients[index];
    const { report, entry } = convertClient(
      client,
      isRecord(rawClient) ? rawClient : client,
      index,
      context,
      clientLines.of(client.clientId)
    );
    reports.push(report);
    if (entry !== undefined) entries.push(entry);
  });

  ledger.addAll(
    'attributes',
    new Ledger().settle(realm.attributes ?? {}, attributeRuleOf(raw), (name) =>
      elementOf('attributes', name)
    )
  );

  const file = realmFileOf({ realm: realm.realm, policies, clients: entries });
  return {
    file,
    text: serializeRealmFile(file),
    report: reportOf(
      {
        realm: realm.realm,
        keycloakVersion: realm.keycloakVersion ?? null,
        export: partial ? 'partial' : 'full',
      },
      ledger.settle(raw, realmRule).map(withholding(secrets)),
      reports
    ),
  };
}
