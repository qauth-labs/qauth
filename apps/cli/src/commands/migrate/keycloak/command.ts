import { mkdir, open, rm } from 'node:fs/promises';
import { join } from 'node:path';

import { IMPORT_HASH_LIMITS } from '@qauth-labs/shared-validation';

import {
  type FlagValues,
  parseCommandLine,
  requiredFlag,
  stringFlag,
  switchFlag,
} from '../../../args';
import { CliError, UsageError } from '../../../errors';
import { EXIT } from '../../../exit-codes';
import { printable } from '../../../text';
import type { Command } from '../../command';
import type { Conversion } from './convert';
import { readKeycloakExport } from './read-export';
import {
  isIncomplete,
  renderReportJson,
  renderReportMarkdown,
  type Status,
  STATUSES,
} from './report';
import { USERS_FILE } from './users';

/**
 * `qauth migrate keycloak <export>` (#1337): a Keycloak realm's export as a
 * realm file for `policies`, `scopes`, `clients`, `mappers`, `roles`, `groups`
 * and `identityProviders`, its people as a file for `db:import-users` (#1341),
 * and a report of what became of each element of the export. It works offline. The users file
 * alone holds secrets: the hashes of the passwords, and the keys of the
 * authenticator apps (#1343).
 */

const FLAGS = Object.freeze({
  realm: { type: 'string' },
  out: { type: 'string' },
  strict: { type: 'boolean' },
  'new-ids': { type: 'boolean' },
  'keycloak-max-padding-length': { type: 'string' },
} as const);

/**
 * The most the import takes: far above what a provider pads a password to, for
 * example 14 characters in FIPS mode.
 */
const MAX_PADDING_LENGTH = IMPORT_HASH_LIMITS.pbkdf2Pad;

function paddingLengthOf(values: FlagValues): number {
  const text = stringFlag(values, 'keycloak-max-padding-length') ?? '0';
  const length = /^\d{1,4}$/.test(text) ? Number(text) : Number.NaN;
  if (Number.isNaN(length) || length > MAX_PADDING_LENGTH) {
    throw new UsageError(
      `--keycloak-max-padding-length must be a whole number from 0 to ${MAX_PADDING_LENGTH}.`
    );
  }
  return length;
}

const codeOf = (error: unknown): string =>
  (error as NodeJS.ErrnoException).code ?? 'error';

/** A file to write. */
interface OutputFile {
  readonly name: string;
  readonly content: string;
  /** Who may read it, when not everyone the umask lets. */
  readonly mode?: number;
}

/**
 * Write each of `files` in `directory`, which is made if it is missing. A file
 * that is there already is never replaced: the operator may have edited
 * `realm.json`, and an older report may have gone to an app's owner.
 */
async function writeFiles(
  directory: string,
  files: readonly OutputFile[]
): Promise<void> {
  try {
    await mkdir(directory, { recursive: true });
  } catch (error) {
    throw new CliError(
      `${printable(directory)} could not be made (${codeOf(error)}).`
    );
  }
  const written: string[] = [];
  for (const { name, content, mode } of files) {
    const path = join(directory, name);
    try {
      const file = await open(path, 'wx', mode);
      written.push(path);
      try {
        await file.writeFile(content, 'utf8');
      } finally {
        await file.close();
      }
    } catch (error) {
      // All or none: a new realm.json beside an old report would mislead.
      await Promise.all(written.map((made) => rm(made, { force: true })));
      throw new CliError(
        codeOf(error) === 'EEXIST'
          ? `${printable(path)} is there already, and qauth does not replace it: give --out a new directory. Nothing was written.`
          : `${printable(path)} could not be written (${codeOf(error)}).`
      );
    }
  }
}

/** The report in a few lines, for the terminal. */
function summaryText(
  { report, users, people }: Conversion,
  directory: string
): string {
  const converted = report.clients.filter((client) => client.converted).length;
  const statuses = Object.keys(STATUSES) as Status[];
  const width = Math.max(...statuses.map((status) => status.length));
  return [
    `Converted the realm ${printable(report.source.realm)} into ${printable(directory)}: realm.json, ${users.length === 0 ? '' : `${USERS_FILE}, `}report.json, report.md.`,
    ...(report.source.export === 'partial'
      ? [
          'The export is a partial one: it holds no users, and its secrets are masked.',
        ]
      : []),
    `Clients in realm.json: ${converted} of ${report.clients.length}.`,
    ...(people === 0
      ? []
      : [`People in ${USERS_FILE}: ${users.length} of ${people}.`]),
    '',
    ...statuses.map(
      (status) => `  ${status.padEnd(width)}  ${report.summary[status]}`
    ),
    '',
    'Read report.md first. Then see what an import would change: qauth realm diff --realm <id> --file realm.json',
    ...(users.length === 0
      ? []
      : [
          `${USERS_FILE} holds the hashes of their passwords and the keys of their authenticator apps. Import it on the server host with db:import-users once the realm is imported, then delete it.`,
        ]),
    '',
  ].join('\n');
}

export const keycloakCommand: Command = {
  name: 'keycloak',
  summary:
    "Convert a Keycloak realm's export into a realm file, a users file and a report.",
  usage: [
    'Usage: qauth migrate keycloak <export> --realm <name> --out <dir> [--new-ids]',
    '                              [--keycloak-max-padding-length <n>] [--strict]',
    '',
    'Reads the export of a Keycloak realm (Keycloak 24 to 26) and writes:',
    '',
    '  realm.json   the realm file: the realm settings as policies, the client scopes,',
    '               the clients, the protocol mappers as token mappers, the roles, the',
    '               groups and the OpenID Connect identity providers',
    '  users.jsonl  the people QAuth can import, for db:import-users: only you can read it,',
    '               since it holds the hashes of their passwords and the keys of their',
    '               authenticator apps. Not written when there are none',
    '  report.json  what became of each element of the export, for a program',
    '  report.md    the same, for people, grouped by client',
    '',
    '<export> is the file or the directory kc.sh export wrote, or the file of a partial',
    'export from the admin console, which has no users and masks its secrets. The command',
    'calls neither Keycloak nor QAuth.',
    '',
    'No client secret, password, hash or key of the export is in realm.json or in the',
    'report: that names each one, and the export keeps it. A full export holds them in',
    'clear, so guard it like a password, and users.jsonl too: delete it once it is imported.',
    'A secret that somebody wrote in a text of their own, such as an attribute of a group,',
    'may be in realm.json: read it before you commit it.',
    '',
    '  --realm <name>  the realm to convert, by its name in Keycloak',
    '  --out <dir>     write the files here; made if missing, and no file is replaced',
    '  --new-ids       give each person a new id. Without it they keep the one they have in',
    '                  Keycloak, so the sub your apps know stays as it is',
    '  --keycloak-max-padding-length <n>',
    "                  the max-padding-length of Keycloak's PBKDF2 providers, which FIPS mode",
    '                  needs; 0 if you do not give it. Without it such passwords do not match',
    '  --strict        exit 5 when a line of the report is unsupported or needs-operator',
    '',
    'realm.json states every realm policy, so read qauth realm diff before you import it.',
    'Import it without --prune: that would delete from the realm what the report says is',
    'not in the file.',
  ].join('\n'),

  async run(args, runtime) {
    const { values, positionals } = parseCommandLine(args, FLAGS, [
      'the Keycloak export',
    ]);
    const realm = requiredFlag(values, 'realm', "the realm's name in Keycloak");
    const out = requiredFlag(values, 'out', 'the directory to write to');
    const options = {
      newIds: switchFlag(values, 'new-ids'),
      maxPaddingLength: paddingLengthOf(values),
    };

    const source = await readKeycloakExport(positionals[0] ?? '', realm);
    // Loaded here alone: the realm file's parser brings the realm policies and
    // the seed manifest with it, which no other command needs to start.
    const { convertKeycloakRealm } = await import('./convert');
    const conversion = await convertKeycloakRealm(source, options);
    const { text, users, report } = conversion;
    await writeFiles(out, [
      { name: 'realm.json', content: text },
      ...(users.length === 0
        ? []
        : [
            {
              name: USERS_FILE,
              content: users
                .map((user) => `${JSON.stringify(user)}\n`)
                .join(''),
              mode: 0o600,
            },
          ]),
      { name: 'report.json', content: renderReportJson(report) },
      { name: 'report.md', content: renderReportMarkdown(report) },
    ]);
    runtime.stdout(summaryText(conversion, out));
    return switchFlag(values, 'strict') && isIncomplete(report)
      ? EXIT.incomplete
      : EXIT.ok;
  },
};
