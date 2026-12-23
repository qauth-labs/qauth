import { mkdir, open, rm } from 'node:fs/promises';
import { join } from 'node:path';

import { parseCommandLine, requiredFlag, switchFlag } from '../../../args';
import { CliError } from '../../../errors';
import { EXIT } from '../../../exit-codes';
import { printable } from '../../../text';
import type { Command } from '../../command';
import { readKeycloakExport } from './read-export';
import {
  isIncomplete,
  type MigrationReport,
  renderReportJson,
  renderReportMarkdown,
  type Status,
  STATUSES,
} from './report';

/**
 * `qauth migrate keycloak <export>` (#1337): a Keycloak realm's export as a
 * realm file for `policies`, `scopes`, `clients`, `mappers`, `roles` and
 * `groups`, and a report of what became of each element of the export. It works
 * offline and writes no secret.
 */

const FLAGS = Object.freeze({
  realm: { type: 'string' },
  out: { type: 'string' },
  strict: { type: 'boolean' },
} as const);

const codeOf = (error: unknown): string => (error as NodeJS.ErrnoException).code ?? 'error';

/**
 * Write each of `files` in `directory`, which is made if it is missing. A file
 * that is there already is never replaced: the operator may have edited
 * `realm.json`, and an older report may have gone to an app's owner.
 */
async function writeFiles(
  directory: string,
  files: Readonly<Record<string, string>>
): Promise<void> {
  try {
    await mkdir(directory, { recursive: true });
  } catch (error) {
    throw new CliError(`${printable(directory)} could not be made (${codeOf(error)}).`);
  }
  const written: string[] = [];
  for (const [name, content] of Object.entries(files)) {
    const path = join(directory, name);
    try {
      const file = await open(path, 'wx');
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
function summaryText(report: MigrationReport, directory: string): string {
  const converted = report.clients.filter((client) => client.converted).length;
  const statuses = Object.keys(STATUSES) as Status[];
  const width = Math.max(...statuses.map((status) => status.length));
  return [
    `Converted the realm ${printable(report.source.realm)} into ${printable(directory)}: realm.json, report.json, report.md.`,
    ...(report.source.export === 'partial'
      ? ['The export is a partial one: it holds no users, and its secrets are masked.']
      : []),
    `Clients in realm.json: ${converted} of ${report.clients.length}.`,
    '',
    ...statuses.map((status) => `  ${status.padEnd(width)}  ${report.summary[status]}`),
    '',
    'Read report.md first. Then see what an import would change: qauth realm diff --realm <id> --file realm.json',
    '',
  ].join('\n');
}

export const keycloakCommand: Command = {
  name: 'keycloak',
  summary: "Convert a Keycloak realm's export into a realm file and a report.",
  usage: [
    'Usage: qauth migrate keycloak <export> --realm <name> --out <dir> [--strict]',
    '',
    'Reads the export of a Keycloak realm (Keycloak 24 to 26) and writes three files:',
    '',
    '  realm.json   the realm file: the realm settings as policies, the client scopes,',
    '               the clients, the protocol mappers as token mappers, the roles and',
    '               the groups',
    '  report.json  what became of each element of the export, for a program',
    '  report.md    the same, for people, grouped by client',
    '',
    '<export> is the file or the directory kc.sh export wrote, or the file of a partial',
    'export from the admin console, which has no users and masks its secrets. The command',
    'calls neither Keycloak nor QAuth.',
    '',
    'No client secret, password, hash or private key of the export is in what it writes:',
    'the report names each one, and the export keeps it. A full export holds them in',
    'clear, so guard it like a password. A secret that somebody wrote in a text of their',
    'own, such as an attribute of a group, may be in realm.json: read it before you commit',
    'it.',
    '',
    '  --realm <name>  the realm to convert, by its name in Keycloak',
    '  --out <dir>     write the files here; made if missing, and no file is replaced',
    '  --strict        exit 5 when a line of the report is unsupported or needs-operator',
    '',
    'realm.json states every realm policy, so read qauth realm diff before you import it.',
    'Import it without --prune: that would delete from the realm what the report says is',
    'not in the file.',
  ].join('\n'),

  async run(args, runtime) {
    const { values, positionals } = parseCommandLine(args, FLAGS, ['the Keycloak export']);
    const realm = requiredFlag(values, 'realm', "the realm's name in Keycloak");
    const out = requiredFlag(values, 'out', 'the directory to write to');

    const source = await readKeycloakExport(positionals[0] ?? '', realm);
    // Loaded here alone: the realm file's parser brings the realm policies and
    // the seed manifest with it, which no other command needs to start.
    const { convertKeycloakRealm } = await import('./convert');
    const { text, report } = await convertKeycloakRealm(source);
    await writeFiles(out, {
      'realm.json': text,
      'report.json': renderReportJson(report),
      'report.md': renderReportMarkdown(report),
    });
    runtime.stdout(summaryText(report, out));
    return switchFlag(values, 'strict') && isIncomplete(report) ? EXIT.incomplete : EXIT.ok;
  },
};
