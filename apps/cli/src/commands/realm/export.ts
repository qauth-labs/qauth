import { writeFile } from 'node:fs/promises';

import { parseFlags, stringFlag, uuidFlag } from '../../args';
import { CliError } from '../../errors';
import { EXIT } from '../../exit-codes';
import { REMOTE_USAGE } from '../../remote/options';
import { AdminApiError, problemOf } from '../../remote/problem';
import type { Command } from '../command';
import {
  adminClientOf,
  asLines,
  READ_SCOPE,
  REALM_FLAGS,
  realmPath,
} from './shared';

/**
 * `qauth realm export` (#530, #532): the realm's realm file, as the admin
 * API answers it (`GET /admin/v1-rc.0/realms/{realmId}/realm-file`,
 * `realms.export`), byte for byte: to standard output, or to `--out`. The
 * file holds no secret.
 */

const FLAGS = Object.freeze({
  ...REALM_FLAGS,
  out: { type: 'string' },
} as const);

export const exportCommand: Command = {
  name: 'export',
  summary: "Write the realm's configuration as a realm file.",
  usage: [
    'Usage: qauth realm export --realm <id> [--out <file>]',
    '',
    "Fetches the realm's realm file from the admin API (realms.export, qauth:admin:read):",
    'its policies and the clients its operator manages, with no secret in it. Two exports',
    'of the same state are the same bytes.',
    '',
    '  --realm <id>    the realm, by its id',
    '  --out <file>    write the file here instead of to standard output',
    '',
    REMOTE_USAGE,
  ].join('\n'),

  async run(args, runtime) {
    const values = parseFlags(args, FLAGS);
    const realmId = uuidFlag(values, 'realm', "the realm's id");
    const out = stringFlag(values, 'out');
    const client = adminClientOf(values, runtime, READ_SCOPE);

    const response = await client.send({
      method: 'GET',
      path: `${realmPath(realmId)}/realm-file`,
    });
    if (response.status !== 200) {
      throw new AdminApiError(
        problemOf(response.status, response.text),
        'The export'
      );
    }
    if (out === undefined) {
      runtime.stdout(asLines(response.text));
      return EXIT.ok;
    }
    try {
      await writeFile(out, response.text, 'utf8');
    } catch (error) {
      throw new CliError(
        `The realm file could not be written to ${out} (${(error as NodeJS.ErrnoException).code ?? 'error'}).`
      );
    }
    runtime.stderr(`Wrote the realm file of realm ${realmId} to ${out}.\n`);
    return EXIT.ok;
  },
};
