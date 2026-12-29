/**
 * Make the export of the end-to-end migration test (#1344) again: start an
 * empty Keycloak, build the sample realm through its admin API, stop it and
 * run `kc.sh export`. Run it as `pnpm exec nx run cli:keycloak-sample`; the
 * export's README says when, and what to do next. CI never runs it.
 *
 * It says where the new export is not the committed one, apart from the ids,
 * times, salts and hashes Keycloak makes anew in each realm. With `--check` it
 * writes nothing, and exits 1 when there is such a place.
 */
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { buildSampleRealm } from './keycloak-sample/admin-api';
import { structureDifferences, withoutKeys } from './keycloak-sample/export';
import { inDocker, unpacked, VERSION } from './keycloak-sample/keycloak';
import { REALM } from './keycloak-sample/realm';

const WORKSPACE = resolve(__dirname, '..', '..', '..', '..');
const TARGET = join(
  WORKSPACE,
  'apps/cli/fixtures/keycloak/sample-realm/export.json'
);

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      check: { type: 'boolean' },
      'keycloak-home': { type: 'string' },
    },
  });
  const home = values['keycloak-home'];
  const directory = await mkdtemp(join(tmpdir(), 'qauth-keycloak-sample-'));
  const keycloak =
    home === undefined ? inDocker() : unpacked(resolve(home), directory);
  const cleanUp = async () => {
    await keycloak.remove();
    await rm(directory, { recursive: true, force: true });
  };
  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.once(signal, () => void cleanUp().finally(() => process.exit(130)));
  }
  try {
    console.log(`Starting Keycloak ${VERSION}…`);
    const admin = {
      username: 'admin',
      password: randomBytes(16).toString('hex'),
    };
    const url = await keycloak.start(admin);
    console.log('Building the realm…');
    await buildSampleRealm(url, admin);
    console.log('Exporting it…');
    const file = join(directory, 'export.json');
    await keycloak.exportRealm(REALM, file);
    const made = withoutKeys(JSON.parse(await readFile(file, 'utf8')));

    const version = made['keycloakVersion'];
    if (version !== VERSION) {
      throw new Error(
        `the export is of Keycloak ${String(version)}, not ${VERSION}`
      );
    }
    const committed = existsSync(TARGET)
      ? JSON.parse(await readFile(TARGET, 'utf8'))
      : {};
    const differences = structureDifferences(committed, made);
    console.log(
      differences.length === 0
        ? 'It is the committed export, apart from ids, times, salts and hashes.'
        : `It is not the committed export:\n${differences.map((line) => `  ${line}`).join('\n')}`
    );
    if (values.check === true) return differences.length === 0 ? 0 : 1;
    await writeFile(TARGET, `${JSON.stringify(made, null, 2)}\n`);
    console.log(`Wrote ${relative(WORKSPACE, TARGET)}.`);
    return 0;
  } finally {
    await cleanUp();
  }
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  }
);
