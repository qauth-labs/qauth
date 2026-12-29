import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it } from 'vitest';

import { runCli } from '../../cli';
import { EXIT } from '../../exit-codes';
import { testRuntime } from '../../testing/fake-server';

/**
 * `qauth migrate keycloak` on the sample realm of the end-to-end migration
 * test (#1344), the export of a real Keycloak (`fixtures/keycloak/sample-realm`).
 * The report is held to a golden file, which the end-to-end suite compares
 * too: `nx test cli -- -u` writes it again, and the diff says what changed for
 * an operator.
 */

const SAMPLE = join(
  __dirname,
  '..',
  '..',
  '..',
  'fixtures',
  'keycloak',
  'sample-realm'
);

it('writes the golden report of the sample realm, and no secret outside the users file', async () => {
  const out = join(mkdtempSync(join(tmpdir(), 'qauth-migrate-')), 'out');
  const test = testRuntime(() => {
    throw new Error('the command called a server');
  });
  const code = await runCli(
    [
      'migrate',
      'keycloak',
      join(SAMPLE, 'export.json'),
      '--realm',
      'acme',
      '--out',
      out,
    ],
    test.runtime
  );
  expect(code, test.stderr()).toBe(EXIT.ok);

  const read = (name: string) => readFileSync(join(out, name), 'utf8');
  await expect(read('report.json')).toMatchFileSnapshot(
    join(SAMPLE, 'report.json')
  );

  // Every secret of the sample realm starts so (`src/scripts/keycloak-sample/realm.ts`).
  const written = [read('report.json'), read('report.md'), read('realm.json')];
  expect(readFileSync(join(SAMPLE, 'export.json'), 'utf8')).toContain(
    'fixture-only-'
  );
  for (const text of [...written, test.stdout(), test.stderr()]) {
    expect(text).not.toContain('fixture-only-');
  }
  // The first run loads the command, which takes seconds on a busy machine.
}, 60_000);
