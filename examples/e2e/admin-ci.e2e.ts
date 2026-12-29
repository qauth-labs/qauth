import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';

import { EXAMPLES_DIR, run } from './stack.js';

/**
 * examples/admin-ci against the stack, run as a CI job runs it: a process
 * with its settings in the environment, whose exit code is the verdict.
 */
const stack = inject('stack');
let dir: string;

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'qauth-examples-admin-ci-'));
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

const job = (...args: string[]) =>
  run(process.execPath, ['--import', 'tsx', 'admin-ci/src/main.ts', ...args], {
    cwd: EXAMPLES_DIR,
    env: {
      QAUTH_ISSUER: stack.issuer,
      QAUTH_ADMIN_URL: stack.adminUrl,
      QAUTH_REALM_ID: stack.realmId,
      QAUTH_CLIENT_ID: stack.serviceAccount.clientId,
      QAUTH_PRIVATE_KEY_FILE: stack.serviceAccount.privateKeyFile,
    },
  });

describe('the admin CI job', () => {
  it('exports the realm, and finds the realm matches its own export', async () => {
    const file = join(dir, 'master.json');
    const exported = await job('export', file);
    expect(exported.code, exported.stderr).toBe(0);

    const realmFile = JSON.parse(await readFile(file, 'utf8')) as {
      clients?: unknown[];
    };
    expect(realmFile.clients).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ client_id: stack.apiCaller.clientId }),
      ])
    );

    const checked = await job('check', file);
    expect(checked.code, `${checked.stdout}${checked.stderr}`).toBe(0);
    expect(checked.stdout).toContain('matches');
  });

  it('exits 1 and names each difference when the realm and the file differ', async () => {
    const file = join(dir, 'master.json');
    const realmFile = JSON.parse(await readFile(file, 'utf8')) as {
      clients: { client_id: string; name: string }[];
    };
    const edited = realmFile.clients.find(
      (client) => client.client_id === stack.apiCaller.clientId
    );
    if (edited === undefined)
      throw new Error('the export has no examples-api-caller');
    edited.name = 'Renamed in the repository';
    const drifted = join(dir, 'drifted.json');
    await writeFile(drifted, JSON.stringify(realmFile));

    const checked = await job('check', drifted);
    expect(checked.code, `${checked.stdout}${checked.stderr}`).toBe(1);
    expect(checked.stdout).toContain(
      `update clients/${stack.apiCaller.clientId} name`
    );
  });

  it('exits 2 on a usage error, before it calls anything', async () => {
    const result = await job('apply', join(dir, 'master.json'));
    expect(result.stderr).toContain('usage:');
    expect(result.code).toBe(2);
  });

  it('never prints a token or the key', async () => {
    const result = await job('check', join(dir, 'master.json'));
    const key = JSON.parse(
      await readFile(stack.serviceAccount.privateKeyFile, 'utf8')
    ) as {
      d: string;
    };
    expect(`${result.stdout}${result.stderr}`).not.toContain(key.d);
    expect(`${result.stdout}${result.stderr}`).not.toMatch(/eyJ[\w-]+\.[\w-]+/);
  });
});
