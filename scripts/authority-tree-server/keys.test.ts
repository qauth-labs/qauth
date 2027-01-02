import { execFileSync } from 'node:child_process';
import {
  createPrivateKey,
  createPublicKey,
  type JsonWebKey,
  sign,
  verify,
} from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

/**
 * The keys of the clients of the server with the Authority Tree on (#1728), made
 * by `keys.mjs` as `server.sh` runs it, for the manifest the repository ships.
 */

const ROOT = join(import.meta.dirname, '../..');
const MANIFEST = join(ROOT, 'apps/wire-suite/seed/authority-tree.json');

interface Client {
  readonly client_id: string;
  readonly token_endpoint_auth_method: string;
  readonly jwks?: { readonly keys: readonly JsonWebKey[] };
}

const readJson = (path: string): unknown =>
  JSON.parse(readFileSync(path, 'utf8'));
const clientsOf = (path: string) =>
  (readJson(path) as { clients: Client[] }).clients;

let directory: string | undefined;

afterEach(() => {
  if (directory !== undefined) rmSync(directory, { recursive: true });
  directory = undefined;
});

/** Run the script over `manifest`, in the directory of the test. */
function makeKeys(manifest = MANIFEST) {
  directory ??= mkdtempSync(join(tmpdir(), 'authority-tree-keys-'));
  const seedFile = join(directory, 'seed.json');
  const keysFile = join(directory, 'keys.json');
  execFileSync(
    process.execPath,
    [join(import.meta.dirname, 'keys.mjs'), manifest, seedFile, keysFile],
    { stdio: 'pipe' }
  );
  return { seedFile, keysFile };
}

describe('keys.mjs', () => {
  it('gives each client that signs a key of its own, the public half in the manifest', () => {
    const { seedFile, keysFile } = makeKeys();
    const keys = readJson(keysFile) as Record<string, JsonWebKey>;
    const signing = clientsOf(MANIFEST).filter(
      ({ token_endpoint_auth_method }) =>
        token_endpoint_auth_method === 'private_key_jwt'
    );

    expect(Object.keys(keys)).toEqual(
      signing.map(({ client_id }) => client_id)
    );
    const points = new Set<unknown>();
    for (const { client_id, jwks } of clientsOf(seedFile)) {
      const jwk = jwks?.keys[0];
      if (jwk === undefined) throw new Error(`${client_id} has no key`);
      expect(jwk).not.toHaveProperty('d');
      points.add(jwk.x);
      const data = Buffer.from(client_id);
      const key = {
        key: keys[client_id] as JsonWebKey,
        format: 'jwk',
      } as const;
      expect(
        verify(
          'sha256',
          data,
          createPublicKey({ key: jwk, format: 'jwk' }),
          sign('sha256', data, createPrivateKey(key))
        )
      ).toBe(true);
    }
    expect(points.size).toBe(signing.length);
  });

  it('makes new keys on each run, in files that their owner alone reads', () => {
    const { keysFile, seedFile } = makeKeys();
    const before = readFileSync(keysFile, 'utf8');

    makeKeys();

    expect(readFileSync(keysFile, 'utf8')).not.toBe(before);
    for (const file of [keysFile, seedFile])
      expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it('takes no manifest whose clients have keys already', () => {
    const { seedFile } = makeKeys();

    expect(() => makeKeys(seedFile)).toThrow(/has keys already/);
  });

  it('ships a manifest without a key in it', () => {
    for (const client of clientsOf(MANIFEST)) {
      expect(client).not.toHaveProperty('jwks');
      expect(client).not.toHaveProperty('jwks_uri');
    }
  });
});
