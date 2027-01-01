#!/usr/bin/env node
/**
 * A key for each client of a seed manifest that signs its assertions
 * (`private_key_jwt`), made new on every run (#1728).
 *
 * `server.sh` runs it before it seeds the server with the Authority Tree on.
 * The manifest in the repository names no key. This writes two files of it:
 *
 *   - the manifest with the public half in each such client's `jwks`, for the
 *     operator seed command;
 *   - the private halves, `{ "<client_id>": <private JWK> }`, for the suite
 *     that acts as those clients.
 *
 * Both files are readable by their owner alone.
 *
 * Zero runtime dependencies — Node's standard library only.
 *
 * Usage:
 *   node scripts/authority-tree-server/keys.mjs <manifest> <seed file> <keys file>
 */

import { generateKeyPairSync } from 'node:crypto';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { argv, exit, stderr } from 'node:process';
import { pathToFileURL } from 'node:url';

/** A P-256 key pair for ES256, as JWKs named `kid`. */
function newKey(kid) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  const named = { kid, alg: 'ES256', use: 'sig' };
  return {
    privateJwk: { ...privateKey.export({ format: 'jwk' }), ...named },
    publicJwk: { ...publicKey.export({ format: 'jwk' }), ...named },
  };
}

/**
 * The manifest with a new public key in each client that signs, and the private
 * keys by `client_id`.
 *
 * @throws when a client has keys of its own, or none signs
 */
export function withKeys(manifest) {
  const keys = {};
  const clients = manifest.clients.map((client) => {
    if (client.token_endpoint_auth_method !== 'private_key_jwt') return client;
    if (client.jwks !== undefined || client.jwks_uri !== undefined)
      throw new Error(`${client.client_id} has keys already`);
    const { privateJwk, publicJwk } = newKey(`${client.client_id}-key`);
    keys[client.client_id] = privateJwk;
    return { ...client, jwks: { keys: [publicJwk] } };
  });
  if (Object.keys(keys).length === 0)
    throw new Error('no client of the manifest signs (private_key_jwt)');
  return { manifest: { ...manifest, clients }, keys };
}

/** Write a new file that its owner alone can read, in place of an older one. */
function writePrivate(path, value) {
  rmSync(path, { force: true });
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, {
    mode: 0o600,
    flag: 'wx',
  });
}

if (import.meta.url === pathToFileURL(argv[1] ?? '').href) {
  const [source, seedFile, keysFile] = argv.slice(2);
  if (
    source === undefined ||
    seedFile === undefined ||
    keysFile === undefined
  ) {
    stderr.write('Usage: keys.mjs <manifest> <seed file> <keys file>\n');
    exit(2);
  }
  const { manifest, keys } = withKeys(JSON.parse(readFileSync(source, 'utf8')));
  writePrivate(seedFile, manifest);
  writePrivate(keysFile, keys);
}
