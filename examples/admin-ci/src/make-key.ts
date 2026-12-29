/**
 * Make the service account's key pair: `tsx admin-ci/src/make-key.ts <name>`
 * writes `<name>.jwk`, the private key, readable by this user alone, and
 * `<name>.jwks.json`, the public JWK Set to give QAuth. Neither file may
 * exist yet.
 */
import { writeFile } from 'node:fs/promises';

import { makeKeyPair } from './key-pair.js';

const name = process.argv[2];
if (name === undefined || name === '') {
  console.error('usage: make-key <name>');
  process.exitCode = 2;
} else {
  const { privateJwk, publicJwks } = await makeKeyPair();
  await writeFile(`${name}.jwk`, `${JSON.stringify(privateJwk)}\n`, {
    mode: 0o600,
    flag: 'wx',
  });
  await writeFile(
    `${name}.jwks.json`,
    `${JSON.stringify(publicJwks, null, 2)}\n`,
    { flag: 'wx' }
  );
  console.log(
    `wrote ${name}.jwk (private, keep it with the job) and ${name}.jwks.json (public)`
  );
}
