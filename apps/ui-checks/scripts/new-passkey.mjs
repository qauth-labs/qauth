#!/usr/bin/env node
/**
 * Writes a passkey of no account to a JSON file, for the setup of a binding (#568):
 *
 *   new-passkey.mjs <file>
 *
 * delurio's replay gives a walk's browser a virtual authenticator with the first passkey a binding
 * puts in it (`WebAuthn.addCredential`), and only then can the walk create one on a page. The passkey
 * itself is never asked for, so each walk has a new one and no key is kept in the repository.
 */
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const [file] = process.argv.slice(2);
if (file === undefined) {
  console.error('new-passkey: name the file to write');
  process.exit(1);
}

const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
mkdirSync(dirname(file), { recursive: true });
writeFileSync(
  file,
  JSON.stringify({
    credentialId: randomBytes(16).toString('base64url'),
    privateKey: privateKey
      .export({ format: 'der', type: 'pkcs8' })
      .toString('base64url'),
    userHandle: randomBytes(32).toString('base64url'),
  }),
  { mode: 0o600 }
);
