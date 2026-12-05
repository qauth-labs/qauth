#!/usr/bin/env node
/**
 * Prove a built binding loads and signs on its own platform (#1196), checked
 * against OpenSSL rather than against itself.
 *
 * The crypto-native workflow runs this after every build of its matrix, on the
 * platform the binding is for (the musl bindings inside `node:26-alpine`):
 *
 * 1. the binding must match its `.sha256` sidecar, as the loader requires;
 * 2. it must load into this Node.js (its C library, its architecture);
 * 3. the public key it derives from a fixed seed must equal the one OpenSSL
 *    derives from the same seed (Node.js 26 links OpenSSL 3.5, which has
 *    ML-DSA-65), and OpenSSL must accept its signature while the binding
 *    refuses a tampered message.
 *
 * Usage: node scripts/smoke-addon.mjs <path of the .node file>
 */
import { createHash, createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { basename, resolve } from 'node:path';

const PREFIX = '[crypto-native]';
const PUBLIC_KEY_BYTES = 1952;
const SIGNATURE_BYTES = 3309;
// PKCS#8 for an ML-DSA-65 private key given as its 32-byte seed alone
// (draft-ietf-lamps-dilithium-certificates, the `seed` CHOICE).
const SEED_PKCS8_PREFIX = Buffer.from('3034020100300b060960864801650304031204228020', 'hex');

function fail(message) {
  console.error(`${PREFIX} ${message}`);
  process.exit(1);
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const argument = process.argv[2];
if (argument === undefined) fail('usage: node scripts/smoke-addon.mjs <path of the .node file>');
const file = resolve(argument);

const digest = sha256(readFileSync(file));
const declared = readFileSync(`${file}.sha256`, 'utf8').trim().split(/\s+/, 1)[0]?.toLowerCase();
if (declared !== digest) {
  fail(`${basename(file)} hashes to ${digest}, its sidecar declares ${declared}`);
}

const addon = createRequire(import.meta.url)(file);

const seed = new Uint8Array(32).fill(0x51);
const message = Buffer.from('qauth crypto-native smoke test');

const publicKey = Buffer.from(addon.mldsa65PublicKeyFromSeed(seed));
if (publicKey.length !== PUBLIC_KEY_BYTES) {
  fail(`public key is ${publicKey.length} bytes, not ${PUBLIC_KEY_BYTES}`);
}
const signature = Buffer.from(addon.mldsa65Sign(seed, message));
if (signature.length !== SIGNATURE_BYTES) {
  fail(`signature is ${signature.length} bytes, not ${SIGNATURE_BYTES}`);
}
if (addon.mldsa65Verify(publicKey, message, signature) !== true) {
  fail('the binding refuses its own signature');
}
if (addon.mldsa65Verify(publicKey, Buffer.from('tampered'), signature) !== false) {
  fail('the binding accepts a signature over another message');
}

const opensslPrivate = createPrivateKey({
  key: Buffer.concat([SEED_PKCS8_PREFIX, seed]),
  format: 'der',
  type: 'pkcs8',
});
const opensslPublic = createPublicKey(opensslPrivate);
// The raw key is the SubjectPublicKeyInfo's last bytes, after its fixed header.
const opensslRaw = opensslPublic
  .export({ format: 'der', type: 'spki' })
  .subarray(-PUBLIC_KEY_BYTES);
if (!opensslRaw.equals(publicKey)) {
  fail('the binding and OpenSSL derive different public keys from the same seed');
}
if (!verify(null, message, opensslPublic, signature)) {
  fail("OpenSSL refuses the binding's signature");
}

console.log(
  `${PREFIX} ${basename(file)} (sha256 ${digest}) loads on ${process.platform}-${process.arch}, ` +
    'derives the public key OpenSSL derives, and signs what OpenSSL verifies'
);
