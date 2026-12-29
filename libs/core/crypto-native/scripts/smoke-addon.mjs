#!/usr/bin/env node
/**
 * Prove a built binding loads and signs on its own platform (#1196), checked
 * against OpenSSL rather than against itself.
 *
 * The crypto-native workflow runs this after every build of its matrix, on the
 * platform the binding is for (the Linux bindings inside `node:26-trixie-slim`,
 * the auth-server image's base):
 *
 * 1. the binding must match its `.sha256` sidecar, as the loader requires;
 * 2. it must load into this Node.js (its C library, its architecture);
 * 3. for each parameter set, ML-DSA-44 (#1241), ML-DSA-65 and ML-DSA-87
 *    (#1198), the public key it derives from a fixed seed must equal the one
 *    OpenSSL derives from the same seed (Node.js 26 links OpenSSL 3.5, which
 *    has all three), and OpenSSL
 *    must accept its signature while the binding refuses a tampered message.
 *
 * Usage: node scripts/smoke-addon.mjs <path of the .node file>
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  verify,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { basename, resolve } from 'node:path';

const PREFIX = '[crypto-native]';

/**
 * The parameter sets the binding signs, with their FIPS 204 sizes and the
 * PKCS#8 prefix of a private key given as its 32-byte seed alone (RFC 9881,
 * the `seed` CHOICE), under the set's OID 2.16.840.1.101.3.4.3.17, .18 or .19.
 */
const PARAMETER_SETS = [
  {
    name: 'ML-DSA-44',
    publicKeyFromSeed: 'mldsa44PublicKeyFromSeed',
    sign: 'mldsa44Sign',
    verify: 'mldsa44Verify',
    publicKeyBytes: 1312,
    signatureBytes: 2420,
    seedPkcs8Prefix: Buffer.from(
      '3034020100300b060960864801650304031104228020',
      'hex'
    ),
  },
  {
    name: 'ML-DSA-65',
    publicKeyFromSeed: 'mldsa65PublicKeyFromSeed',
    sign: 'mldsa65Sign',
    verify: 'mldsa65Verify',
    publicKeyBytes: 1952,
    signatureBytes: 3309,
    seedPkcs8Prefix: Buffer.from(
      '3034020100300b060960864801650304031204228020',
      'hex'
    ),
  },
  {
    name: 'ML-DSA-87',
    publicKeyFromSeed: 'mldsa87PublicKeyFromSeed',
    sign: 'mldsa87Sign',
    verify: 'mldsa87Verify',
    publicKeyBytes: 2592,
    signatureBytes: 4627,
    seedPkcs8Prefix: Buffer.from(
      '3034020100300b060960864801650304031304228020',
      'hex'
    ),
  },
];

function fail(message) {
  console.error(`${PREFIX} ${message}`);
  process.exit(1);
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const argument = process.argv[2];
if (argument === undefined)
  fail('usage: node scripts/smoke-addon.mjs <path of the .node file>');
const file = resolve(argument);

const digest = sha256(readFileSync(file));
const declared = readFileSync(`${file}.sha256`, 'utf8')
  .trim()
  .split(/\s+/, 1)[0]
  ?.toLowerCase();
if (declared !== digest) {
  fail(
    `${basename(file)} hashes to ${digest}, its sidecar declares ${declared}`
  );
}

const addon = createRequire(import.meta.url)(file);

const seed = new Uint8Array(32).fill(0x51);
const message = Buffer.from('qauth crypto-native smoke test');

for (const set of PARAMETER_SETS) {
  for (const fn of [set.publicKeyFromSeed, set.sign, set.verify]) {
    if (typeof addon[fn] !== 'function')
      fail(`the binding has no ${fn} (${set.name})`);
  }
  const publicKey = Buffer.from(addon[set.publicKeyFromSeed](seed));
  if (publicKey.length !== set.publicKeyBytes) {
    fail(
      `${set.name} public key is ${publicKey.length} bytes, not ${set.publicKeyBytes}`
    );
  }
  const signature = Buffer.from(addon[set.sign](seed, message));
  if (signature.length !== set.signatureBytes) {
    fail(
      `${set.name} signature is ${signature.length} bytes, not ${set.signatureBytes}`
    );
  }
  if (addon[set.verify](publicKey, message, signature) !== true) {
    fail(`the binding refuses its own ${set.name} signature`);
  }
  if (
    addon[set.verify](publicKey, Buffer.from('tampered'), signature) !== false
  ) {
    fail(`the binding accepts an ${set.name} signature over another message`);
  }

  const opensslPrivate = createPrivateKey({
    key: Buffer.concat([set.seedPkcs8Prefix, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const opensslPublic = createPublicKey(opensslPrivate);
  // The raw key is the SubjectPublicKeyInfo's last bytes, after its fixed header.
  const opensslRaw = opensslPublic
    .export({ format: 'der', type: 'spki' })
    .subarray(-set.publicKeyBytes);
  if (!opensslRaw.equals(publicKey)) {
    fail(
      `the binding and OpenSSL derive different ${set.name} public keys from the same seed`
    );
  }
  if (!verify(null, message, opensslPublic, signature)) {
    fail(`OpenSSL refuses the binding's ${set.name} signature`);
  }
}

console.log(
  `${PREFIX} ${basename(file)} (sha256 ${digest}) loads on ${process.platform}-${process.arch}, ` +
    'derives the public keys OpenSSL derives, and signs what OpenSSL verifies (ML-DSA-65, ML-DSA-87)'
);
