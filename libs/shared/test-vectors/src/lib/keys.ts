import { readFileSync } from 'node:fs';
import { join, sep } from 'node:path';

import { THROWAWAY_KID_PREFIX } from './format';
import { findRepositoryRoot, listVectorFiles, VECTORS_DIR } from './validate';

/**
 * The key scan (#597): no vector file holds a key that could be anyone's real
 * key. It looks at every value of a file, at JSON text held in a string, and
 * inside every compact JWS it finds in a string, alone or within longer text
 * such as a form body (a header or a payload can carry a key), for these kinds
 * of key material:
 *
 * - a JWK (an object with a string `kty`, or without one but holding a public
 *   key member such as `x` or `n` beside a private one) must say it is a
 *   throwaway test key:
 *   a `kid` starting with `throwaway-test-`, or, for a symmetric key without
 *   a `kid`, a `k` that decodes to text saying so. The one other JWK allowed
 *   is a published example key, public members only, listed below with its
 *   source.
 * - a private or symmetric member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`,
 *   `k`, `priv`) appears only in such a throwaway key.
 * - a `whsec_` webhook secret decodes to text saying it is a throwaway test
 *   secret, or is the published example listed below.
 * - a PEM block (`-----BEGIN`) appears nowhere, and neither does a private key
 *   in bare base64 DER (PKCS#8, PKCS#1 or SEC1): a vector carries keys as JWKs,
 *   whose labels this scan can read.
 *
 * A key in an encoding the scan does not know, such as hex, gets past it;
 * review reads every key a pull request adds.
 *
 * Every throwaway key is generated for its file from a fixed seed or text
 * that says what it is, so its private half is public by construction; a
 * real key cannot pass as one without being relabelled, which review sees.
 */

/** One key the scan refuses. */
export interface KeyFinding {
  /** The file, from the repository root. */
  readonly file: string;
  /** Where in the file; a value inside a compact JWS adds `<header>` or `<payload>`. */
  readonly path: string;
  readonly message: string;
}

/** Published example keys, which belong to their specification and nobody's deployment. */
export const PUBLISHED_EXAMPLE_KEYS: readonly {
  readonly source: string;
  readonly jwk: Readonly<Record<string, string>>;
}[] = [
  {
    source: 'RFC 9449 §4.1 Figure 2, the example DPoP proof key',
    jwk: {
      kty: 'EC',
      crv: 'P-256',
      x: 'l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs',
      y: '9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA',
    },
  },
];

/** Published example secrets. */
export const PUBLISHED_EXAMPLE_SECRETS: readonly {
  readonly source: string;
  readonly value: string;
}[] = [
  {
    source: 'the Standard Webhooks reference libraries, their example secret',
    value: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
  },
];

/** Members that hold private or symmetric key material, in any key type. */
const SECRET_MEMBERS = [
  'd',
  'p',
  'q',
  'dp',
  'dq',
  'qi',
  'oth',
  'k',
  'priv',
] as const;

/** Public key members: beside a private member, they mark an object as a key without a `kty`. */
const PUBLIC_KEY_MEMBERS = ['crv', 'x', 'y', 'n', 'e', 'pub'] as const;

/** What a throwaway secret's decoded text says. */
const THROWAWAY_TEXT = /throwaway test/i;

/**
 * What separates the runs of base64url and dots in a string: a compact JWS or
 * JWE is one such run, alone or inside longer text such as a form body.
 */
const NOT_COMPACT_JOSE = /[^A-Za-z0-9_.-]+/;

/** Text that could be base64 or base64url DER. */
const BASE64_TEXT = /^[A-Za-z0-9+/_-]{40,}={0,2}$/;

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A base64url segment's JSON object, or undefined when it holds none. */
function decodeSegment(segment: string): Json | undefined {
  try {
    const value: unknown = JSON.parse(
      Buffer.from(segment, 'base64url').toString('utf8')
    );
    return isObject(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

function decodesToThrowawayText(
  value: unknown,
  encoding: 'base64' | 'base64url'
): boolean {
  return (
    typeof value === 'string' &&
    THROWAWAY_TEXT.test(Buffer.from(value, encoding).toString('latin1'))
  );
}

/**
 * Whether a string is a private key in base64 DER: a SEQUENCE spanning the
 * whole value whose first member is the version INTEGER 0 or 1, as PKCS#8
 * (RFC 5958), PKCS#1 (RFC 8017) and SEC1 (RFC 5915) private keys begin. A
 * public key (SPKI) begins with a SEQUENCE instead.
 */
function isDerPrivateKey(value: string): boolean {
  const compact = value.replace(/\s+/g, '');
  if (!BASE64_TEXT.test(compact)) return false;
  // Node's base64 decoder reads the base64url alphabet too.
  const bytes = Buffer.from(compact, 'base64');
  if (bytes.length < 8 || bytes[0] !== 0x30) return false;
  let offset = 2;
  let length = bytes.readUInt8(1);
  if (length & 0x80) {
    const lengthBytes = length & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 3) return false;
    length = 0;
    for (let i = 0; i < lengthBytes; i += 1)
      length = length * 256 + bytes.readUInt8(2 + i);
    offset = 2 + lengthBytes;
  }
  if (offset + length !== bytes.length) return false;
  return (
    bytes[offset] === 0x02 &&
    bytes[offset + 1] === 0x01 &&
    (bytes[offset + 2] === 0x00 || bytes[offset + 2] === 0x01)
  );
}

/** An object that is key material: a JWK, or a key object without a `kty`. */
function isKeyObject(value: Json): boolean {
  if (typeof value['kty'] === 'string') return true;
  return (
    PUBLIC_KEY_MEMBERS.some((member) => member in value) &&
    SECRET_MEMBERS.some((member) => typeof value[member] === 'string')
  );
}

function isPublishedExample(jwk: Json): boolean {
  return PUBLISHED_EXAMPLE_KEYS.some(({ jwk: example }) => {
    const members = Object.keys(jwk).filter(
      (key) => key !== 'alg' && key !== 'use'
    );
    return (
      members.length === Object.keys(example).length &&
      members.every((key) => jwk[key] === example[key])
    );
  });
}

function checkJwk(
  jwk: Json,
  path: string,
  report: (path: string, message: string) => void
): void {
  const kid = jwk['kid'];
  const labelled =
    (typeof kid === 'string' && kid.startsWith(THROWAWAY_KID_PREFIX)) ||
    (kid === undefined &&
      jwk['kty'] === 'oct' &&
      decodesToThrowawayText(jwk['k'], 'base64url'));
  if (labelled) return;
  const secrets = SECRET_MEMBERS.filter((member) => member in jwk);
  if (secrets.length > 0) {
    report(
      path,
      `a JWK with private or symmetric members (${secrets.join(', ')}) must be a throwaway test key: a kid starting with "${THROWAWAY_KID_PREFIX}", or a symmetric key whose k says "throwaway test"`
    );
    return;
  }
  if (!isPublishedExample(jwk)) {
    report(
      path,
      `a JWK must be a throwaway test key (a kid starting with "${THROWAWAY_KID_PREFIX}") or a published example key listed in keys.ts`
    );
  }
}

function scanValue(
  value: unknown,
  path: string,
  report: (path: string, message: string) => void
): void {
  if (Array.isArray(value)) {
    value.forEach((item, index) =>
      scanValue(item, `${path}[${index}]`, report)
    );
    return;
  }
  if (isObject(value)) {
    if (isKeyObject(value)) checkJwk(value, path, report);
    for (const [key, child] of Object.entries(value)) {
      scanValue(child, path === '' ? key : `${path}.${key}`, report);
    }
    return;
  }
  if (typeof value !== 'string') return;
  if (value.includes('-----BEGIN')) {
    report(
      path,
      'a PEM block: a vector carries keys as JWKs marked as throwaway test keys'
    );
  }
  if (isDerPrivateKey(value)) {
    report(
      path,
      'a private key in base64 DER (PKCS#8, PKCS#1 or SEC1): a vector carries keys as JWKs marked as throwaway test keys'
    );
  }
  if (value.startsWith('whsec_')) {
    const published = PUBLISHED_EXAMPLE_SECRETS.some(
      (example) => example.value === value
    );
    if (
      !published &&
      !decodesToThrowawayText(value.slice('whsec_'.length), 'base64')
    ) {
      report(
        path,
        'a webhook secret must decode to text saying it is a throwaway test secret, or be a published example listed in keys.ts'
      );
    }
  }
  const trimmed = value.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      parsed = undefined;
    }
    if (typeof parsed === 'object' && parsed !== null) {
      scanValue(parsed, `${path}<json>`, report);
      return;
    }
  }
  for (const run of value.split(NOT_COMPACT_JOSE)) {
    const parts = run.split('.');
    const [header, payload] = parts;
    if (header === undefined || payload === undefined || parts.length < 3)
      continue;
    const decodedHeader = decodeSegment(header);
    if (decodedHeader === undefined) continue;
    scanValue(decodedHeader, `${path}<header>`, report);
    const decodedPayload = decodeSegment(payload);
    if (decodedPayload !== undefined)
      scanValue(decodedPayload, `${path}<payload>`, report);
  }
}

/** Every key the scan refuses in one parsed vector file. */
export function scanVectorKeys(
  value: unknown,
  file = 'vector file'
): KeyFinding[] {
  const findings: KeyFinding[] = [];
  scanValue(value, '', (path, message) =>
    findings.push({ file, path, message })
  );
  return findings;
}

/** Scan every vector file in the tree. */
export function scanVectorTreeKeys(
  root: string = findRepositoryRoot()
): KeyFinding[] {
  return listVectorFiles(root).flatMap((relativePath) => {
    const file = `${VECTORS_DIR}/${relativePath.split(sep).join('/')}`;
    let value: unknown;
    try {
      value = JSON.parse(readFileSync(join(root, file), 'utf8'));
    } catch {
      // Not JSON: the validator reports it.
      return [];
    }
    return scanVectorKeys(value, file);
  });
}
