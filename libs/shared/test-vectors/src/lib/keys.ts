import { readFileSync } from 'node:fs';
import { join, sep } from 'node:path';

import { THROWAWAY_KID_PREFIX } from './format';
import { findRepositoryRoot, listVectorFiles, VECTORS_DIR } from './validate';

/**
 * The key scan (#597): no vector file holds a key that could be anyone's real
 * key. It looks at every value of a file, and inside every compact JWS it
 * finds (a header or a payload can carry a key), for four kinds of key
 * material:
 *
 * - a JWK (an object with a string `kty`) must say it is a throwaway test key:
 *   a `kid` starting with `throwaway-test-`, or, for a symmetric key without
 *   a `kid`, a `k` that decodes to text saying so. The one other JWK allowed
 *   is a published example key, public members only, listed below with its
 *   source.
 * - a private or symmetric member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`,
 *   `k`, `priv`) appears only in such a throwaway key.
 * - a `whsec_` webhook secret decodes to text saying it is a throwaway test
 *   secret, or is the published example listed below.
 * - a PEM block (`-----BEGIN`) appears nowhere: a vector carries keys as
 *   JWKs, whose labels this scan can read.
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
const SECRET_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'] as const;

/** What a throwaway secret's decoded text says. */
const THROWAWAY_TEXT = /throwaway test/i;

const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/;

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A base64url segment's JSON object, or undefined when it holds none. */
function decodeSegment(segment: string): Json | undefined {
  try {
    const value: unknown = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return isObject(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

function decodesToThrowawayText(value: unknown, encoding: 'base64' | 'base64url'): boolean {
  return (
    typeof value === 'string' &&
    THROWAWAY_TEXT.test(Buffer.from(value, encoding).toString('latin1'))
  );
}

function isPublishedExample(jwk: Json): boolean {
  return PUBLISHED_EXAMPLE_KEYS.some(({ jwk: example }) => {
    const members = Object.keys(jwk).filter((key) => key !== 'alg' && key !== 'use');
    return (
      members.length === Object.keys(example).length &&
      members.every((key) => jwk[key] === example[key])
    );
  });
}

function checkJwk(jwk: Json, path: string, report: (path: string, message: string) => void): void {
  const kid = jwk['kid'];
  const labelled =
    (typeof kid === 'string' && kid.startsWith(THROWAWAY_KID_PREFIX)) ||
    (kid === undefined && jwk['kty'] === 'oct' && decodesToThrowawayText(jwk['k'], 'base64url'));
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
    value.forEach((item, index) => scanValue(item, `${path}[${index}]`, report));
    return;
  }
  if (isObject(value)) {
    if (typeof value['kty'] === 'string') checkJwk(value, path, report);
    for (const [key, child] of Object.entries(value)) {
      scanValue(child, path === '' ? key : `${path}.${key}`, report);
    }
    return;
  }
  if (typeof value !== 'string') return;
  if (value.includes('-----BEGIN')) {
    report(path, 'a PEM block: a vector carries keys as JWKs marked as throwaway test keys');
  }
  if (value.startsWith('whsec_')) {
    const published = PUBLISHED_EXAMPLE_SECRETS.some((example) => example.value === value);
    if (!published && !decodesToThrowawayText(value.slice('whsec_'.length), 'base64')) {
      report(
        path,
        'a webhook secret must decode to text saying it is a throwaway test secret, or be a published example listed in keys.ts'
      );
    }
  }
  if (COMPACT_JWS.test(value)) {
    const [header, payload] = value.split('.');
    const decodedHeader = decodeSegment(header);
    if (decodedHeader === undefined) return;
    scanValue(decodedHeader, `${path}<header>`, report);
    const decodedPayload = decodeSegment(payload);
    if (decodedPayload !== undefined) scanValue(decodedPayload, `${path}<payload>`, report);
  }
}

/** Every key the scan refuses in one parsed vector file. */
export function scanVectorKeys(value: unknown, file = 'vector file'): KeyFinding[] {
  const findings: KeyFinding[] = [];
  scanValue(value, '', (path, message) => findings.push({ file, path, message }));
  return findings;
}

/** Scan every vector file in the tree. */
export function scanVectorTreeKeys(root: string = findRepositoryRoot()): KeyFinding[] {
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
