import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The parallel hybrid carrier's names, the same in the code and in the records
 * that define them (#1199, ADR-018 §3 and §5, ADR-005).
 *
 * The carrier puts private names on the wire: three protected-header members,
 * the members that deliver the detached signature (introspection's, and a
 * body's beside its token, #1233) and the discovery members.
 * They become part of the 1.0 promise, and an Internet-Draft fixes them. The
 * code holds them in `hybrid-constants.ts`; ADR-005 and the verifier guide
 * tell implementers what they are. This check fails when:
 *
 * - ADR-005 or the verifier guide misses one of the code's names, or the
 *   code's versioned identifier;
 * - either names a carrier identifier (`urn:qauth:jws:parallel-hybrid:…`)
 *   that is not the code's;
 * - either names, in inline code, a `pqc` member the code does not define,
 *   unless it is listed below as decided but not built, or as an operational
 *   name with the file that defines it;
 * - a token of the shared vectors that the rules accept carries another
 *   version than the code's.
 *
 * The Internet-Draft's source lives outside this repository. Its test-vector
 * appendix is made from the vector file read here; its prose and its IANA
 * lists are kept in step with these names by hand.
 *
 * The constants are read from the source as text, as the runbook check reads
 * the files it names: the docs checks depend on no library that does not
 * render a page, so a change to this list needs no lockfile change.
 */

const CONSTANTS_PATH = 'libs/core/crypto/src/lib/hybrid-constants.ts';
const ADR_005_PATH = 'docs/adr/005-pqc-hybrid-signing.md';
const GUIDE_PATH = 'apps/docs-site/src/content/docs/operate/pqc-verifier-guide.md';
const VECTORS_PATH = 'test-vectors/pqc/parallel-hybrid-jws.json';

/** The constants of `hybrid-constants.ts` that name the carrier on the wire. */
const WIRE_NAME_CONSTANTS = [
  'PQC_HEADER_VERSION_MEMBER',
  'PQC_HEADER_ALG_MEMBER',
  'PQC_HEADER_KID_MEMBER',
  'PQC_SIGNATURE_MEMBER',
  'PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER',
  'PQC_VERSIONS_METADATA_MEMBER',
] as const;

/**
 * The token members whose detached signature a body carries beside them
 * (ADR-022 §3, #1233). The code names each signature member with
 * `pqcSignatureMemberOf`: the token's member followed by
 * `PQC_SIGNATURE_MEMBER_SUFFIX`. A token member joins this list when the
 * server puts its signature on the wire, and its signature member leaves
 * {@link DECIDED_NOT_BUILT}.
 */
const BODY_TOKEN_MEMBERS = ['access_token'] as const;

/**
 * Names a record decides that the server does not put on the wire yet, each
 * with the record that decides it. Built, a name moves to `hybrid-constants.ts`
 * (or, for a body's signature member, its token member to
 * {@link BODY_TOKEN_MEMBERS}) and leaves this list.
 */
const DECIDED_NOT_BUILT: Readonly<Record<string, string>> = {
  id_token_pqc_signature: 'docs/adr/022-pqc-signature-delivery.md',
  logout_token_pqc_signature: 'docs/adr/022-pqc-signature-delivery.md',
};

/**
 * Names in inline code that contain `pqc_` but are not carrier members: a
 * reason, a log event. Each with the file that defines it.
 */
const OPERATIONAL_NAMES: Readonly<Record<string, string>> = {
  pqc_signature_unavailable: 'apps/auth-server/src/app/routes/oauth/introspect.ts',
};

const read = (path: string) => readFileSync(join(REPO_ROOT, path), 'utf8');

/** The string value of `export const <name> = '<value>' as const;` in `source`. */
function constantValue(source: string, name: string): string {
  const match = new RegExp(`export const ${name} = '([^']+)' as const;`).exec(source);
  if (match?.[1] === undefined) {
    throw new Error(`${CONSTANTS_PATH} defines no string constant ${name}`);
  }
  return match[1];
}

const constants = read(CONSTANTS_PATH);
const IDENTIFIER = constantValue(constants, 'PQC_PARALLEL_HYBRID_ID');
const SIGNATURE_MEMBER_SUFFIX = constantValue(constants, 'PQC_SIGNATURE_MEMBER_SUFFIX');
const WIRE_NAMES = [
  ...WIRE_NAME_CONSTANTS.map((name) => constantValue(constants, name)),
  ...BODY_TOKEN_MEMBERS.map((member) => `${member}${SIGNATURE_MEMBER_SUFFIX}`),
];

const DOCUMENTS = [ADR_005_PATH, GUIDE_PATH] as const;

/** Every name in inline code that contains `pqc_`, lower-case snake_case. */
function inlinePqcNames(text: string): Set<string> {
  return new Set([...text.matchAll(/`([a-z0-9_]*pqc_[a-z0-9_]+)`/g)].map((m) => m[1] ?? ''));
}

/** Every carrier identifier the text names. */
function carrierIdentifiers(text: string): Set<string> {
  return new Set(text.match(/urn:qauth:jws:parallel-hybrid:[A-Za-z0-9.-]*[A-Za-z0-9]/g) ?? []);
}

describe('the parallel hybrid carrier names (#1199)', () => {
  it('reads the identifier and the wire names from the code', () => {
    expect(IDENTIFIER).toMatch(/^urn:qauth:jws:parallel-hybrid:v1-rc\.\d+$/);
    expect(WIRE_NAMES).toEqual([
      'pqc_ver',
      'pqc_alg',
      'pqc_kid',
      'pqc_signature',
      'pqc_signature_endpoint',
      'pqc_ver_values_supported',
      'access_token_pqc_signature',
    ]);
  });

  describe.each(DOCUMENTS)('%s', (path) => {
    const text = read(path);

    it("names the code's identifier, and no other carrier identifier", () => {
      expect([...carrierIdentifiers(text)]).toEqual([IDENTIFIER]);
    });

    it.each(WIRE_NAMES)('names `%s` in inline code', (name) => {
      expect(inlinePqcNames(text).has(name), `${path} does not name \`${name}\``).toBe(true);
    });

    it('names no pqc member the code does not define, unless a record decides it', () => {
      const unknown = [...inlinePqcNames(text)].filter(
        (name) =>
          !WIRE_NAMES.includes(name) &&
          DECIDED_NOT_BUILT[name] === undefined &&
          OPERATIONAL_NAMES[name] === undefined
      );
      expect(unknown, `${path} names pqc members the code does not define`).toEqual([]);
    });
  });

  it.each(Object.entries(DECIDED_NOT_BUILT))('`%s` is decided in %s', (name, record) => {
    expect(read(record)).toContain(`\`${name}\``);
  });

  it.each(Object.entries(OPERATIONAL_NAMES))('`%s` is defined in %s', (name, file) => {
    expect(read(file)).toContain(name);
  });

  it("gives every vector token the rules accept the code's identifier, or no PQC member", () => {
    const vectors = JSON.parse(read(VECTORS_PATH)) as {
      description: string;
      cases: { id: string; input: { token: string }; expected: { valid: boolean } }[];
    };
    expect(vectors.description).toContain(IDENTIFIER);
    const accepted = vectors.cases.filter((c) => c.expected.valid);
    expect(accepted.length).toBeGreaterThan(0);
    for (const { id, input } of accepted) {
      const header = JSON.parse(
        Buffer.from(input.token.split('.')[0] ?? '', 'base64url').toString('utf8')
      ) as Record<string, unknown>;
      const hybrid = WIRE_NAMES.slice(0, 3).some((member) => header[member] !== undefined);
      if (hybrid) expect(header['pqc_ver'], id).toBe(IDENTIFIER);
    }
  });
});
