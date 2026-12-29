import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The parallel hybrid carrier's names, the same in the code and in the records
 * that define them (#1199, ADR-018 §3 and §5, ADR-005).
 *
 * The carrier puts private names on the wire: five protected-header members
 * (`pqc_hbs_alg` and `pqc_hbs_kid` since #1247), the members that deliver the
 * detached signature (introspection's, and a body's beside its token, #1233)
 * and the discovery members.
 * They become part of the 1.0 promise, and an Internet-Draft fixes them. The
 * code holds them in `hybrid-constants.ts`; ADR-005 defines the carrier up to
 * `v1-rc.0`, ADR-022 its hash-based signature and `v1-rc.1`, and the verifier
 * guide tells implementers all of it. This check fails when:
 *
 * - ADR-005 misses one of the code's `v1-rc.0` names or that identifier, or
 *   the verifier guide misses one of the code's names or identifiers;
 * - either names a carrier identifier (`urn:qauth:jws:parallel-hybrid:…`)
 *   other than the ones it must;
 * - ADR-022 does not name `v1-rc.1` and the hash-based members;
 * - either names, in inline code, a `pqc` member the code does not define,
 *   unless it is listed below as decided but not built, or as an operational
 *   name with the file that defines it;
 * - a token of the shared vectors that the rules accept carries a version the
 *   code does not define, or a hash-based member under another version than
 *   `v1-rc.1`.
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
const GUIDE_PATH =
  'apps/docs-site/src/content/docs/operate/pqc-verifier-guide.md';
const ADR_022_PATH = 'docs/adr/022-pqc-signature-delivery.md';
const VECTORS_PATH = 'test-vectors/pqc/parallel-hybrid-jws.json';

/** The constants of `hybrid-constants.ts` that name the carrier of `v1-rc.0` on the wire. */
const WIRE_NAME_CONSTANTS = [
  'PQC_HEADER_VERSION_MEMBER',
  'PQC_HEADER_ALG_MEMBER',
  'PQC_HEADER_KID_MEMBER',
  'PQC_SIGNATURE_MEMBER',
  'PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER',
  'PQC_VERSIONS_METADATA_MEMBER',
] as const;

/** The constants of the header members of the hash-based signature, `v1-rc.1` (#1247, ADR-022). */
const HBS_WIRE_NAME_CONSTANTS = [
  'PQC_HBS_HEADER_ALG_MEMBER',
  'PQC_HBS_HEADER_KID_MEMBER',
] as const;

/**
 * The constants of the hash-based signature's own members, which introspection
 * and the reference endpoint answer (#1248) and which the guide names since
 * the guard reads them (#1249). Not header members.
 */
const HBS_SIGNATURE_NAME_CONSTANTS = ['PQC_HBS_SIGNATURE_MEMBER'] as const;

/**
 * The token members whose detached signature a body carries beside them
 * (ADR-022 §3, #1233). The code names each signature member with
 * `pqcSignatureMemberOf`: the token's member followed by
 * `PQC_SIGNATURE_MEMBER_SUFFIX`. A token member joins this list when the
 * server puts its signature on the wire, and its signature member leaves
 * {@link DECIDED_NOT_BUILT}.
 */
const BODY_TOKEN_MEMBERS = [
  'access_token',
  'id_token',
  'logout_token',
] as const;

/**
 * The token members whose hash-based signature a body carries beside them
 * (ADR-022, the 2026-12-05 amendment): only a body whose receiver verifies
 * the token, so no `access_token` (#1235). The code names each with
 * `pqcHbsSignatureMemberOf`: the token's member followed by
 * `PQC_HBS_SIGNATURE_MEMBER_SUFFIX`.
 */
const HBS_BODY_TOKEN_MEMBERS = ['id_token', 'logout_token'] as const;

/**
 * Names a record decides that the server does not put on the wire yet, each
 * with the record that decides it. Built, a name moves to `hybrid-constants.ts`
 * (or, for a body's signature member, its token member to
 * {@link BODY_TOKEN_MEMBERS}) and leaves this list.
 */
const DECIDED_NOT_BUILT: Readonly<Record<string, string>> = {};

/**
 * Names in inline code that contain `pqc_` but are not carrier members: a
 * reason, a log event, a member of a published key (#1195). Each with the
 * file that defines it.
 */
const OPERATIONAL_NAMES: Readonly<Record<string, string>> = {
  pqc_signature_unavailable:
    'apps/auth-server/src/app/routes/oauth/introspect.ts',
  pqc_algs: 'libs/core/crypto/src/lib/issuer-pqc.ts',
};

const read = (path: string) => readFileSync(join(REPO_ROOT, path), 'utf8');

/** The string value of `export const <name> = '<value>' as const;` in `source`. */
function constantValue(source: string, name: string): string {
  const match = new RegExp(
    `export const ${name} =\\s+'([^']+)' as const;`
  ).exec(source);
  if (match?.[1] === undefined) {
    throw new Error(`${CONSTANTS_PATH} defines no string constant ${name}`);
  }
  return match[1];
}

const constants = read(CONSTANTS_PATH);
const IDENTIFIER_RC_0 = constantValue(
  constants,
  'PQC_PARALLEL_HYBRID_ID_V1_RC_0'
);
const IDENTIFIER = constantValue(constants, 'PQC_PARALLEL_HYBRID_ID');
const IDENTIFIERS = [IDENTIFIER_RC_0, IDENTIFIER];
const SIGNATURE_MEMBER_SUFFIX = constantValue(
  constants,
  'PQC_SIGNATURE_MEMBER_SUFFIX'
);
const RC_0_WIRE_NAMES = [
  ...WIRE_NAME_CONSTANTS.map((name) => constantValue(constants, name)),
  ...BODY_TOKEN_MEMBERS.map((member) => `${member}${SIGNATURE_MEMBER_SUFFIX}`),
];
const HBS_WIRE_NAMES = HBS_WIRE_NAME_CONSTANTS.map((name) =>
  constantValue(constants, name)
);
const HBS_SIGNATURE_MEMBER_SUFFIX = constantValue(
  constants,
  'PQC_HBS_SIGNATURE_MEMBER_SUFFIX'
);
const HBS_SIGNATURE_NAMES = [
  ...HBS_SIGNATURE_NAME_CONSTANTS.map((name) => constantValue(constants, name)),
  ...HBS_BODY_TOKEN_MEMBERS.map(
    (member) => `${member}${HBS_SIGNATURE_MEMBER_SUFFIX}`
  ),
];
const WIRE_NAMES = [
  ...RC_0_WIRE_NAMES,
  ...HBS_WIRE_NAMES,
  ...HBS_SIGNATURE_NAMES,
];
/** The protected-header members, whose presence makes a token hybrid. */
const HEADER_MEMBERS = [...RC_0_WIRE_NAMES.slice(0, 3), ...HBS_WIRE_NAMES];

/** Each record, with the identifiers and the names it must give. */
const DOCUMENTS = [
  {
    path: ADR_005_PATH,
    identifiers: [IDENTIFIER_RC_0],
    names: RC_0_WIRE_NAMES,
  },
  { path: GUIDE_PATH, identifiers: IDENTIFIERS, names: WIRE_NAMES },
] as const;

/** Every name in inline code that contains `pqc_`, lower-case snake_case. */
function inlinePqcNames(text: string): Set<string> {
  return new Set(
    [...text.matchAll(/`([a-z0-9_]*pqc_[a-z0-9_]+)`/g)].map((m) => m[1] ?? '')
  );
}

/** Every carrier identifier the text names. */
function carrierIdentifiers(text: string): Set<string> {
  return new Set(
    text.match(/urn:qauth:jws:parallel-hybrid:[A-Za-z0-9.-]*[A-Za-z0-9]/g) ?? []
  );
}

describe('the parallel hybrid carrier names (#1199)', () => {
  it('reads the identifiers and the wire names from the code', () => {
    for (const identifier of IDENTIFIERS) {
      expect(identifier).toMatch(/^urn:qauth:jws:parallel-hybrid:v1-rc\.\d+$/);
    }
    expect(IDENTIFIERS).toEqual([
      'urn:qauth:jws:parallel-hybrid:v1-rc.0',
      'urn:qauth:jws:parallel-hybrid:v1-rc.1',
    ]);
    expect(WIRE_NAMES).toEqual([
      'pqc_ver',
      'pqc_alg',
      'pqc_kid',
      'pqc_signature',
      'pqc_signature_endpoint',
      'pqc_ver_values_supported',
      'access_token_pqc_signature',
      'id_token_pqc_signature',
      'logout_token_pqc_signature',
      'pqc_hbs_alg',
      'pqc_hbs_kid',
      'pqc_hbs_signature',
      'id_token_pqc_hbs_signature',
      'logout_token_pqc_hbs_signature',
    ]);
  });

  it('finds v1-rc.1 and the hash-based members in ADR-022, which decides them (#1247)', () => {
    const text = read(ADR_022_PATH);
    expect(carrierIdentifiers(text).has(IDENTIFIER)).toBe(true);
    for (const name of [...HBS_WIRE_NAMES, ...HBS_SIGNATURE_NAMES]) {
      expect(inlinePqcNames(text).has(name)).toBe(true);
    }
  });

  describe.each(DOCUMENTS)('$path', ({ path, identifiers, names }) => {
    const text = read(path);

    it("names the code's identifiers it must, and no other carrier identifier", () => {
      expect([...carrierIdentifiers(text)].sort()).toEqual(
        [...identifiers].sort()
      );
    });

    it.each(names)('names `%s` in inline code', (name) => {
      expect(
        inlinePqcNames(text).has(name),
        `${path} does not name \`${name}\``
      ).toBe(true);
    });

    it('names no pqc member the code does not define, unless a record decides it', () => {
      const unknown = [...inlinePqcNames(text)].filter(
        (name) =>
          !WIRE_NAMES.includes(name) &&
          DECIDED_NOT_BUILT[name] === undefined &&
          OPERATIONAL_NAMES[name] === undefined
      );
      expect(
        unknown,
        `${path} names pqc members the code does not define`
      ).toEqual([]);
    });
  });

  it('lists only names a record decides', () => {
    for (const [name, record] of Object.entries(DECIDED_NOT_BUILT)) {
      expect(read(record), `${name} is not decided in ${record}`).toContain(
        `\`${name}\``
      );
    }
  });

  it.each(Object.entries(OPERATIONAL_NAMES))(
    '`%s` is defined in %s',
    (name, file) => {
      expect(read(file)).toContain(name);
    }
  );

  it("gives every vector token the rules accept one of the code's identifiers, or no PQC member", () => {
    const vectors = JSON.parse(read(VECTORS_PATH)) as {
      description: string;
      cases: {
        id: string;
        input: { token: string };
        expected: { valid: boolean };
      }[];
    };
    for (const identifier of IDENTIFIERS)
      expect(vectors.description).toContain(identifier);
    const accepted = vectors.cases.filter((c) => c.expected.valid);
    expect(accepted.length).toBeGreaterThan(0);
    for (const { id, input } of accepted) {
      const header = JSON.parse(
        Buffer.from(input.token.split('.')[0] ?? '', 'base64url').toString(
          'utf8'
        )
      ) as Record<string, unknown>;
      const hybrid = HEADER_MEMBERS.some(
        (member) => header[member] !== undefined
      );
      if (hybrid) expect(IDENTIFIERS, id).toContain(header['pqc_ver']);
      // The hash-based members only under v1-rc.1 (ADR-022).
      if (HBS_WIRE_NAMES.some((member) => header[member] !== undefined)) {
        expect(header['pqc_ver'], id).toBe(IDENTIFIER);
      }
    }
    expect(
      accepted.some(
        ({ input }) =>
          input.token.split('.')[0] !== undefined &&
          /pqc_hbs_alg/.test(
            Buffer.from(input.token.split('.')[0] ?? '', 'base64url').toString(
              'utf8'
            )
          )
      )
    ).toBe(true);
  });
});
