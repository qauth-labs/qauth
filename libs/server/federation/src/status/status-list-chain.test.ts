import { generateKeyPairSync } from 'node:crypto';

import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import { describe, expect, it } from 'vitest';

import {
  certificateBindsIssuer,
  createStatusListTrustAnchors,
  NO_STATUS_LIST_TRUST_ANCHORS,
  resolveStatusListSigningCertificate,
  type StatusListTrustAnchors,
} from './status-list-chain';
import {
  createTestCertificate,
  generateEd25519TestKeyPair,
} from './test/x509-fixtures';

// Built at module scope, not in `beforeAll`: the `it.each` tables below are
// evaluated while the suite is being collected, which happens before any hook
// has run.
const now = new Date('2026-07-26T12:00:00.000Z');
const valid = {
  notBefore: new Date('2026-07-01T00:00:00.000Z'),
  notAfter: new Date('2026-08-31T00:00:00.000Z'),
};

const root = createTestCertificate({
  subject: 'QAuth Test Root',
  ca: true,
  ...valid,
});
const intermediate = createTestCertificate({
  subject: 'QAuth Test Intermediate',
  ca: true,
  issuer: root,
  ...valid,
});
const leaf = createTestCertificate({
  subject: 'status.issuer.example',
  issuer: intermediate,
  dnsNames: ['status.issuer.example'],
  ...valid,
});
const otherRoot = createTestCertificate({
  subject: 'Unrelated Root',
  ca: true,
  ...valid,
});
const anchors: StatusListTrustAnchors = createStatusListTrustAnchors([
  root.pem,
]);

describe('createStatusListTrustAnchors (#297)', () => {
  it('compiles PEM anchors', () => {
    expect(createStatusListTrustAnchors([root.pem, otherRoot.pem]).size).toBe(
      2
    );
  });

  it('yields the deny-all set for an empty configuration', () => {
    expect(createStatusListTrustAnchors([])).toBe(NO_STATUS_LIST_TRUST_ANCHORS);
    expect(NO_STATUS_LIST_TRUST_ANCHORS.size).toBe(0);
  });

  it.each([
    ['a non-PEM string', ['not a certificate']],
    ['a non-string entry', [42]],
    ['an empty string', ['']],
  ])('throws InvalidConfigurationError for %s', (_label, entries) => {
    expect(() => createStatusListTrustAnchors(entries as string[])).toThrow(
      InvalidConfigurationError
    );
  });

  it('reports the offending anchor on details, never in the message', () => {
    try {
      createStatusListTrustAnchors(['-----BEGIN CERTIFICATE----- nope']);
      expect.unreachable('should have refused');
    } catch (error) {
      expect(error).toBeInstanceOf(InvalidConfigurationError);
      expect((error as InvalidConfigurationError).message).not.toContain(
        'nope'
      );
      expect((error as InvalidConfigurationError).details?.['index']).toBe(0);
    }
  });

  it('rejects a non-array configuration', () => {
    expect(() => createStatusListTrustAnchors(root.pem as never)).toThrow(
      InvalidConfigurationError
    );
  });
});

describe('resolveStatusListSigningCertificate (#297, HAIP §6.1.1)', () => {
  it('resolves a leaf that chains to a configured anchor', () => {
    const resolution = resolveStatusListSigningCertificate(
      [leaf.x5c, intermediate.x5c],
      anchors,
      now
    );

    expect(resolution.outcome).toBe('resolved');
    if (resolution.outcome !== 'resolved') return;
    expect(resolution.leaf.subject).toContain('status.issuer.example');
    expect(resolution.publicKeyPem).toContain('BEGIN PUBLIC KEY');
  });

  it('resolves a single-certificate chain issued directly by the anchor', () => {
    const direct = createTestCertificate({
      subject: 'direct.issuer.example',
      issuer: root,
      dnsNames: ['direct.issuer.example'],
      ...valid,
    });
    expect(
      resolveStatusListSigningCertificate([direct.x5c], anchors, now).outcome
    ).toBe('resolved');
  });

  it('refuses a chain that reaches no configured anchor', () => {
    const foreignRoot = createTestCertificate({
      subject: 'Attacker Root',
      ca: true,
      ...valid,
    });
    const foreignLeaf = createTestCertificate({
      subject: 'status.issuer.example',
      issuer: foreignRoot,
      dnsNames: ['status.issuer.example'],
      ...valid,
    });

    expect(
      resolveStatusListSigningCertificate([foreignLeaf.x5c], anchors, now)
    ).toEqual({
      outcome: 'rejected',
      reason: 'no-path-to-anchor',
    });
  });

  it('refuses everything when no anchors are configured', () => {
    expect(
      resolveStatusListSigningCertificate(
        [leaf.x5c, intermediate.x5c],
        NO_STATUS_LIST_TRUST_ANCHORS,
        now
      )
    ).toEqual({ outcome: 'rejected', reason: 'no-path-to-anchor' });
  });

  it('refuses a chain that carries the trust anchor (HAIP: anchor EXCLUDED)', () => {
    // Without this, a self-signed root shipped inside `x5c` would satisfy the
    // path check against itself — "chains to an anchor" would degrade into
    // "carries a copy of an anchor".
    expect(
      resolveStatusListSigningCertificate(
        [leaf.x5c, intermediate.x5c, root.x5c],
        anchors,
        now
      )
    ).toEqual({ outcome: 'rejected', reason: 'anchor-in-chain' });
  });

  it('refuses a self-signed leaf', () => {
    const selfSigned = createTestCertificate({
      subject: 'status.issuer.example',
      dnsNames: ['status.issuer.example'],
      ...valid,
    });
    expect(
      resolveStatusListSigningCertificate([selfSigned.x5c], anchors, now)
    ).toEqual({
      outcome: 'rejected',
      reason: 'self-signed-leaf',
    });
  });

  it('refuses an expired certificate anywhere in the chain', () => {
    const expiredLeaf = createTestCertificate({
      subject: 'status.issuer.example',
      issuer: intermediate,
      dnsNames: ['status.issuer.example'],
      notBefore: new Date('2026-01-01T00:00:00.000Z'),
      notAfter: new Date('2026-02-01T00:00:00.000Z'),
    });
    expect(
      resolveStatusListSigningCertificate(
        [expiredLeaf.x5c, intermediate.x5c],
        anchors,
        now
      )
    ).toEqual({ outcome: 'rejected', reason: 'certificate-expired' });
  });

  it('refuses a certificate that is not yet valid', () => {
    const futureLeaf = createTestCertificate({
      subject: 'status.issuer.example',
      issuer: intermediate,
      dnsNames: ['status.issuer.example'],
      notBefore: new Date('2027-01-01T00:00:00.000Z'),
      notAfter: new Date('2027-02-01T00:00:00.000Z'),
    });
    expect(
      resolveStatusListSigningCertificate(
        [futureLeaf.x5c, intermediate.x5c],
        anchors,
        now
      )
    ).toEqual({ outcome: 'rejected', reason: 'certificate-expired' });
  });

  it('refuses when the anchor itself has expired', () => {
    const expiredRoot = createTestCertificate({
      subject: 'Expired Root',
      ca: true,
      notBefore: new Date('2020-01-01T00:00:00.000Z'),
      notAfter: new Date('2021-01-01T00:00:00.000Z'),
    });
    const child = createTestCertificate({
      subject: 'status.issuer.example',
      issuer: expiredRoot,
      dnsNames: ['status.issuer.example'],
      ...valid,
    });
    expect(
      resolveStatusListSigningCertificate(
        [child.x5c],
        createStatusListTrustAnchors([expiredRoot.pem]),
        now
      )
    ).toEqual({ outcome: 'rejected', reason: 'no-path-to-anchor' });
  });

  it('refuses a non-CA intermediate', () => {
    // Otherwise any leaf legitimately issued under the anchor could mint
    // certificates for every other status issuer under it.
    const notACa = createTestCertificate({
      subject: 'Not A CA',
      ca: false,
      issuer: root,
      ...valid,
    });
    const forged = createTestCertificate({
      subject: 'status.issuer.example',
      issuer: notACa,
      dnsNames: ['status.issuer.example'],
      ...valid,
    });
    expect(
      resolveStatusListSigningCertificate(
        [forged.x5c, notACa.x5c],
        anchors,
        now
      )
    ).toEqual({
      outcome: 'rejected',
      reason: 'broken-link',
    });
  });

  it('refuses a chain whose links do not actually verify', () => {
    const unrelated = createTestCertificate({
      subject: 'Unrelated Intermediate',
      ca: true,
      issuer: otherRoot,
      ...valid,
    });
    expect(
      resolveStatusListSigningCertificate(
        [leaf.x5c, unrelated.x5c],
        anchors,
        now
      )
    ).toEqual({
      outcome: 'rejected',
      reason: 'broken-link',
    });
  });

  it('refuses a leaf whose key cannot produce an ES256 signature', () => {
    const edLeaf = createTestCertificate({
      subject: 'status.issuer.example',
      issuer: intermediate,
      dnsNames: ['status.issuer.example'],
      keys: generateEd25519TestKeyPair(),
      ...valid,
    });
    expect(
      resolveStatusListSigningCertificate(
        [edLeaf.x5c, intermediate.x5c],
        anchors,
        now
      )
    ).toEqual({ outcome: 'rejected', reason: 'unsupported-leaf-key' });
  });

  describe('leaf keyUsage (RFC 5280 §4.2.1.3)', () => {
    it('resolves a leaf with no keyUsage extension at all', () => {
      // The unconstrained case. RFC 5280 §4.2.1.3 restricts a key only when the
      // extension is PRESENT, so an operator PKI that omits it must keep
      // working — this is the check that stops the tightening below from
      // becoming a lockout.
      expect(
        resolveStatusListSigningCertificate(
          [leaf.x5c, intermediate.x5c],
          anchors,
          now
        ).outcome
      ).toBe('resolved');
    });

    it('resolves a leaf whose keyUsage asserts digitalSignature', () => {
      const signing = createTestCertificate({
        subject: 'status.issuer.example',
        issuer: intermediate,
        dnsNames: ['status.issuer.example'],
        keyUsage: ['digitalSignature'],
        ...valid,
      });
      expect(
        resolveStatusListSigningCertificate(
          [signing.x5c, intermediate.x5c],
          anchors,
          now
        ).outcome
      ).toBe('resolved');
    });

    it('refuses a leaf whose keyUsage withholds digitalSignature', () => {
      // RFC 5280 §4.2.1.3: the digitalSignature bit is what authorises a key to
      // verify signatures over objects OTHER than certificates and CRLs. A
      // certificate whose own issuer declared "certificate signing only" must
      // not be accepted as a Status List Token signer.
      const wrongPurpose = createTestCertificate({
        subject: 'status.issuer.example',
        issuer: intermediate,
        dnsNames: ['status.issuer.example'],
        keyUsage: ['keyCertSign', 'cRLSign'],
        ...valid,
      });
      expect(
        resolveStatusListSigningCertificate(
          [wrongPurpose.x5c, intermediate.x5c],
          anchors,
          now
        )
      ).toEqual({ outcome: 'rejected', reason: 'leaf-not-signing-capable' });
    });

    it('refuses an anchored intermediate CA that presents itself as the signer', () => {
      // The scenario the review raised: `cA` is enforced on every ISSUING
      // certificate but never negatively on the end entity, so an anchored
      // intermediate could sign a Status List Token directly. A conforming CA
      // certificate carries keyCertSign/cRLSign without digitalSignature, so
      // the keyUsage rule is what closes it.
      const signingCa = createTestCertificate({
        subject: 'ca.issuer.example',
        ca: true,
        issuer: root,
        dnsNames: ['ca.issuer.example'],
        keyUsage: ['keyCertSign', 'cRLSign'],
        ...valid,
      });
      expect(
        resolveStatusListSigningCertificate([signingCa.x5c], anchors, now)
      ).toEqual({
        outcome: 'rejected',
        reason: 'leaf-not-signing-capable',
      });
    });

    it('constrains only the leaf, not the issuing certificates above it', () => {
      // An intermediate legitimately asserts keyCertSign and NOT
      // digitalSignature. Applying the leaf rule up the chain would reject
      // every correctly-issued PKI.
      const strictIntermediate = createTestCertificate({
        subject: 'Strict Intermediate',
        ca: true,
        issuer: root,
        keyUsage: ['keyCertSign', 'cRLSign'],
        ...valid,
      });
      const under = createTestCertificate({
        subject: 'status.issuer.example',
        issuer: strictIntermediate,
        dnsNames: ['status.issuer.example'],
        keyUsage: ['digitalSignature'],
        ...valid,
      });
      expect(
        resolveStatusListSigningCertificate(
          [under.x5c, strictIntermediate.x5c],
          anchors,
          now
        ).outcome
      ).toBe('resolved');
    });
  });

  describe('extended key usage (#1860)', () => {
    const SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
    const CLIENT_AUTH = '1.3.6.1.5.5.7.3.2';
    const ANY_PURPOSE = '2.5.29.37.0';
    const OTHER_PURPOSE = '1.3.6.1.4.1.99999.2';

    /** The outcome for a signer that differs only in its extended key usage. */
    const resolveWith = (
      options: Partial<Parameters<typeof createTestCertificate>[0]>
    ) =>
      resolveStatusListSigningCertificate(
        [
          createTestCertificate({
            subject: 'status.issuer.example',
            issuer: intermediate,
            dnsNames: ['status.issuer.example'],
            keyUsage: ['digitalSignature'],
            keys: leaf.keys,
            ...valid,
            ...options,
          }).x5c,
          intermediate.x5c,
        ],
        anchors,
        now
      );

    it.each([
      ['TLS server authentication', [SERVER_AUTH]],
      ['TLS client authentication', [CLIENT_AUTH]],
      ['both', [SERVER_AUTH, CLIENT_AUTH]],
    ])('refuses a signer for %s alone', (_label, extendedKeyUsage) => {
      const refused = { outcome: 'rejected', reason: 'leaf-tls-only' };
      expect(resolveWith({ extendedKeyUsage })).toEqual(refused);
      expect(
        resolveWith({ extendedKeyUsage, extendedKeyUsageCritical: true })
      ).toEqual(refused);
    });

    it('resolves the same signer without the extension', () => {
      expect(resolveWith({}).outcome).toBe('resolved');
    });

    it.each([
      ['any purpose', [ANY_PURPOSE]],
      ['any purpose beside TLS', [SERVER_AUTH, ANY_PURPOSE]],
      ['another purpose', [OTHER_PURPOSE]],
      ['another purpose beside TLS', [SERVER_AUTH, CLIENT_AUTH, OTHER_PURPOSE]],
    ])('resolves a signer for %s', (_label, extendedKeyUsage) => {
      expect(resolveWith({ extendedKeyUsage }).outcome).toBe('resolved');
    });

    it('does not ask it of the issuing certificates above the signer', () => {
      const tlsCa = createTestCertificate({
        subject: 'TLS Intermediate',
        ca: true,
        issuer: root,
        extendedKeyUsage: [SERVER_AUTH],
        ...valid,
      });
      const signer = createTestCertificate({
        subject: 'status.issuer.example',
        issuer: tlsCa,
        dnsNames: ['status.issuer.example'],
        ...valid,
      });
      expect(
        resolveStatusListSigningCertificate(
          [signer.x5c, tlsCa.x5c],
          anchors,
          now
        ).outcome
      ).toBe('resolved');
    });
  });

  describe('limits an issuer put on a certificate (RFC 5280 §4.2, §4.2.1.9)', () => {
    /** The list signer under `issuer`. */
    const signedBy = (
      issuer: typeof root,
      extra: Partial<Parameters<typeof createTestCertificate>[0]> = {}
    ) =>
      createTestCertificate({
        subject: 'status.issuer.example',
        issuer,
        dnsNames: ['status.issuer.example'],
        ...valid,
        ...extra,
      });
    const ca = (
      subject: string,
      extra: Partial<Parameters<typeof createTestCertificate>[0]> = {}
    ) => createTestCertificate({ subject, ca: true, ...valid, ...extra });
    const resolve = (chain: readonly (typeof root)[], anchor = root) =>
      resolveStatusListSigningCertificate(
        chain.map(({ x5c }) => x5c),
        createStatusListTrustAnchors([anchor.pem]),
        now
      ).outcome;

    it('refuses a CA below one limited to pathlen:0', () => {
      const limited = ca('Limited CA', { issuer: root, pathLength: 0 });
      const below = ca('CA Below', { issuer: limited });
      expect(resolve([signedBy(below), below, limited])).toBe('rejected');
      // What the limit allows: end entities of its own.
      expect(resolve([signedBy(limited), limited])).toBe('resolved');
    });

    it('counts the certificates below a longer limit', () => {
      const one = ca('One Below', { issuer: root, pathLength: 1 });
      const second = ca('Second CA', { issuer: one });
      const third = ca('Third CA', { issuer: second });
      expect(resolve([signedBy(second), second, one])).toBe('resolved');
      expect(resolve([signedBy(third), third, second, one])).toBe('rejected');
    });

    it("applies the anchor's own limit", () => {
      const anchor = ca('Limited Root', { pathLength: 0 });
      const below = ca('Below Root', { issuer: anchor });
      expect(resolve([signedBy(anchor)], anchor)).toBe('resolved');
      expect(resolve([signedBy(below), below], anchor)).toBe('rejected');
    });

    it.each([
      ['name constraints', '2.5.29.30'],
      ['an extension nobody knows', '1.3.6.1.4.1.99999.1'],
    ])(
      'refuses %s marked critical, on any certificate of the path',
      (_label, oid) => {
        const extraExtension = { oid, critical: true };
        const limited = ca('Constrained CA', { issuer: root, extraExtension });
        const anchor = ca('Constrained Root', { extraExtension });
        expect(resolve([signedBy(limited), limited])).toBe('rejected');
        expect(resolve([signedBy(root, { extraExtension })])).toBe('rejected');
        expect(resolve([signedBy(anchor)], anchor)).toBe('rejected');
        // Not critical: a reader that does not know it goes on.
        expect(
          resolve([
            signedBy(root, {
              extraExtension: { oid: '1.3.6.1.4.1.99999.1', critical: false },
            }),
          ])
        ).toBe('resolved');
      }
    );

    it('resolves a leaf that marks its extended key usage critical', () => {
      const extraExtension = { oid: '2.5.29.37', critical: true };
      expect(resolve([signedBy(root, { extraExtension })])).toBe('resolved');
    });
  });

  it.each([
    ['a non-array x5c', leaf.x5c],
    ['an empty x5c', []],
    ['a non-string entry', [42]],
    ['base64url instead of base64', ['a-b_c']],
    ['unpadded base64', ['AAA']],
    ['garbage that is valid base64', ['AAAA']],
    ['an over-long chain', Array.from({ length: 9 }, () => 'AAAA')],
  ])('refuses %s as malformed', (_label, x5c) => {
    expect(resolveStatusListSigningCertificate(x5c, anchors, now)).toEqual({
      outcome: 'rejected',
      reason: 'malformed-x5c',
    });
  });

  describe('key parameters, read before OpenSSL decodes the key', () => {
    const issuedFor = (keys: ReturnType<typeof generateEd25519TestKeyPair>) =>
      createTestCertificate({
        subject: 'status.issuer.example',
        issuer: intermediate,
        keys,
        ...valid,
      });
    const spelledOut = issuedFor(
      generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        paramEncoding: 'explicit',
      })
    );

    it('refuses a key that spells out its own curve, without decoding it', () => {
      // Signed by nobody. Its EC key describes a curve over p = 15 * 2^654 + 1
      // and gives both points in compressed form: decoding it costs OpenSSL
      // ~0.3 s, eight times over. Once decoded, the refusal is `broken-link`.
      const costly =
        'MIIByDCCAXqgAwIBAgIBATAFBgMrZXAwDDEKMAgGA1UEAwwBeDAeFw0yNjAxMDEwMDAwMDBaFw0z' +
        'NjAxMDEwMDAwMDBaMAwxCjAIBgNVBAMMAXkwggErMIHRBgcqhkjOPQIBMIHFAgEBMF4GByqGSM49' +
        `AQECUwP${'A'.repeat(108)}BMAcEAQAEAgB5BFQD${'A'.repeat(111)}CAQcDVQAD` +
        `${'A'.repeat(111)}wBQYDK2VwA0E${'A'.repeat(87)}==`;

      expect(
        resolveStatusListSigningCertificate(Array(8).fill(costly), anchors, now)
      ).toEqual({
        outcome: 'rejected',
        reason: 'malformed-x5c',
      });
    });

    it('refuses a spelled-out curve even when it is P-256 on an anchored leaf', () => {
      // RFC 5480 §2.1.1: specifiedCurve MUST NOT be used.
      expect(
        resolveStatusListSigningCertificate(
          [spelledOut.x5c, intermediate.x5c],
          anchors,
          now
        )
      ).toEqual({ outcome: 'rejected', reason: 'malformed-x5c' });
    });

    it('refuses PEM armour behind DER, which Node would decode instead of the DER', () => {
      const polyglot = Buffer.concat([
        leaf.der,
        Buffer.from(`\n${spelledOut.pem}`),
      ]);

      expect(
        resolveStatusListSigningCertificate(
          [polyglot.toString('base64'), intermediate.x5c],
          anchors,
          now
        )
      ).toEqual({ outcome: 'rejected', reason: 'malformed-x5c' });
    });

    it.each([
      ['RSA (NULL)', generateKeyPairSync('rsa', { modulusLength: 2048 })],
      [
        'RSASSA-PSS (hash names)',
        generateKeyPairSync('rsa-pss', {
          modulusLength: 2048,
          hashAlgorithm: 'sha256',
          mgf1HashAlgorithm: 'sha256',
        }),
      ],
      [
        'P-384 (a named curve)',
        generateKeyPairSync('ec', { namedCurve: 'secp384r1' }),
      ],
    ])('still decodes a key with %s parameters', (_label, keys) => {
      // Refused further down, as a leaf key `ES256` cannot be verified with.
      expect(
        resolveStatusListSigningCertificate(
          [issuedFor(keys).x5c, intermediate.x5c],
          anchors,
          now
        )
      ).toEqual({ outcome: 'rejected', reason: 'unsupported-leaf-key' });
    });
  });

  it('refuses an over-long single entry without parsing it', () => {
    expect(
      resolveStatusListSigningCertificate(['A'.repeat(20_000)], anchors, now)
    ).toEqual({
      outcome: 'rejected',
      reason: 'malformed-x5c',
    });
  });
});

describe('certificateBindsIssuer (#297)', () => {
  it('accepts an iss whose host matches a dNSName SAN', () => {
    expect(
      certificateBindsIssuer(leaf.certificate, 'https://status.issuer.example')
    ).toBe(true);
    expect(
      certificateBindsIssuer(
        leaf.certificate,
        'https://status.issuer.example/lists/1'
      )
    ).toBe(true);
  });

  it('refuses an iss the certificate does not cover', () => {
    // The attack this closes: any holder of an anchored certificate signing a
    // status list that claims to be a DIFFERENT issuer under the same anchor.
    expect(
      certificateBindsIssuer(leaf.certificate, 'https://other.issuer.example')
    ).toBe(false);
  });

  it('does not fall back to the subject CN', () => {
    // RFC 2818 §3.1 deprecated CN-as-hostname; a CA that is not checking CN
    // makes it a free-text field.
    const cnOnly = createTestCertificate({
      subject: 'cn-only.issuer.example',
      issuer: intermediate,
      ...valid,
    });
    expect(
      certificateBindsIssuer(
        cnOnly.certificate,
        'https://cn-only.issuer.example'
      )
    ).toBe(false);
  });

  it.each([
    ['a non-HTTPS iss', 'http://status.issuer.example'],
    ['a non-URL iss', 'status.issuer.example'],
    ['an empty iss', ''],
    ['a URN', 'urn:example:issuer'],
  ])('refuses %s', (_label, issuer) => {
    expect(certificateBindsIssuer(leaf.certificate, issuer)).toBe(false);
  });
});
