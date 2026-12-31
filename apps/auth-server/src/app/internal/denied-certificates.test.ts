import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { rootCertificates } from 'node:tls';

import { describe, expect, it } from 'vitest';

import {
  createTestCertificate,
  rewriteSignature,
} from '../../testing/x509-der';
import { createDeniedCertificateCheck } from './denied-certificates';

/**
 * Which certificates a list of fingerprints refuses (#1859), a listed one's
 * copy with a rewritten signature among them. `listener.test.ts` runs both
 * over real connections.
 */

/** The order of each curve a CA key is likely on, from `openssl ecparam -param_enc explicit -text`. */
const CURVES = {
  prime256v1:
    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  secp384r1:
    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  secp521r1:
    0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
  secp256k1:
    0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
  brainpoolP256r1:
    0xa9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7n,
} as const;

/** A certificate that a CA whose key is on `namedCurve` issued, and the CA's. */
function issuedOn(namedCurve: string) {
  const ca = createTestCertificate({
    subject: 'CA',
    ca: true,
    keyPair: generateKeyPairSync('ec', { namedCurve }),
  });
  return {
    ca,
    certificate: createTestCertificate({
      subject: 'web',
      issuer: ca,
      dnsNames: ['web.qauth.internal'],
    }),
  };
}

const fingerprintOf = ({ pem }: { pem: string }) =>
  new X509Certificate(pem).fingerprint256;

describe('createDeniedCertificateCheck (#1859)', () => {
  it('refuses nothing without a list', () => {
    const { certificate } = issuedOn('prime256v1');
    for (const check of [
      createDeniedCertificateCheck(),
      createDeniedCertificateCheck(new Set()),
    ]) {
      expect(check(new X509Certificate(certificate.pem))).toBeUndefined();
    }
  });

  it.each(Object.entries(CURVES))(
    'refuses a listed certificate and its copy with a rewritten signature, from a CA on %s',
    (namedCurve, order) => {
      // Signatures differ in length with the values they hold.
      for (let round = 0; round < 8; round += 1) {
        const { ca, certificate } = issuedOn(namedCurve);
        const copy = rewriteSignature(certificate, order);
        const presented = new X509Certificate(copy.pem);
        // The copy is what the CA file accepts, under another fingerprint.
        expect(presented.verify(ca.publicKey)).toBe(true);
        expect(presented.fingerprint256).not.toBe(fingerprintOf(certificate));

        const listed = fingerprintOf(certificate);
        const check = createDeniedCertificateCheck(new Set([listed]));
        expect(check(new X509Certificate(certificate.pem))).toBe(listed);
        expect(check(presented)).toBe(listed);
        // Listed from a copy, the certificate itself is refused too.
        expect(
          createDeniedCertificateCheck(new Set([presented.fingerprint256]))(
            new X509Certificate(certificate.pem)
          )
        ).toBe(presented.fingerprint256);
        // Another certificate of the same CA and name is not.
        const other = createTestCertificate({
          subject: 'web',
          issuer: ca,
          dnsNames: ['web.qauth.internal'],
        });
        expect(check(new X509Certificate(other.pem))).toBeUndefined();
      }
    }
  );

  it('compares a certificate with an RSA signature, which has no such copy, by its fingerprint alone', () => {
    const [first, second] = rootCertificates
      .map((pem) => new X509Certificate(pem))
      .filter(({ signatureAlgorithm }) =>
        /RSA/i.test(signatureAlgorithm ?? '')
      );
    if (first === undefined || second === undefined)
      throw new Error('Node.js trusts no two roots with an RSA signature');
    const check = createDeniedCertificateCheck(new Set([first.fingerprint256]));
    expect(check(first)).toBe(first.fingerprint256);
    expect(check(second)).toBeUndefined();
  });

  it('refuses what it cannot tell from a copy: a DSA signature, and an ECDSA one it cannot read', () => {
    const check = createDeniedCertificateCheck(new Set(['AA']));
    const { certificate } = issuedOn('prime256v1');
    const readable = new X509Certificate(certificate.pem).raw;
    for (const [signatureAlgorithmOid, raw] of [
      ['1.2.840.10040.4.3', readable],
      ['2.16.840.1.101.3.4.3.2', readable],
      ['1.2.840.10045.4.3.2', Buffer.from('not a certificate')],
      ['1.2.840.10045.4.3.2', readable.subarray(0, -1)],
      ['1.2.840.10045.4.3.2', Buffer.alloc(0)],
    ] as const) {
      const presented = {
        fingerprint256: 'BB',
        signatureAlgorithmOid,
        raw,
      } as X509Certificate;
      expect(check(presented), signatureAlgorithmOid).toBe('BB');
    }
  });
});
