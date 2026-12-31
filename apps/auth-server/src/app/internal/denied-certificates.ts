import {
  createHash,
  generateKeyPairSync,
  getCurves,
  type X509Certificate,
} from 'node:crypto';

import {
  type DeniedCertificates,
  parseCertificateFingerprint,
} from '@qauth-labs/server-config';

/**
 * WHICH CERTIFICATES INTERNAL_TLS_DENIED_CERTIFICATES REFUSES (ADR-019
 * Decision 8, issue #1859).
 *
 * The list holds SHA-256 fingerprints, and a fingerprint covers the whole
 * certificate, the CA's signature included. An ECDSA signature `(r, s)` has a
 * twin, `(r, n - s)` with `n` the order of the CA key's curve, that verifies
 * just as well and takes no key to compute. So whoever holds a listed
 * certificate can make a copy that the CA file still accepts under another
 * fingerprint. A certificate is therefore refused when its own fingerprint is
 * listed or its twin's is: the twin of the copy is the listed certificate.
 *
 * RSA, EdDSA, ML-DSA and SLH-DSA signatures have no such twin. A DSA one has,
 * and its `n` stands only in the CA's key: no deployment needs a DSA CA, so
 * with a list every certificate one issued is refused.
 */

/** `ecdsa-with-SHA1`, `-SHA2` and `-SHA3`. */
const ECDSA_OID =
  /^(?:1\.2\.840\.10045\.4\.|2\.16\.840\.1\.101\.3\.4\.3\.(?:9|1[0-2])$)/;

/** `dsa-with-SHA1`, `-SHA2` and `-SHA3`. */
const DSA_OID =
  /^(?:1\.2\.840\.10040\.4\.|2\.16\.840\.1\.101\.3\.4\.3\.[1-8]$)/;

const TAG = {
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  SEQUENCE: 0x30,
} as const;

/** One DER element of a buffer: its bytes run from `start` to `end`. */
interface DerElement {
  readonly tag: number;
  readonly start: number;
  readonly contentStart: number;
  readonly end: number;
}

/** The element at `offset`, or `undefined` when there is none that ends before `limit`. */
function readElement(
  der: Buffer,
  offset: number,
  limit: number
): DerElement | undefined {
  const tag = der[offset];
  const first = der[offset + 1];
  if (tag === undefined || first === undefined) return undefined;
  const lengthBytes = first < 0x80 ? 0 : first & 0x7f;
  let length = first;
  if (first >= 0x80) {
    // Zero is the indefinite length, which is no DER.
    if (lengthBytes === 0 || lengthBytes > 4) return undefined;
    if (offset + 2 + lengthBytes > limit) return undefined;
    length = der.readUIntBE(offset + 2, lengthBytes);
  }
  const contentStart = offset + 2 + lengthBytes;
  const end = contentStart + length;
  return end > limit ? undefined : { tag, start: offset, contentStart, end };
}

/** The elements inside the SEQUENCE at `offset`; none when it is no well-formed SEQUENCE. */
function readSequence(
  der: Buffer,
  offset: number,
  limit = der.length
): readonly DerElement[] {
  const sequence = readElement(der, offset, limit);
  if (sequence?.tag !== TAG.SEQUENCE) return [];
  const members: DerElement[] = [];
  let next = sequence.contentStart;
  while (next < sequence.end) {
    const member = readElement(der, next, sequence.end);
    if (member === undefined) return [];
    members.push(member);
    next = member.end;
  }
  return members;
}

/** The value of a positive INTEGER. */
function readInteger(
  der: Buffer,
  element: DerElement | undefined
): bigint | undefined {
  if (element?.tag !== TAG.INTEGER || element.contentStart === element.end)
    return undefined;
  return BigInt(`0x${der.toString('hex', element.contentStart, element.end)}`);
}

function encode(tag: number, ...content: readonly Buffer[]): Buffer {
  const body = Buffer.concat(content);
  if (body.length < 0x80)
    return Buffer.concat([Buffer.from([tag, body.length]), body]);
  const hex = body.length.toString(16);
  const length = Buffer.from(
    hex.padStart(hex.length + (hex.length % 2), '0'),
    'hex'
  );
  return Buffer.concat([
    Buffer.from([tag, 0x80 | length.length]),
    length,
    body,
  ]);
}

function encodeInteger(value: bigint): Buffer {
  const hex = value.toString(16);
  const bytes = Buffer.from(
    hex.padStart(hex.length + (hex.length % 2), '0'),
    'hex'
  );
  // A first bit of 1 would make the INTEGER negative.
  return (bytes[0] ?? 0) >= 0x80
    ? encode(TAG.INTEGER, Buffer.from([0]), bytes)
    : encode(TAG.INTEGER, bytes);
}

/** What {@link curveOrders} read: the listener and each internal client ask for it. */
let knownOrders: readonly bigint[] | undefined;

/**
 * The orders of every curve this process's OpenSSL knows, each once. Read from
 * a key with its curve spelled out, as Node.js gives an order nowhere else, so
 * no curve a CA key may be on is missing. Takes about 0.1 s, so they are read
 * once, at the first list that is not empty.
 *
 * @throws Error when an order cannot be read: a curve left out would let the
 *   copies of its certificates through
 */
function curveOrders(): readonly bigint[] {
  if (knownOrders !== undefined) return knownOrders;
  const orders = new Set<bigint>();
  for (const namedCurve of getCurves()) {
    const { publicKey: spki } = generateKeyPairSync('ec', {
      namedCurve,
      paramEncoding: 'explicit',
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    });
    // SubjectPublicKeyInfo: { { id-ecPublicKey, ECParameters }, key }, and
    // ECParameters: { version, fieldID, curve, base, order, cofactor }.
    const [algorithm] = readSequence(spki, 0);
    const [, parameters] =
      algorithm === undefined ? [] : readSequence(spki, algorithm.start);
    const order =
      parameters === undefined
        ? undefined
        : readInteger(spki, readSequence(spki, parameters.start)[4]);
    if (order === undefined)
      throw new Error(`The order of the curve ${namedCurve} cannot be read`);
    orders.add(order);
  }
  knownOrders = [...orders];
  return knownOrders;
}

/**
 * The fingerprints of an ECDSA-signed certificate's twin, one for each order
 * its CA's curve may have, or `undefined` when its signature cannot be read.
 */
function twinFingerprints(
  certificate: Buffer,
  orders: readonly bigint[]
): readonly (string | undefined)[] | undefined {
  const [tbs, algorithm, signature] = readSequence(certificate, 0);
  if (
    tbs === undefined ||
    algorithm === undefined ||
    signature?.tag !== TAG.BIT_STRING
  )
    return undefined;
  // The BIT STRING's first byte counts its unused bits: none.
  const [r, sElement] = readSequence(
    certificate,
    signature.contentStart + 1,
    signature.end
  );
  const s = readInteger(certificate, sElement);
  if (r === undefined || s === undefined) return undefined;
  const signed = certificate.subarray(tbs.start, algorithm.end);
  const rBytes = certificate.subarray(r.start, r.end);
  return orders
    .filter((order) => s < order)
    .map((order) => {
      const twin = encode(
        TAG.SEQUENCE,
        signed,
        encode(
          TAG.BIT_STRING,
          Buffer.from([0]),
          encode(TAG.SEQUENCE, rBytes, encodeInteger(order - s))
        )
      );
      return parseCertificateFingerprint(
        createHash('sha256').update(twin).digest('hex')
      );
    });
}

/**
 * Make the check of a peer's own certificate against `denied`, for one that
 * the handshake verified: it gives the listed fingerprint that refuses the
 * certificate, or `undefined` for one that is not refused.
 *
 * @throws Error when the list is not empty and a curve's order cannot be read:
 *   at boot, before any connection
 */
export function createDeniedCertificateCheck(
  denied: DeniedCertificates = new Set<string>()
): (certificate: X509Certificate) => string | undefined {
  if (denied.size === 0) return () => undefined;
  const orders = curveOrders();
  return (certificate) => {
    const own = certificate.fingerprint256;
    if (denied.has(own)) return own;
    const algorithm = certificate.signatureAlgorithmOid;
    if (DSA_OID.test(algorithm)) return own;
    if (!ECDSA_OID.test(algorithm)) return undefined;
    const twins = twinFingerprints(certificate.raw, orders);
    // The handshake read this signature, so this never happens; refused all
    // the same, as nothing says the certificate is not a listed one's copy.
    if (twins === undefined) return own;
    return twins.find((twin) => twin !== undefined && denied.has(twin));
  };
}
