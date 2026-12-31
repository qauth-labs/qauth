import { X509Certificate } from 'node:crypto';

import { InvalidConfigurationError } from '@qauth-labs/shared-errors';

import { summarizeConfiguredValue } from '../trust/configured-value';

/**
 * Anchored `x5c` chain validation, shared by every JOSE artifact QAuth verifies
 * through a certificate chain.
 *
 * ## Two callers, one implementation
 *
 * - **Status List Tokens** (#297, HAIP §6.1.1) — `status/status-list-chain.ts`.
 * - **OID4VCI Appendix D key attestations** (#308, HAIP §4.5.1) —
 *   `attestation/key-attestation.ts`.
 *
 * The two artifacts are unrelated, but the rules HAIP states for their chains
 * are word-for-word the same ones: the verification key MUST be in the `x5c`
 * header, the trust anchor MUST NOT be in it, and the signing certificate MUST
 * NOT be self-signed. Duplicating a DER walk and a path-building loop so that
 * each caller could own a copy is exactly how one copy quietly stops enforcing
 * something the other still does, so there is one implementation and the
 * callers differ only in which ANCHOR SET they hand it and in the
 * {@link LeafRule} one of them adds.
 *
 * The anchor sets are emphatically NOT shared. A status issuer's CA and a wallet
 * provider's CA answer different questions, and an operator who configured one
 * must not find it silently authorising the other — which is why anchors arrive
 * as a parameter and this module owns no configuration of its own.
 *
 * ## Built on `node:crypto`, not on a new dependency
 *
 * `X509Certificate` gives DER parsing, `checkIssued` (name and authority-key
 * matching), `verify` (the actual signature over the child certificate),
 * `ca`, the validity window and SAN matching. That is every primitive path
 * validation needs, in the platform, with no package added to a workspace whose
 * lockfile is contended.
 *
 * ## What is checked, and what is deliberately not
 *
 * Checked: chain bounds, strict base64, no key that spells out its own
 * parameters (see `hasPlainKeyParameters`), self-signed leaf refused, validity
 * window on every certificate INCLUDING the anchor, `cA` and the path length
 * limit on every issuing certificate and the anchor, no critical extension this
 * module does not know, a real signature verification at every link, a path that
 * terminates at a configured anchor, the anchor absent from the chain, an
 * EC P-256 leaf key (so an `ES256` header cannot be satisfied by a key of
 * another type), and the leaf's `keyUsage` (see below).
 *
 * NOT checked: certificate revocation of the chain itself (CRL/OCSP), policy
 * OIDs, and name constraints that are not marked critical (RFC 5280 §4.2.1.10
 * requires the mark, and a marked one is refused). Each is a real gap and each is called out here
 * rather than left to be discovered: an operator's trust anchors are expected
 * to be a small, private, purpose-issued set.
 *
 * The extended key usage is not checked HERE either. Which purposes a signer may
 * have depends on what it signs, so a caller that has a rule about them passes it
 * in as a {@link LeafRule}; the status path does.
 *
 * ## The leaf: `keyUsage` is enforced, `cA` deliberately is not
 *
 * `keyUsage` IS enforced: when the extension is present it must assert
 * `digitalSignature`. RFC 5280 §4.2.1.3 defines that bit as the one asserted
 * *"when the subject public key is used for verifying digital signatures, other
 * than signatures on certificates (bit 5) and CRLs (bit 6)"* — precisely this
 * use. The rule cannot lock out a legitimate operator PKI because it is
 * self-describing: a certificate with no `keyUsage` extension is unconstrained
 * and still accepted, one that asserts `digitalSignature` is accepted, and the
 * only certificates refused are those whose OWN ISSUER declared them unfit for
 * this. In practice this is also what closes the "an anchored intermediate CA
 * signs the artifact directly" case, since a conforming CA certificate carries
 * `keyCertSign`/`cRLSign` without `digitalSignature`.
 *
 * A blanket `cA !== true` requirement on the leaf is deliberately NOT imposed.
 * RFC 5280 §4.2.1.9 gives `cA` one meaning — *"whether the certified public key
 * may be used to verify certificate signatures"* — and says nothing about
 * forbidding other uses, so refusing every `cA:TRUE` leaf would reject
 * certificates their issuer never declared unfit and would break single-tier
 * operator layouts. It would also buy nothing: an anchored intermediate that can
 * sign directly can equally mint itself an end-entity certificate bearing the
 * same name and sign with that. The control that would actually bound a rogue
 * anchored intermediate is name constraints, which is listed above as not
 * checked; `cA` on the leaf is not a substitute for it.
 *
 * ## Reading `keyUsage` needs DER, because Node does not expose it
 *
 * `X509Certificate.keyUsage` returns the EXTENDED key usage OIDs, not the basic
 * `keyUsage` bits, and `toLegacyObject()` exposes only `ext_key_usage` either.
 * There is no accessor for the bit string, so it is read out of `raw` by the
 * minimal TLV walk below rather than by adding a certificate library. The walk
 * fails CLOSED: a leaf whose extensions cannot be traversed is refused, not
 * waved through as "no `keyUsage` present".
 */

/** Largest `x5c` chain accepted, in certificates. */
const MAX_CHAIN_LENGTH = 8;

/** Largest single `x5c` entry accepted, in base64 characters (~12 KiB DER). */
const MAX_CERTIFICATE_BASE64_LENGTH = 16 * 1024;

/** The only leaf key type an `ES256` signature may be verified with. */
const REQUIRED_LEAF_CURVE = 'prime256v1';

/**
 * A compiled set of operator-configured trust anchors.
 *
 * Opaque, like `StatusListUriAllowlist`: a caller can validate against it but
 * cannot enumerate it, so no error message can ever be built from its contents.
 */
export interface X509TrustAnchors {
  /** How many anchors were configured. Zero means nothing can ever validate. */
  readonly size: number;
  /** Internal — the parsed anchors. */
  readonly certificates: readonly X509Certificate[];
}

/**
 * A set of anchors that trusts nothing.
 *
 * The value an unconfigured deployment gets, so "no anchors" is an object with
 * fail-closed behaviour rather than an `undefined` a caller might skip past.
 */
export const NO_X509_TRUST_ANCHORS: X509TrustAnchors = Object.freeze({
  size: 0,
  certificates: Object.freeze([]),
});

/**
 * How a caller names its anchor set in operator-facing configuration errors.
 *
 * Passed in rather than hard-coded because the two callers configure two
 * DIFFERENT anchor sets from two different environment variables, and an
 * operator who mis-pastes one PEM must be told which of them they broke.
 */
export interface TrustAnchorDescriptor {
  /** Singular, lower case — e.g. `'status list trust anchor'`. */
  readonly noun: string;
  /** The issue that owns the setting — e.g. `'#297'`. */
  readonly issue: string;
}

/**
 * Compile operator-supplied PEM certificates into a trust-anchor set.
 *
 * Anchors are the root of the whole path's authority, so a malformed one throws
 * loudly (an OPERATOR error) rather than being dropped — dropping it would
 * leave the operator believing an issuer is anchored when it is not. The
 * offending value goes on `details`, never into the message, and is truncated:
 * a certificate is not a secret, but a 4 KiB PEM in a log line is a denial of
 * readability.
 *
 * @param pems - PEM-encoded X.509 certificates; may be empty.
 * @param descriptor - how to name this anchor set in a configuration error.
 * @returns a frozen anchor set.
 * @throws InvalidConfigurationError when an entry is not a parseable
 * certificate.
 */
export function createX509TrustAnchors(
  pems: readonly string[],
  descriptor: TrustAnchorDescriptor
): X509TrustAnchors {
  const plural = `${descriptor.noun}s`;

  if (!Array.isArray(pems)) {
    throw new InvalidConfigurationError(
      `${capitalize(plural)} must be an array of PEM-encoded X.509 certificates (${descriptor.issue}).`
    );
  }

  const certificates: X509Certificate[] = [];
  for (const [index, pem] of pems.entries()) {
    let certificate: X509Certificate | undefined;
    try {
      certificate =
        typeof pem === 'string' ? new X509Certificate(pem) : undefined;
    } catch {
      certificate = undefined;
    }

    if (certificate === undefined) {
      throw new InvalidConfigurationError(
        `A ${descriptor.noun} is not a parseable PEM-encoded X.509 certificate (${descriptor.issue}). See this error's "details" for the position and the value.`,
        { index, entry: summarizeConfiguredValue(pem) }
      );
    }

    certificates.push(certificate);
  }

  if (certificates.length === 0) return NO_X509_TRUST_ANCHORS;

  return Object.freeze({
    size: certificates.length,
    certificates: Object.freeze(certificates),
  });
}

/** Upper-case the first character of an operator-facing noun phrase. */
function capitalize(value: string): string {
  return value.length === 0
    ? value
    : `${value[0]?.toUpperCase() ?? ''}${value.slice(1)}`;
}

/** Why a chain was refused. Server-side detail only; never reaches a client. */
export type ChainRejectionReason =
  | 'malformed-x5c'
  | 'self-signed-leaf'
  | 'certificate-expired'
  | 'broken-link'
  | 'anchor-in-chain'
  | 'no-path-to-anchor'
  | 'unsupported-leaf-key'
  | 'leaf-not-signing-capable'
  | 'leaf-tls-only';

/** The result of resolving a signing certificate out of an `x5c` header. */
export type ChainResolution =
  | {
      readonly outcome: 'resolved';
      /** The end-entity certificate whose key signed the artifact. */
      readonly leaf: X509Certificate;
      /** The leaf's public key as SPKI PEM, ready for JOSE import. */
      readonly publicKeyPem: string;
    }
  | { readonly outcome: 'rejected'; readonly reason: ChainRejectionReason };

/**
 * What one kind of artifact asks of its signing certificate beyond the checks
 * every chain gets. Returns why the leaf is refused, or `undefined`.
 */
export type LeafRule = (
  leaf: X509Certificate
) => ChainRejectionReason | undefined;

/**
 * Strictly decode a standard-alphabet base64 `x5c` entry (RFC 7515 §4.1.6).
 *
 * `x5c` is base64, NOT base64url, and `Buffer.from` is lenient enough to accept
 * either while silently discarding anything it does not recognise. A tolerant
 * decode of certificate bytes is a way to make two different byte strings parse
 * to the same certificate, so the alphabet is pinned before decoding.
 */
function decodeCertificateEntry(entry: unknown): Buffer | undefined {
  if (typeof entry !== 'string') return undefined;
  if (entry.length === 0 || entry.length > MAX_CERTIFICATE_BASE64_LENGTH)
    return undefined;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(entry)) return undefined;
  if (entry.length % 4 !== 0) return undefined;
  return Buffer.from(entry, 'base64');
}

/** Parse an `x5c` array into certificates, or `undefined` if any entry is bad. */
function parseChain(x5c: unknown): X509Certificate[] | undefined {
  if (!Array.isArray(x5c) || x5c.length === 0 || x5c.length > MAX_CHAIN_LENGTH)
    return undefined;

  const chain: X509Certificate[] = [];
  for (const entry of x5c) {
    const der = decodeCertificateEntry(entry);
    if (der === undefined) return undefined;
    if (!hasPlainKeyParameters(der)) return undefined;
    try {
      chain.push(new X509Certificate(der));
    } catch {
      return undefined;
    }
  }
  return chain;
}

/** Whether `certificate` is inside its validity window at `now`. */
function isTemporallyValid(certificate: X509Certificate, now: Date): boolean {
  const from = certificate.validFromDate;
  const to = certificate.validToDate;
  if (from === undefined || to === undefined) return false;
  return from.getTime() <= now.getTime() && now.getTime() <= to.getTime();
}

/**
 * Whether `child` was genuinely issued by `issuer`.
 *
 * BOTH checks are required and neither is sufficient. `checkIssued` compares
 * names and authority/subject key identifiers — cheap, and entirely forgeable,
 * since an attacker writes their own certificate's issuer field. `verify` is
 * the cryptographic proof but says nothing about naming, so on its own it would
 * accept a certificate that verifies under a key it never claimed to be issued
 * by. Together they are "claims this parent, and that claim is true".
 */
function isIssuedBy(child: X509Certificate, issuer: X509Certificate): boolean {
  try {
    return child.checkIssued(issuer) && child.verify(issuer.publicKey);
  } catch {
    // A certificate carrying a key type this build of OpenSSL cannot verify
    // with reaches here. An unverifiable link is a broken link.
    return false;
  }
}

/** Whether a certificate is self-signed (verifies under its own public key). */
function isSelfSigned(certificate: X509Certificate): boolean {
  try {
    return certificate.verify(certificate.publicKey);
  } catch {
    return false;
  }
}

/** Whether the leaf's key is the EC P-256 key an `ES256` signature requires. */
function hasEs256LeafKey(leaf: X509Certificate): boolean {
  const key = leaf.publicKey;
  if (key.asymmetricKeyType !== 'ec') return false;
  return key.asymmetricKeyDetails?.namedCurve === REQUIRED_LEAF_CURVE;
}

/** DER tags touched by the key-parameter and `keyUsage` walks. */
const DER_TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  SEQUENCE: 0x30,
  /** `[0] EXPLICIT` — `tbsCertificate.version` (RFC 5280 §4.1). */
  VERSION: 0xa0,
  /** `[3] EXPLICIT` — `tbsCertificate.extensions` (RFC 5280 §4.1). */
  EXTENSIONS: 0xa3,
} as const;

/** `keyUsage` (2.5.29.15) as a complete DER OID element. */
const KEY_USAGE_OID_DER = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x0f]);

/** `basicConstraints` (2.5.29.19) as a complete DER OID element. */
const BASIC_CONSTRAINTS_OID_DER = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x13]);

/**
 * The extensions a certificate may mark critical, as complete DER OID elements.
 * `keyUsage` and `basicConstraints` are read here, and `subjectAltName` by the
 * callers that bind a name. `extKeyUsage` is known here and read by the caller's
 * {@link LeafRule}, when it has one.
 */
const KNOWN_CRITICAL_EXTENSION_OIDS: readonly Buffer[] = [
  KEY_USAGE_OID_DER,
  BASIC_CONSTRAINTS_OID_DER,
  Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x11]),
  Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x25]),
];

/** `digitalSignature` is bit 0, i.e. the most significant bit of the first byte. */
const DIGITAL_SIGNATURE_MASK = 0x80;

/** One decoded DER element: where its content lives and where it ends. */
interface DerElement {
  readonly tag: number;
  readonly contentStart: number;
  readonly contentEnd: number;
}

/**
 * Decode one DER tag-length-value at `offset`.
 *
 * Deliberately minimal and strict. Multi-byte tags and indefinite lengths are
 * refused rather than handled: neither is legal DER inside a certificate, and
 * accepting BER constructs is how a parser ends up disagreeing with the parser
 * that validated the signature.
 */
function readDerElement(
  buffer: Buffer,
  offset: number
): DerElement | undefined {
  if (offset < 0 || offset + 2 > buffer.length) return undefined;

  const tag = buffer[offset] as number;
  if ((tag & 0x1f) === 0x1f) return undefined;

  const first = buffer[offset + 1] as number;
  let contentStart: number;
  let length: number;

  if (first < 0x80) {
    length = first;
    contentStart = offset + 2;
  } else {
    const lengthBytes = first & 0x7f;
    // Zero means indefinite length; more than four bytes cannot occur in a
    // certificate this process already parsed and would risk precision loss.
    if (lengthBytes === 0 || lengthBytes > 4) return undefined;
    if (offset + 2 + lengthBytes > buffer.length) return undefined;
    length = 0;
    for (let index = 0; index < lengthBytes; index += 1) {
      length = length * 256 + (buffer[offset + 2 + index] as number);
    }
    contentStart = offset + 2 + lengthBytes;
  }

  const contentEnd = contentStart + length;
  if (contentEnd > buffer.length) return undefined;
  return { tag, contentStart, contentEnd };
}

/** What OpenSSL's PEM reader scans its input for. */
const PEM_ARMOUR = '-----BEGIN ';

/** `id-RSASSA-PSS` (1.2.840.113549.1.1.10) as a complete DER OID element. */
const RSASSA_PSS_OID_DER = Buffer.from([
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
]);

/**
 * Whether a certificate's public key is of a kind that is cheap to decode.
 *
 * Asked of the raw bytes, BEFORE OpenSSL sees them. `new X509Certificate()`
 * decodes the public key synchronously, and nothing has been authenticated at
 * that point. For an EC key with `specifiedCurve` parameters, decoding means
 * building whatever curve the certificate describes: with compressed points over
 * a prime chosen for it, the modular square roots cost ~0.3 s of the calling
 * thread per 460-byte certificate, signed by nobody.
 *
 * So the key's `AlgorithmIdentifier.parameters` must be absent, NULL or an OID
 * (a NAMED curve). RFC 5480 §2.1.1 forbids the spelled-out form in PKIX
 * (*"implicitCurve and specifiedCurve MUST NOT be used"*), so no conforming EC
 * chain is refused. The rule is on the parameters rather than on
 * `id-ecPublicKey` because OpenSSL runs the same decoder under other algorithm
 * OIDs (SM2). RSASSA-PSS is exempt: it is the one current algorithm with
 * structured parameters, and they name hashes rather than describe a group. DSA
 * and DH keys, which do describe one, are refused with the rest.
 *
 * Fails CLOSED: bytes this walk cannot follow down to the key are refused
 * rather than handed on.
 */
function hasPlainKeyParameters(der: Buffer): boolean {
  // `new X509Certificate()` tries PEM before DER, and the PEM reader skips
  // whatever precedes the armour. Armour anywhere in these bytes would have
  // OpenSSL decode a different certificate from the one walked below.
  if (der.includes(PEM_ARMOUR)) return false;

  const certificate = readDerElement(der, 0);
  if (certificate === undefined || certificate.tag !== DER_TAG.SEQUENCE)
    return false;

  const tbs = readDerElement(der, certificate.contentStart);
  if (tbs === undefined || tbs.tag !== DER_TAG.SEQUENCE) return false;

  // `version` is optional; serialNumber, signature, issuer, validity and
  // subject then precede subjectPublicKeyInfo (RFC 5280 §4.1).
  let member = readDerElement(der, tbs.contentStart);
  if (member !== undefined && member.tag === DER_TAG.VERSION) {
    member = readDerElement(der, member.contentEnd);
  }
  for (let skipped = 0; skipped < 5 && member !== undefined; skipped += 1) {
    member = readDerElement(der, member.contentEnd);
  }
  if (member === undefined || member.tag !== DER_TAG.SEQUENCE) return false;
  if (member.contentEnd > tbs.contentEnd) return false;

  const algorithm = readDerElement(der, member.contentStart);
  if (algorithm === undefined || algorithm.tag !== DER_TAG.SEQUENCE)
    return false;

  const oid = readDerElement(der, algorithm.contentStart);
  if (oid === undefined || oid.tag !== DER_TAG.OID) return false;
  if (oid.contentEnd === algorithm.contentEnd) return true;

  const parameters = readDerElement(der, oid.contentEnd);
  if (
    parameters === undefined ||
    parameters.contentEnd !== algorithm.contentEnd
  )
    return false;
  if (parameters.tag === DER_TAG.NULL || parameters.tag === DER_TAG.OID)
    return true;
  return der
    .subarray(algorithm.contentStart, oid.contentEnd)
    .equals(RSASSA_PSS_OID_DER);
}

/** The outcome of looking for a certificate's `keyUsage` bits. */
type KeyUsageReading =
  | { readonly outcome: 'absent' }
  | { readonly outcome: 'present'; readonly bits: number }
  | { readonly outcome: 'unreadable' };

/** Locate `tbsCertificate.extensions` within a certificate's DER. */
function findExtensions(raw: Buffer): DerElement | undefined | 'unreadable' {
  const certificate = readDerElement(raw, 0);
  if (certificate === undefined || certificate.tag !== DER_TAG.SEQUENCE)
    return 'unreadable';

  const tbs = readDerElement(raw, certificate.contentStart);
  if (tbs === undefined || tbs.tag !== DER_TAG.SEQUENCE) return 'unreadable';

  // Walk tbsCertificate's members by skipping whole elements. Their tags are
  // not all distinct, but `extensions` is the only `[3]`, so no field-by-field
  // model of the structure is needed.
  let offset = tbs.contentStart;
  while (offset < tbs.contentEnd) {
    const member = readDerElement(raw, offset);
    if (member === undefined) return 'unreadable';
    if (member.tag === DER_TAG.EXTENSIONS) return member;
    offset = member.contentEnd;
  }
  // A certificate with no extensions at all has no `keyUsage`.
  return undefined;
}

/** One certificate extension: its OID element, whether it is critical, and its value. */
interface CertificateExtension {
  /** The complete DER OID element. */
  readonly oid: Buffer;
  readonly critical: boolean;
  /** The `extnValue` OCTET STRING, positioned in the certificate's DER. */
  readonly value: DerElement;
}

/**
 * List a certificate's extensions, or `undefined` when they cannot be read.
 *
 * An extension that appears twice is unreadable too: RFC 5280 §4.2 forbids it,
 * and two readers could each act on a different copy.
 */
function readExtensions(
  raw: Buffer
): readonly CertificateExtension[] | undefined {
  const extensions = findExtensions(raw);
  if (extensions === 'unreadable') return undefined;
  if (extensions === undefined) return [];

  const sequence = readDerElement(raw, extensions.contentStart);
  if (sequence === undefined || sequence.tag !== DER_TAG.SEQUENCE)
    return undefined;

  const found: CertificateExtension[] = [];
  let offset = sequence.contentStart;
  while (offset < sequence.contentEnd) {
    const extension = readDerElement(raw, offset);
    if (extension === undefined || extension.tag !== DER_TAG.SEQUENCE)
      return undefined;

    const oidElement = readDerElement(raw, extension.contentStart);
    if (oidElement === undefined || oidElement.tag !== DER_TAG.OID)
      return undefined;
    const oid = raw.subarray(extension.contentStart, oidElement.contentEnd);

    // Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue }
    let critical = false;
    let value = readDerElement(raw, oidElement.contentEnd);
    if (value !== undefined && value.tag === DER_TAG.BOOLEAN) {
      critical = raw[value.contentStart] !== 0x00;
      value = readDerElement(raw, value.contentEnd);
    }
    if (value === undefined || value.tag !== DER_TAG.OCTET_STRING)
      return undefined;
    if (found.some((earlier) => earlier.oid.equals(oid))) return undefined;

    found.push({ oid, critical, value });
    offset = extension.contentEnd;
  }

  return found;
}

/**
 * Whether every critical extension of `certificate` is one this module knows.
 *
 * RFC 5280 §4.2: a system MUST reject a certificate with a critical extension
 * it does not recognize or cannot process. Name constraints are such an
 * extension here, so a CA limited by them is refused, never taken as unlimited.
 */
function hasOnlyKnownCriticalExtensions(certificate: X509Certificate): boolean {
  const extensions = readExtensions(certificate.raw);
  if (extensions === undefined) return false;
  return extensions.every(
    ({ critical, oid }) =>
      !critical ||
      KNOWN_CRITICAL_EXTENSION_OIDS.some((known) => known.equals(oid))
  );
}

/**
 * How many intermediate certificates may follow `certificate` in a path
 * (`basicConstraints.pathLenConstraint`, RFC 5280 §4.2.1.9): `Infinity` when it
 * sets no limit, `undefined` when it cannot be read.
 */
function readPathLength(certificate: X509Certificate): number | undefined {
  const { raw } = certificate;
  const constraints = readExtensions(raw)?.find(({ oid }) =>
    oid.equals(BASIC_CONSTRAINTS_OID_DER)
  );
  if (constraints === undefined) return Infinity;

  const sequence = readDerElement(raw, constraints.value.contentStart);
  if (sequence === undefined || sequence.tag !== DER_TAG.SEQUENCE)
    return undefined;

  // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
  let offset = sequence.contentStart;
  if (offset === sequence.contentEnd) return Infinity;
  let member = readDerElement(raw, offset);
  if (member !== undefined && member.tag === DER_TAG.BOOLEAN) {
    offset = member.contentEnd;
    if (offset === sequence.contentEnd) return Infinity;
    member = readDerElement(raw, offset);
  }
  if (member === undefined || member.tag !== DER_TAG.INTEGER) return undefined;

  const digits = raw.subarray(member.contentStart, member.contentEnd);
  // Negative or empty: not a length.
  if (digits.length === 0 || (digits[0] as number) >= 0x80) return undefined;
  return digits.reduce((length, byte) => length * 256 + byte, 0);
}

/**
 * Whether `issuer` may stand above `below`, the issuing certificates between it
 * and the leaf. A self-issued certificate does not count (RFC 5280 §4.2.1.9).
 */
function allowsPathBelow(
  issuer: X509Certificate,
  below: readonly X509Certificate[]
): boolean {
  const limit = readPathLength(issuer);
  if (limit === undefined) return false;
  return (
    below.filter(({ subject, issuer: name }) => subject !== name).length <=
    limit
  );
}

/**
 * Read the basic `keyUsage` bits (RFC 5280 §4.2.1.3) out of a certificate.
 *
 * Node exposes the EXTENDED key usage as `X509Certificate.keyUsage` and offers
 * no accessor at all for these bits, so they are parsed from `raw`. See the
 * module JSDoc for why that is preferred over adding a certificate library.
 *
 * Only the first content byte is returned: every bit this module cares about
 * lives in it, and a `KeyUsage` BIT STRING never needs more than two.
 */
function readKeyUsageBits(certificate: X509Certificate): KeyUsageReading {
  const { raw } = certificate;
  const extensions = readExtensions(raw);
  if (extensions === undefined) return { outcome: 'unreadable' };

  const keyUsage = extensions.find(({ oid }) => oid.equals(KEY_USAGE_OID_DER));
  if (keyUsage === undefined) return { outcome: 'absent' };

  const bitString = readDerElement(raw, keyUsage.value.contentStart);
  if (bitString === undefined || bitString.tag !== DER_TAG.BIT_STRING) {
    return { outcome: 'unreadable' };
  }

  // Content is a leading "unused bits" count followed by the bits, most
  // significant first. The bounds guard keeps the read below in range for a
  // BIT STRING carrying no value bytes, which asserts nothing; OpenSSL
  // refuses such a certificate at `checkIssued` before it ever reaches
  // here, so this is a guard rather than a reachable branch.
  if (bitString.contentEnd - bitString.contentStart < 2)
    return { outcome: 'present', bits: 0 };
  return {
    outcome: 'present',
    bits: raw[bitString.contentStart + 1] as number,
  };
}

/**
 * Whether `leaf` is authorised to sign a detached JOSE artifact.
 *
 * RFC 5280 §4.2.1.3: `digitalSignature` is the bit asserted when a key verifies
 * signatures over objects other than certificates and CRLs. When the extension
 * is absent the key is unconstrained and this passes — see the module JSDoc for
 * why that asymmetry is the point rather than a hole.
 */
function leafMaySign(leaf: X509Certificate): boolean {
  const keyUsage = readKeyUsageBits(leaf);
  if (keyUsage.outcome === 'absent') return true;
  if (keyUsage.outcome === 'unreadable') return false;
  return (keyUsage.bits & DIGITAL_SIGNATURE_MASK) !== 0;
}

/**
 * Resolve a signing key from an `x5c` header, anchored to operator config.
 *
 * Called with the UNVERIFIED protected header — necessarily, because the key
 * needed to verify the signature is what this produces. Everything it returns
 * is therefore treated as attacker-supplied until the signature check that
 * follows succeeds; its job is only to decide which key that check may use, and
 * to refuse to nominate one that is not anchored.
 *
 * The chain is ordered leaf-first per RFC 7515 §4.1.6, and the trust anchor is
 * EXCLUDED from it (HAIP §4.5.1 for key attestations, §6.1.1 for Status List
 * Tokens — the same rule, stated twice). An anchor found inside the chain is
 * refused outright rather than tolerated: a self-signed root shipped in `x5c`
 * would otherwise satisfy the path check against itself, which turns "chains to
 * an anchor" into "carries a copy of an anchor".
 *
 * @param x5c - the `x5c` member of the artifact's protected header, unverified.
 * @param anchors - the operator's configured anchors for THIS artifact kind.
 * @param now - reference time for every validity window.
 * @param leafRule - what THIS artifact kind also asks of the leaf, if anything.
 * @returns the resolved leaf and its PEM key, or a reason for refusal. Never
 * throws.
 */
export function resolveAnchoredSigningCertificate(
  x5c: unknown,
  anchors: X509TrustAnchors,
  now: Date,
  leafRule?: LeafRule
): ChainResolution {
  const chain = parseChain(x5c);
  if (chain === undefined)
    return { outcome: 'rejected', reason: 'malformed-x5c' };

  // `chain[0]` is safe: `parseChain` refuses an empty array.
  const leaf = chain[0] as X509Certificate;

  if (isSelfSigned(leaf))
    return { outcome: 'rejected', reason: 'self-signed-leaf' };

  for (const certificate of chain) {
    if (!isTemporallyValid(certificate, now)) {
      return { outcome: 'rejected', reason: 'certificate-expired' };
    }
    if (
      anchors.certificates.some((anchor) => anchor.raw.equals(certificate.raw))
    ) {
      return { outcome: 'rejected', reason: 'anchor-in-chain' };
    }
    if (!hasOnlyKnownCriticalExtensions(certificate)) {
      return { outcome: 'rejected', reason: 'broken-link' };
    }
  }

  for (let index = 0; index < chain.length - 1; index += 1) {
    const child = chain[index] as X509Certificate;
    const parent = chain[index + 1] as X509Certificate;
    // An intermediate that is not a CA cannot issue: without this, a leaf
    // certificate legitimately issued under the anchor could be used to mint
    // certificates for any signer.
    if (parent.ca !== true)
      return { outcome: 'rejected', reason: 'broken-link' };
    if (!isIssuedBy(child, parent))
      return { outcome: 'rejected', reason: 'broken-link' };
    if (!allowsPathBelow(parent, chain.slice(1, index + 1))) {
      return { outcome: 'rejected', reason: 'broken-link' };
    }
  }

  const top = chain[chain.length - 1] as X509Certificate;
  const anchored = anchors.certificates.some(
    (anchor) =>
      anchor.ca === true &&
      isTemporallyValid(anchor, now) &&
      isIssuedBy(top, anchor) &&
      hasOnlyKnownCriticalExtensions(anchor) &&
      allowsPathBelow(anchor, chain.slice(1))
  );
  if (!anchored) return { outcome: 'rejected', reason: 'no-path-to-anchor' };

  if (!hasEs256LeafKey(leaf))
    return { outcome: 'rejected', reason: 'unsupported-leaf-key' };

  // Applied to the LEAF only. The certificates above it are issuing
  // certificates: they correctly assert `keyCertSign` and need not assert
  // `digitalSignature`, so extending this up the chain would reject every
  // conforming PKI.
  if (!leafMaySign(leaf)) {
    return { outcome: 'rejected', reason: 'leaf-not-signing-capable' };
  }

  const refusal = leafRule?.(leaf);
  if (refusal !== undefined) return { outcome: 'rejected', reason: refusal };

  return {
    outcome: 'resolved',
    leaf,
    publicKeyPem: leaf.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString(),
  };
}
