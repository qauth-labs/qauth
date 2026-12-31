import {
  SSF_PATHS,
  SSF_POLL_METHOD,
  SSF_PUSH_METHOD,
  SSF_SPEC_VERSION,
} from './constants';

/**
 * Transmitter Configuration Metadata (SSF 1.0 §7.1), served at
 * `/.well-known/ssf-configuration` (§7.2).
 *
 * Every URL is built from the realm's issuer, never from the request, as
 * QAuth's other discovery documents are (ADR-019 Decision 1). The issuer is
 * the `iss` of every SET the realm's transmitter signs, which §7.1 requires.
 */
export interface TransmitterMetadata {
  readonly spec_version: string;
  readonly issuer: string;
  readonly jwks_uri: string;
  readonly delivery_methods_supported: readonly string[];
  readonly configuration_endpoint: string;
  readonly status_endpoint: string;
  readonly add_subject_endpoint: string;
  readonly remove_subject_endpoint: string;
  readonly verification_endpoint: string;
  readonly authorization_schemes: ReadonlyArray<{ readonly spec_urn: string }>;
  readonly default_subjects: 'ALL' | 'NONE';
  /**
   * The reference endpoint of hybrid tokens' detached post-quantum signatures
   * (QAuth's ADR-022 §2), named while the issuer signs hybrid tokens. Not an
   * SSF member: a receiver that does not know it ignores it.
   */
  readonly pqc_signature_endpoint?: string;
  /**
   * The carrier versions (`pqc_ver`) of the realm's hybrid Security Event
   * Tokens (QAuth's ADR-018 §3 and ADR-022 §5), named while the issuer signs
   * them hybrid. Not an SSF member either.
   */
  readonly pqc_ver_values_supported?: readonly string[];
}

/** What the transmitter metadata names beside the SSF members. */
export interface TransmitterMetadataOptions {
  /**
   * The URL of the reference endpoint of hybrid tokens' post-quantum
   * signatures, published as `pqc_signature_endpoint` (ADR-022 §2). Absent
   * while the issuer signs no hybrid token.
   */
  readonly pqcSignatureEndpoint?: string;
  /**
   * The `pqc_ver` values of the hybrid SETs the transmitter signs, published
   * as `pqc_ver_values_supported` (ADR-022 §5, #1235). Absent while it signs
   * none.
   */
  readonly pqcVersionsSupported?: readonly string[];
}

const SLASH = 0x2f;

/**
 * The issuer without trailing `/`s, the base of every URL the metadata names.
 *
 * A scan from the end, not `replace(/\/+$/, '')`: that pattern backtracks
 * quadratically on a long run of `/` that does not end the string.
 */
export function issuerBase(issuer: string): string {
  let end = issuer.length;
  while (end > 0 && issuer.charCodeAt(end - 1) === SLASH) end -= 1;
  return issuer.slice(0, end);
}

/** The address a poll stream's receiver polls: its own on the realm's issuer (SSF 1.0 §6.1.2). */
export function pollEndpoint(issuer: string, streamId: string): string {
  return `${issuerBase(issuer)}${SSF_PATHS.poll}/${streamId}`;
}

/**
 * The transmitter metadata of a realm.
 *
 * - Push (RFC 8935) and poll (RFC 8936) delivery.
 * - Receivers authenticate with an OAuth 2.0 access token (`urn:ietf:rfc:6749`)
 *   that carries the `ssf:stream` scope.
 * - `default_subjects` is `NONE`: a stream receives events only about the
 *   subjects its receiver adds.
 * - `jwks_uri` is the transmitter's own JWKS, which holds only the SET keys,
 *   not the realm JWKS of the token keys (#865).
 *
 * @param issuer - The realm's issuer.
 * @param options - The members beside the SSF ones.
 */
export function buildTransmitterMetadata(
  issuer: string,
  options: TransmitterMetadataOptions = {}
): TransmitterMetadata {
  const base = issuerBase(issuer);
  return {
    spec_version: SSF_SPEC_VERSION,
    // The realm's issuer as stored: the signer writes the same value as `iss`.
    issuer,
    jwks_uri: `${base}${SSF_PATHS.jwks}`,
    delivery_methods_supported: [SSF_PUSH_METHOD, SSF_POLL_METHOD],
    configuration_endpoint: `${base}${SSF_PATHS.stream}`,
    status_endpoint: `${base}${SSF_PATHS.status}`,
    add_subject_endpoint: `${base}${SSF_PATHS.addSubject}`,
    remove_subject_endpoint: `${base}${SSF_PATHS.removeSubject}`,
    verification_endpoint: `${base}${SSF_PATHS.verify}`,
    authorization_schemes: [{ spec_urn: 'urn:ietf:rfc:6749' }],
    default_subjects: 'NONE',
    ...(options.pqcSignatureEndpoint === undefined
      ? {}
      : { pqc_signature_endpoint: options.pqcSignatureEndpoint }),
    ...(options.pqcVersionsSupported === undefined
      ? {}
      : { pqc_ver_values_supported: [...options.pqcVersionsSupported] }),
  };
}
