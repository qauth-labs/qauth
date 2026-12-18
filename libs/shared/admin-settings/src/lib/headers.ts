/**
 * The security headers as the admin console shows them (#695, ADR-020 §5):
 * fixed in the auth server's security-headers plugin, listed read-only.
 * Generated from the plugin (`apps/auth-server/src/app/plugins/security-headers-metadata.ts`),
 * never edited by hand.
 */

/** One header the auth server sets on every answer. */
export interface SecurityHeaderEntry {
  /** The header name, in lower case: `strict-transport-security`. */
  readonly name: string;
  /**
   * Its value with the deployment keys' defaults; a per-answer nonce reads
   * `'nonce-<per-answer>'`.
   */
  readonly value: string;
  /** The deployment keys that change it; empty for a header fixed in code. */
  readonly deploymentKeys: readonly string[];
}

/** The generated file. */
export interface SecurityHeadersFile {
  readonly description: string;
  /** Every header, in name order. */
  readonly headers: readonly SecurityHeaderEntry[];
}
