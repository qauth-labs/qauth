/**
 * The security headers as the admin console shows them (#695, ADR-020 §5):
 * the headers are fixed, set by `security-headers.ts` on every answer of the
 * auth server, and the console lists them read-only. The console cannot import
 * the auth server, so it imports this file from
 * `@qauth-labs/shared-admin-settings`, as it does the permission catalog.
 *
 * Generated, never edited by hand: `pnpm nx test auth-server -- -u` rewrites
 * it from the headers the plugin sets on an answer with the keys' defaults,
 * and `security-headers-metadata.test.ts` fails while the committed file
 * differs. It stays plain `JSON.stringify` output, which `.oxfmtrc.json`
 * leaves alone.
 */

/** The generated file, from the repository root. */
export const SECURITY_HEADERS_METADATA_PATH =
  'libs/shared/admin-settings/src/lib/security-headers.json';

/** What a per-answer nonce reads as in the file: it is new on every answer. */
export const NONCE_PLACEHOLDER = "'nonce-<per-answer>'";

/**
 * The deployment keys that change a header, by header name. Every other header
 * is fixed in code.
 */
export const SECURITY_HEADER_KEYS: Readonly<Record<string, readonly string[]>> =
  {
    'strict-transport-security': [
      'SECURITY_HSTS_ENABLED',
      'SECURITY_HSTS_MAX_AGE',
    ],
  };

/** Headers of an answer that are not security headers: the transport's own. */
const NOT_SECURITY_HEADERS = new Set([
  'connection',
  'content-length',
  'content-type',
  'date',
  'keep-alive',
  'transfer-encoding',
]);

/** The file's content: the shape `SecurityHeadersFile` of `@qauth-labs/shared-admin-settings` declares. */
export interface SecurityHeadersMetadata {
  readonly description: string;
  readonly headers: ReadonlyArray<{
    readonly name: string;
    readonly value: string;
    readonly deploymentKeys: readonly string[];
  }>;
}

/**
 * The metadata of the headers of one answer, in name order: every header but
 * the transport's own, each nonce replaced by {@link NONCE_PLACEHOLDER}.
 */
export function securityHeadersMetadata(
  headers: Readonly<
    Record<string, string | number | readonly string[] | undefined>
  >
): SecurityHeadersMetadata {
  return {
    description:
      'The security headers the auth server sets on every answer, with the defaults of the deployment keys that change one; the admin console shows them read-only (ADR-020 §5). Generated from apps/auth-server/src/app/plugins/security-headers.ts; never edited by hand.',
    headers: Object.entries(headers)
      .filter(
        (entry): entry is [string, string | number | readonly string[]] =>
          entry[1] !== undefined &&
          !NOT_SECURITY_HEADERS.has(entry[0].toLowerCase())
      )
      .map(([name, value]) => ({
        name: name.toLowerCase(),
        value: (Array.isArray(value)
          ? value.join(', ')
          : String(value)
        ).replace(/'nonce-[A-Za-z0-9+/=_-]+'/g, NONCE_PLACEHOLDER),
        deploymentKeys: [...(SECURITY_HEADER_KEYS[name.toLowerCase()] ?? [])],
      }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
  };
}

/** The file's text: `JSON.stringify` output with a final newline, as the other generated metadata. */
export function securityHeadersMetadataText(
  headers: Parameters<typeof securityHeadersMetadata>[0]
): string {
  return `${JSON.stringify(securityHeadersMetadata(headers), null, 2)}\n`;
}
