import { z } from 'zod';

import {
  CLIENT_JWKS_URI_MAX_LENGTH,
  clientJwkSetSchema,
} from './client-jwk-set';

/**
 * Client ID Metadata Documents (CIMD): the rules QAuth applies to a document
 * and to the URL it names, free of the server (#604). The authorization path
 * (`helpers/cimd.ts` in the auth server), the CIMD validator of the developer
 * API and the `qauth cimd validate` command of the CLI all read a document
 * through them, so the three cannot drift. `cimd-findings.ts` turns them into
 * findings that say how to fix each problem.
 *
 * draft-ietf-oauth-client-id-metadata-document, read against -03 (#1178).
 */

/** The longest CIMD `client_id`, the bound the auth server puts on any `client_id`. */
export const CIMD_CLIENT_ID_MAX_LENGTH = 2048;

/**
 * The characters an RFC 3986 URI is made of (§2): printable ASCII without the
 * space and without `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|` and `}`. The
 * WHATWG parser leaves some of these in a query as they are, so the normal
 * form alone does not refuse them.
 */
const URI_CHARACTERS = /^[\x21\x23-\x3B\x3D\x3F-\x5B\x5D\x5F\x61-\x7A\x7E]*$/;

/**
 * Why a `client_id` is not a CIMD `client_id` QAuth fetches (CIMD -03 §3,
 * #1178), in the order {@link cimdClientIdProblem} checks:
 *
 * - `too_long`: longer than {@link CIMD_CLIENT_ID_MAX_LENGTH};
 * - `characters`: a character no URI holds (RFC 3986 §2), such as a space or `\`;
 * - `unparseable`: not an absolute URL;
 * - `not_https`: a scheme other than `https`;
 * - `not_normal_form`: the WHATWG parser would rewrite it (an upper-case
 *   scheme or host, the default port `:443`, a dot segment, an empty userinfo,
 *   a character it percent-encodes): the client SHOULD normalise its URL and
 *   the authorization server MUST NOT;
 * - `userinfo`: a user name or a password;
 * - `no_path`: no path other than `/`;
 * - `fragment`: a fragment, an empty `#` included.
 */
export type CimdClientIdProblem =
  | 'too_long'
  | 'characters'
  | 'unparseable'
  | 'not_https'
  | 'not_normal_form'
  | 'userinfo'
  | 'no_path'
  | 'fragment';

/**
 * Why `clientId` is not a CIMD `client_id`, or `undefined` when it is one: an
 * absolute https URL with a path, exactly the URL QAuth fetches, so the
 * document's own `client_id` can be compared with it as a string and no two
 * `client_id` strings ever reach the same document.
 *
 * The length and the character set are checked BEFORE the parse: `new URL()`
 * is quadratic in the distinct non-ASCII characters of a host, and the auth
 * server runs this for every unknown `client_id`.
 */
export function cimdClientIdProblem(
  clientId: string
): CimdClientIdProblem | undefined {
  if (clientId.length > CIMD_CLIENT_ID_MAX_LENGTH) return 'too_long';
  if (!URI_CHARACTERS.test(clientId)) return 'characters';
  let parsed: URL;
  try {
    parsed = new URL(clientId);
  } catch {
    return 'unparseable';
  }
  if (parsed.protocol !== 'https:') return 'not_https';
  if (parsed.href !== clientId) return 'not_normal_form';
  if (parsed.username !== '' || parsed.password !== '') return 'userinfo';
  // A metadata document lives at a specific path, not a bare origin.
  if (parsed.pathname === '' || parsed.pathname === '/') return 'no_path';
  // The parser keeps an empty fragment, so the string is checked.
  if (clientId.includes('#')) return 'fragment';
  return undefined;
}

/**
 * CIMD metadata document shape. Mirrors the RFC 7591 client-metadata
 * vocabulary; the draft requires `client_id` and reuses 7591 field names.
 * We require the three fields the issue calls out (`client_id`,
 * `client_name`, `redirect_uris`) and accept the common optional subset.
 * Unknown fields are stripped (Zod default), per RFC 7591 §3.2 "servers
 * MUST ignore unrecognized metadata".
 */
export const cimdDocumentSchema = z.object({
  client_id: z.string().min(1).max(2048),
  client_name: z.string().min(1).max(255),
  redirect_uris: z.array(z.string().min(1).max(2048)).min(1).max(20),
  /**
   * OpenID Connect RP-Initiated Logout 1.0 §3.1 (#675): where the end-session
   * route may send the browser after a logout. Bounded like `redirect_uris`,
   * but never at the cost of the document: the field is optional and newer
   * than the documents already served, so one that is not a list of at most
   * 20 bounded strings reads as absent, as does one with an entry the redirect
   * URI rule refuses (at materialisation). Absent ⇒ `[]` ⇒ never redirect.
   */
  post_logout_redirect_uris: z
    .array(z.string().min(1).max(2048))
    .max(20)
    .optional()
    .catch(undefined),
  /**
   * OpenID Connect Back-Channel Logout 1.0 §2.2 (#624): where QAuth POSTs a
   * logout token when a session of the client ends. Tolerated like
   * `post_logout_redirect_uris`: a value that is not a bounded string, whose
   * form `backchannelLogoutUriProblem` refuses, or whose host the egress
   * client refuses (checked when the document is fetched) reads as absent,
   * and the client gets no logout token.
   */
  backchannel_logout_uri: z
    .string()
    .min(1)
    .max(2048)
    .optional()
    .catch(undefined),
  /** Back-Channel Logout 1.0 §2.2: the client needs `sid` in the logout token. */
  backchannel_logout_session_required: z.boolean().optional().catch(undefined),
  scope: z.string().max(2048).optional(),
  /**
   * RFC 7591 §2 tolerance: `grant_types` / `response_types` /
   * `token_endpoint_auth_method` accept ANY string values, not just the ones
   * QAuth implements. A CIMD document describes the client's capabilities
   * across every AS it talks to (e.g. claude.ai declares
   * `urn:ietf:params:oauth:grant-type:jwt-bearer`), so an unknown value is
   * not an error — rejecting the whole document over it breaks interop.
   * Materialisation (`toCimdClientInsert`) intersects with what QAuth
   * supports and fails only when nothing usable remains.
   */
  grant_types: z.array(z.string().min(1).max(128)).max(16).optional(),
  response_types: z.array(z.string().min(1).max(64)).max(8).optional(),
  /**
   * RFC 7591 §2. CIMD -03 §5 marks it NOT RECOMMENDED and reads it only
   * where {@link token_endpoint_auth_methods_supported} is absent; when both
   * are present it must be one of that list.
   */
  token_endpoint_auth_method: z.string().min(1).max(64).optional(),
  /**
   * OpenID Connect RP Metadata Choices 1.0 §2 (CIMD -03 §5, #1178): every
   * client authentication method the client can use, which QAuth recognises
   * without implementing the rest of RP Metadata Choices and picks from
   * ({@link cimdTokenEndpointAuthMethod}). Not tolerated as the logout fields
   * are: a value that is not a non-empty list of bounded strings refuses the
   * document, a terminal failure (-03 §6.1). Read as absent, it would make a
   * client that asked for `private_key_jwt` a public one.
   */
  token_endpoint_auth_methods_supported: z
    .array(z.string().min(1).max(64))
    .min(1)
    .max(16)
    .optional(),
  client_uri: z.string().max(2048).optional(),
  logo_uri: z.string().max(2048).optional(),
  tos_uri: z.string().max(2048).optional(),
  policy_uri: z.string().max(2048).optional(),
  /**
   * QAuth extension metadata (ADR-007 §2): the document declares itself an
   * autonomous AI-agent client. Unknown metadata fields are normally stripped
   * (RFC 7591 §3.2), so we accept this one explicitly to recognise the
   * indicator. Defaults to a standard (non-agent) client when absent.
   * Persisted to `oauth_clients.is_agent`; nothing is gated on it yet.
   *
   * TRUST: this is self-asserted, unverified client input — it comes from the
   * client's own externally-fetched metadata document, not anything the AS
   * established. The CIMD url==client_id binding authenticates *which* URL the
   * document belongs to, NOT the truthfulness of `is_agent`. Later gating must
   * treat it as untrusted (verify, don't trust) and default-deny, since a
   * client can also *omit* it to dodge agent-specific controls.
   */
  is_agent: z.boolean().optional(),
  /**
   * RFC 7591 §2 inline JWK Set (CIMD §6.2, #384). A CIMD client has no shared
   * secret with the AS — there was never a registration in which to issue one —
   * so publishing PUBLIC signature-verification keys in the metadata document
   * is the only way it can be a CONFIDENTIAL client. Together with
   * `token_endpoint_auth_method: 'private_key_jwt'` it upgrades the
   * materialised row from public to assertion-authenticated.
   *
   * TRUST: like every other field here this is self-asserted. What makes it
   * usable is the CIMD binding, not the field: the document was fetched from
   * the client_id URL over the SSRF-guarded https path and its own `client_id`
   * had to equal that URL byte-for-byte, so "the party controlling this URL
   * holds these keys" is exactly what it establishes — and that is precisely
   * the claim `private_key_jwt` needs. It confers no privilege beyond
   * authenticating as that URL: scopes stay empty, `is_agent` stays untrusted,
   * and `max_agent_mode` / `environment` remain operator-set.
   */
  jwks: clientJwkSetSchema.optional(),
  /**
   * RFC 7591 §2 `jwks_uri` — the by-reference alternative to {@link jwks},
   * dereferenced only through the SSRF-guarded fetcher and only for an
   * already-resolved client. Mutually exclusive with `jwks`; a document
   * carrying both is rejected at materialisation.
   */
  jwks_uri: z.string().min(1).max(CLIENT_JWKS_URI_MAX_LENGTH).optional(),
});

export type CimdDocument = z.infer<typeof cimdDocumentSchema>;

/** RFC 8693 token exchange, the one grant type of a URN QAuth admits from a document. */
export const CIMD_TOKEN_EXCHANGE_GRANT_TYPE =
  'urn:ietf:params:oauth:grant-type:token-exchange';

/** The grant types a CIMD client may hold: the materialised row's subset of the `grant_type` enum. */
export type CimdGrantType =
  | 'authorization_code'
  | 'refresh_token'
  | 'client_credentials'
  | typeof CIMD_TOKEN_EXCHANGE_GRANT_TYPE;

/**
 * The grant types QAuth keeps from a document. RFC 8693 token exchange stays
 * only for a confidential client; `jwt-bearer` and `device_code` are out (see
 * `SUPPORTED_CIMD_GRANT_TYPES` in the auth server's `helpers/cimd.ts` for why
 * each is in or out).
 */
export const SUPPORTED_CIMD_GRANT_TYPES: readonly CimdGrantType[] = [
  'authorization_code',
  'refresh_token',
  'client_credentials',
  CIMD_TOKEN_EXCHANGE_GRANT_TYPE,
];

/** Whether `value` is a grant type QAuth keeps from a document. */
export function isSupportedCimdGrantType(
  value: string
): value is CimdGrantType {
  return (SUPPORTED_CIMD_GRANT_TYPES as readonly string[]).includes(value);
}

/**
 * The token endpoint authentication methods QAuth accepts from a CIMD client.
 * Every method built on a shared secret is out (CIMD -03 §4.1): a document is
 * public, so there was never a place to agree on one.
 */
export type CimdAuthMethod = 'none' | 'private_key_jwt';

/**
 * A realm's CIMD domain trust policy (`registration.cimd` of its policies,
 * #534, #696): its `trustPolicy`, `trustedDomains` and `deniedDomains`.
 */
export interface CimdTrustPolicy {
  readonly trustPolicy: 'accept-any-https' | 'allowlist';
  readonly trustedDomains: readonly string[];
  readonly deniedDomains: readonly string[];
}

/**
 * `host` without its trailing dots, in time linear in its length: a host is
 * caller input here, and a `/\.+$/` replace is quadratic on a long run of dots
 * that does not end the string.
 */
function withoutTrailingDots(host: string): string {
  let end = host.length;
  while (end > 0 && host.charCodeAt(end - 1) === 0x2e) end -= 1;
  return host.slice(0, end);
}

/** Whether `host` (in lower case) is `entry`, or a subdomain of it for a `*.` entry. */
function hostMatches(host: string, entry: string): boolean {
  if (entry.startsWith('*.')) {
    const suffix = entry.slice(1); // ".example.com"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === entry;
}

/**
 * Whether a realm's trust policy refuses a CIMD `client_id` URL's host:
 * `denied` when the deny list names it, whatever the policy and the allow list
 * say; `not_trusted` when the policy is `allowlist` and the allow list does not
 * name it (an empty list trusts no host); `undefined` when the realm accepts
 * it. The host is compared in lower case and without the trailing dots of a
 * fully qualified name: `evil.example.` names the same host as `evil.example`.
 */
export function cimdHostRefusal(
  host: string,
  policy: CimdTrustPolicy
): 'denied' | 'not_trusted' | undefined {
  const h = withoutTrailingDots(host.toLowerCase());
  if (policy.deniedDomains.some((entry) => hostMatches(h, entry)))
    return 'denied';
  if (policy.trustPolicy === 'accept-any-https') return undefined;
  if (!policy.trustedDomains.some((entry) => hostMatches(h, entry)))
    return 'not_trusted';
  return undefined;
}
