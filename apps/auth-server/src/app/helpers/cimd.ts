import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import {
  type EgressError,
  isEgressError,
} from '@qauth-labs/fastify-plugin-egress';
import { InvalidClientError } from '@qauth-labs/shared-errors';
import {
  backchannelLogoutUriProblem,
  type CimdAuthMethod,
  cimdAuthMethodFindings,
  cimdClientFindings,
  cimdClientIdProblem,
  type CimdDocument,
  cimdDocumentFindings,
  type CimdDocumentRuleOptions,
  cimdDocumentSchema,
  type CimdGrantType,
  cimdHostRefusal,
  type CimdRuleFinding,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { env } from '../../config/env';
import { checkBackchannelLogoutDestination } from './backchannel-logout-destination';
import type { CimdPolicy } from './cimd-policy';
import { egressGet } from './egress-get';
import { allowedRedirectUriSchemes } from './oauth-redirect';

/**
 * Client ID Metadata Documents (CIMD) resolver.
 *
 * draft-ietf-oauth-client-id-metadata-document-00 + MCP Authorization rev
 * 2025-11-25. A CIMD `client_id` is itself an HTTPS URL; the authorization
 * server fetches the JSON document at that URL on demand instead of looking
 * up a persisted registration record. Client-resolution priority is
 * therefore: pre-registered (DB) → CIMD (URL client_id) → RFC 7591 DCR
 * (fallback) → manual.
 *
 * Security-critical invariants enforced here:
 *   - The document is fetched through the egress client ({@link egressGet}:
 *     https-only, no redirects, DNS-pinned IP validation) — CIMD §6. The
 *     `client_id` is the client's own URL, so the fetch has `source: client`
 *     and the deployment allowlist never applies to it (ADR-019 Decision 8).
 *     A metadata document on a private address is unreachable.
 *   - `client_id` inside the document MUST equal the URL it was fetched
 *     from, byte-for-byte. This binds the document to its own URL and
 *     prevents a document hosted at URL A from claiming to be client B.
 *   - The authorization request's `redirect_uri` MUST be one of the
 *     document's `redirect_uris` (exact match — no wildcards; only the port
 *     of a loopback redirect may differ, RFC 8252 §7.3 — see
 *     `redirectUriMatchesRegistered`).
 *   - The realm's domain trust policy (`registration.cimd` of its
 *     policies, #534) gates which hosts may act as CIMD clients of the realm
 *     at all, and its switch whether a URL `client_id` is one at all.
 *
 * Read against `-03` (2026-11-02) ahead of the `-00` pin, #1178; the pin log's
 * CIMD row note in `docs/spec-pin-log.md` says what `-03` changed and where
 * QAuth stands on each change:
 *   - the token endpoint authentication method comes from
 *     `token_endpoint_auth_methods_supported` ({@link cimdTokenEndpointAuthMethod});
 *   - a `client_id` that is not exactly the URL QAuth fetches is refused,
 *     never normalised ({@link isCimdClientId});
 *   - a fetch that fails for a reason that may pass (a network error, a
 *     timeout, a `429` or `5xx`) is a transient failure: the last valid copy
 *     of the document keeps serving, and without one the request is answered
 *     `503` ({@link CimdTransientFailure}). Every other failure is terminal,
 *     but a host with an address that is not public is answered as one that
 *     does not resolve ({@link CimdAddressFailure}).
 *
 * A resolved CIMD client is stored as a row, because codes, tokens and consents
 * refer to one. It is a copy of the document, not a registration: how many new
 * ones a domain can add is bounded (`cimd-new-clients.ts`), and one that never
 * obtains a token is deleted after a day (`jobs/purge-expired.ts`).
 */

/**
 * Cache key namespace for stored CIMD documents in Redis. A cached document
 * is the schema's output, so a copy written before the schema read a field
 * lacks it. `03` names the reading of draft -03 (#1178): a copy cached before
 * it has no `token_endpoint_auth_methods_supported`, and read back it would
 * make a client that offers `private_key_jwt` only in that list a public one
 * until it expired. Copies under the old namespace are never read again.
 */
const CIMD_CACHE_PREFIX = 'cimd:doc:03:';

/**
 * Cache key namespace for the last valid copy of a document, which outlives
 * the copy above by `CIMD_CACHE_MAX_TTL` so that a transient failure of the
 * fetch that would have refreshed it does not discard it (CIMD -03 §6.1,
 * #1178). Read only when that fetch failed transiently; deleted by a terminal
 * failure.
 */
const CIMD_LAST_VALID_PREFIX = 'cimd:last:';

/**
 * `Retry-After`, in seconds, of a request refused because a client's metadata
 * document could not be fetched now and no valid copy of it was kept (CIMD
 * -03 §6.1, #1178).
 */
export const CIMD_TRANSIENT_RETRY_AFTER_SECONDS = 10;

/**
 * A fetch of a client's metadata document that failed for a reason that may
 * pass, with no valid copy of the document to serve instead (CIMD -03 §6.1,
 * #1178): a network error or a timeout, a `429` or `5xx` answer, or the egress
 * client too busy to make the call. It is not the client's fault, so it
 * neither refuses the client nor revokes anything: the token endpoint answers
 * `503`, and so does the authorization endpoint, on the issuer.
 *
 * No `statusCode`: callers turn it into a `TemporarilyUnavailableError`.
 */
export class CimdTransientFailure extends Error {
  readonly detail: string;

  constructor(detail: string) {
    super('CIMD document temporarily unavailable');
    this.detail = detail;
    this.name = 'CimdTransientFailure';
    Object.setPrototypeOf(this, CimdTransientFailure.prototype);
  }
}

/**
 * A metadata document that was not fetched because its host has an address that
 * is not public. The caller answers it exactly as a host that does not resolve,
 * a {@link CimdTransientFailure}, and like one only when no valid copy of the
 * document is kept; only the event says which it was.
 */
export class CimdAddressFailure extends CimdTransientFailure {
  constructor(detail: string) {
    super(detail);
    this.name = 'CimdAddressFailure';
    Object.setPrototypeOf(this, CimdAddressFailure.prototype);
  }
}

/**
 * The terminal failure of a document whose own `client_id` is not the URL it
 * was fetched from (CIMD -03 §6.1, #1178): the one failure after which the
 * client's outstanding refresh tokens are revoked (`resolveClient`).
 */
export class CimdClientIdMismatchError extends InvalidClientError {
  constructor() {
    super('CIMD client_id does not match the document URL');
    this.name = 'CimdClientIdMismatchError';
    Object.setPrototypeOf(this, CimdClientIdMismatchError.prototype);
  }
}

/**
 * CIMD metadata document shape (#604 moved it to `@qauth-labs/shared-validation`,
 * where the CIMD validator of the developer API and the CLI reads it too).
 * Mirrors the RFC 7591 client-metadata vocabulary; unknown fields are
 * stripped, per RFC 7591 §3.2 "servers MUST ignore unrecognized metadata".
 */
export { cimdDocumentSchema };
export type { CimdAuthMethod, CimdDocument, CimdGrantType };

/**
 * RFC 8693 token exchange (#381) is admitted here for the same reason it is
 * admitted on DCR: the grant records only that the client MAY attempt an
 * exchange, and the exchange itself requires a valid subject token the client
 * already holds, preserves-or-narrows its scope and audience, and clamps any
 * reserved `agent:*` scope to the OPERATOR-set `max_agent_mode` — which CIMD
 * materialisation deliberately never sets. CIMD is the primary
 * client-registration path for MCP clients, so leaving the grant off it left
 * ADR-007 §2's whole delegation surface unreachable through the path the
 * project positions first.
 *
 * `client_credentials` is admitted for a document that registers a key set
 * for `private_key_jwt`, but its tokens name no user, and the document's host,
 * not the operator, chose the grant. So the token endpoint issues a CIMD client
 * nothing on it until the operator lists the scopes it may get as itself, in
 * the seed manifest's `cimd_clients` entry (`client_credentials_scopes`,
 * #956); materialisation never writes that list.
 *
 * `urn:ietf:params:oauth:grant-type:jwt-bearer` stays OUT, matching DCR: its
 * capability depends on an operator-set issuer allowlist a CIMD document
 * cannot reach, so accepting it would advertise something the client can never
 * use.
 *
 * `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628, #659) stays OUT
 * too, matching DCR: a document's host would start device authorizations no
 * operator or developer answers for, the remote phishing of RFC 8628 §5.4. The
 * device authorization endpoint refuses a CIMD client outright.
 *
 * The list is `SUPPORTED_CIMD_GRANT_TYPES` in `@qauth-labs/shared-validation`
 * (#604); `cimdClientFindings` applies it.
 */

/**
 * Insert payload for a materialised CIMD client. The auth-code,
 * refresh-token, and audit-log tables all carry a NOT-NULL foreign key to
 * `oauth_clients.id`, so a CIMD client must be backed by a real row before a
 * code/token can be issued for it. We therefore idempotently upsert a row
 * keyed by (realm_id, client_id) — see `upsertCimdClient`. This is NOT open
 * registration: the row is keyed by the (validated, SSRF-checked) URL, so
 * re-resolving the same client_id updates one row instead of creating new
 * ones; there is no record to spam.
 */
export interface CimdClientInsert {
  realmId: string;
  clientId: string;
  clientSecretHash: string;
  name: string;
  description: string;
  redirectUris: string[];
  /** OpenID Connect RP-Initiated Logout 1.0 §3.1 (#675); `[]` = never redirect. */
  postLogoutRedirectUris: string[];
  /**
   * OpenID Connect Back-Channel Logout 1.0 §2.2 (#624); `null` = no logout
   * token. `upsertCimdClient` stores it with `client` as its source, so the
   * egress allowlist never opens it.
   */
  backchannelLogoutUri: string | null;
  backchannelLogoutSessionRequired: boolean;
  grantTypes: CimdGrantType[];
  responseTypes: 'code'[];
  /**
   * The method {@link cimdTokenEndpointAuthMethod} picks from the document
   * (CIMD -03 §5, #1178): `'private_key_jwt'` when the document offers it
   * (it must then publish exactly one of `jwks` / `jwks_uri`, #384), else
   * `'none'` (public, PKCE-only), which is also what a document naming no
   * method gets.
   */
  tokenEndpointAuthMethod: CimdAuthMethod;
  /**
   * The client's PUBLIC assertion-signing keys, carried over from the metadata
   * document. NULL unless {@link tokenEndpointAuthMethod} resolved to
   * `private_key_jwt` — a key set is persisted only when it is actually the
   * client's authentication mechanism, so a stray `jwks` on a public client is
   * dropped rather than lying dormant in the row.
   */
  jwks: { keys: Record<string, unknown>[] } | null;
  /** By-reference form of the above; at most one of the two is ever non-null. */
  jwksUri: string | null;
  requirePkce: true;
  enabled: true;
  developerId: null;
  /**
   * Never operator-provisioned (ANT-2026-O8U3P920): the client's own host
   * wrote the redirect URIs, so authorization errors are shown on the issuer
   * rather than redirected. Pinned here for a new row; `upsertCimdClient`
   * leaves the column out of its conflict set.
   */
  provisionedByOperator: false;
  /**
   * No ID-JAG target (ADR-011, #434): which foreign authorization servers and
   * MCP servers a client may name in an ID-JAG is the operator's decision,
   * made in the seed manifest, and a document cannot make it. Pinned for a new
   * row; `upsertCimdClient` leaves the column out of its conflict set.
   */
  idJagTargets: [];
  /**
   * No agent type it may start (ADR-014 §11, #1687): a document cannot list
   * one. Pinned for a new row; `upsertCimdClient` leaves the column out of its
   * conflict set.
   */
  spawnAllowlist: [];
  /**
   * No right of an agent type (ADR-014 §5, #1701): a document cannot register
   * one. Pinned for a new row; `upsertCimdClient` leaves the column out of its
   * conflict set.
   */
  registeredRights: Record<string, never>;
  /**
   * No resource to report about (ADR-014 §7, #1678): a document cannot name one.
   * Pinned for a new row; `upsertCimdClient` leaves the column out of its conflict
   * set.
   */
  eventAudiences: null;
  /**
   * Not DPoP-bound (RFC 9449 §5.2, #480): only the seed manifest marks a
   * client as always using DPoP, and a document cannot. Pinned for a new row;
   * `upsertCimdClient` leaves the column out of its conflict set, so an
   * operator's setting survives a re-resolution.
   */
  dpopBoundAccessTokens: false;
  /**
   * No admin-set verified domain (ADR-019 Decision 6, #593): a CIMD client's
   * verified domain is the host of its client id URL, which the display reads
   * instead. Pinned for a new row; `upsertCimdClient` leaves the column out of
   * its conflict set.
   */
  verifiedDomain: null;
  scopes: string[];
  /** ADR-007 §2 agent classification, mirrored from the metadata document. */
  isAgent: boolean;
  // NOTE (#184): no `maxAgentMode` here, by design. The agent scope-mode cap
  // is operator-set server state and MUST NOT be self-asserted via a CIMD
  // document. A CIMD client therefore defaults to a NULL cap (the DB column
  // default) — deny-by-default — so it can hold no `agent:*` scope until an
  // operator provisions a cap out of band. This is the epic #181 requirement:
  // never trust the client's own document for an escalation control.
  //
  // NOTE (ADR-008 §4, #196): likewise NO `environment` here, by design. The
  // environment policy profile is OPERATOR-SET and MUST NOT be self-asserted via
  // a CIMD document. `cimdDocumentSchema` defines no `environment` field (and
  // strips unknowns per RFC 7591 §3.2), so a document cannot declare itself
  // `development`. A CIMD client therefore takes the DB column's `production`
  // default — the strictest profile — until an operator widens it out of band.
  metadata: Record<string, unknown>;
}

/**
 * Whether a `client_id` is CIMD-formatted: an absolute https URL with a
 * non-root path component (the draft requires a path so a bare origin like
 * `https://example.com` is not mistaken for a metadata URL). Anything that
 * is not a parseable https URL with a path is treated as an opaque,
 * pre-registered client_id.
 *
 * CIMD -03 §3 (#1178): no userinfo, no fragment (an empty `#` included), no
 * dot segments, and a path other than `/`. The client SHOULD normalise its
 * URL (RFC 3986 §6.2.2, §6.2.3) and the authorization server MUST NOT, so
 * the `client_id` must already be exactly the URL QAuth fetches: one the
 * WHATWG parser would rewrite (an upper-case scheme or host, the default port
 * `:443`, a dot segment, an empty userinfo, a character it percent-encodes)
 * is refused rather than fetched under another name. The document's own
 * `client_id` is then compared with it as a string, and the URL fetched is the
 * same string, so no two `client_id` strings ever reach the same document.
 *
 * The length and the character set are checked BEFORE the parse. This runs
 * for every unknown `client_id`, including one from an HTTP Basic header or a
 * client assertion that no request schema bounded, and `new URL()` is
 * quadratic in the distinct non-ASCII characters of a host. A CIMD `client_id`
 * is an ASCII URL no longer than `OAUTH_CLIENT_ID_MAX_LENGTH`, which is
 * also the document schema's own bound on it.
 */
export function isCimdClientId(clientId: string): boolean {
  // `cimdClientIdProblem` (#604) holds the rule, for the validator too; its
  // length bound is `OAUTH_CLIENT_ID_MAX_LENGTH`'s value.
  return cimdClientIdProblem(clientId) === undefined;
}

/** The first error of `findings`, thrown as authorization throws it: `invalid_client` with its reason. */
function throwFirstError(findings: readonly CimdRuleFinding[]): void {
  const error = findings.find((finding) => finding.severity === 'error');
  if (error !== undefined) throw new InvalidClientError(error.reason);
}

/**
 * The token endpoint authentication method of the client a document
 * describes (CIMD -03 §5, #1178), as `cimdAuthMethodFindings` in
 * `@qauth-labs/shared-validation` picks it (#604):
 *
 * - the methods are `token_endpoint_auth_methods_supported` when the document
 *   has it (RP Metadata Choices 1.0 §2), else the singular
 *   `token_endpoint_auth_method`, else `none`: never RFC 7591's
 *   `client_secret_basic` default;
 * - when both properties are present, the singular value must be one of the
 *   list;
 * - QAuth picks `private_key_jwt` when the client offers it, the stronger
 *   choice -03 §5.1 describes for `["none", "private_key_jwt"]`, and the
 *   document must then publish `jwks` or an https `jwks_uri`. Otherwise `none`.
 *   A method QAuth does not support is no error while another is left;
 * - a document that leaves QAuth no method it supports is refused, and the
 *   authorization and token endpoints answer `invalid_client`.
 *
 * @throws InvalidClientError for a document QAuth cannot take a method from
 */
export function cimdTokenEndpointAuthMethod(
  doc: Pick<
    CimdDocument,
    | 'token_endpoint_auth_methods_supported'
    | 'token_endpoint_auth_method'
    | 'jwks'
    | 'jwks_uri'
  >
): CimdAuthMethod {
  const { findings, method } = cimdAuthMethodFindings(doc);
  throwFirstError(findings);
  if (method === undefined) throw new InvalidClientError();
  return method;
}

/**
 * Whether a `client_id` is the identifier of a party QAuth trusts or is (CIMD
 * -03 §10.1, #1178): the realm's own issuer identifier, or, while ID-JAG is
 * on, an issuer the deployment trusts for ID-JAG assertions. Such a
 * `client_id` would make the `aud` of the client's ID tokens, or the `iss` of
 * its assertions, name that party, so it is refused before any fetch. Simple
 * string comparison (RFC 3986 §6.2.1), as -03 asks. `resolveClient` also
 * refuses the identifier of a protected resource registered in the realm.
 */
export function isConfusableCimdClientId(
  clientId: string,
  realmIssuer: string | null
): boolean {
  if (clientId === realmIssuer) return true;
  if (env.ID_JAG_ENABLED !== true) return false;
  // As the ID-JAG verifier reads its trust list (`resolveIssuerIdentifier`):
  // an entry without its trailing slash is the identifier `iss` is compared
  // with, so both spellings are refused.
  return env.ID_JAG_TRUSTED_ISSUERS.some(
    (entry) => clientId === entry || clientId === entry.replace(/\/$/, '')
  );
}

/**
 * Apply the realm's domain trust policy (`registration.cimd.trustPolicy`,
 * `trustedDomains` and `deniedDomains`, #534, #696) to a CIMD client_id URL
 * host, by `cimdHostRefusal` of `@qauth-labs/shared-validation` (#604). Throws
 * {@link InvalidClientError} when the host is not trusted. A denied host is
 * refused whatever the policy and the allowlist say, written with a trailing
 * dot or without. Runs AFTER the structural checks and BEFORE the document
 * cache, so a document another realm resolved never reaches a realm that does
 * not trust its host; it is a coarse-grained, operator-set gate, not a
 * security boundary on its own.
 */
export function enforceTrustPolicy(host: string, policy: CimdPolicy): void {
  const refusal = cimdHostRefusal(host, policy);
  if (refusal === 'denied') {
    throw new InvalidClientError('client_id host is on the CIMD denylist');
  }
  if (refusal === 'not_trusted') {
    throw new InvalidClientError(
      'client_id host is not in the CIMD trust allowlist'
    );
  }
}

/**
 * Parse `Cache-Control: max-age` / `Expires` from a response header map and
 * clamp to the configured min(default)/max bounds. Returns a TTL in
 * seconds. `no-store` / `no-cache` → 0 (do not cache).
 */
export function resolveCacheTtlSeconds(
  headers: Record<string, string>
): number {
  const cacheControl = headers['cache-control'];
  if (cacheControl) {
    const cc = cacheControl.toLowerCase();
    if (cc.includes('no-store') || cc.includes('no-cache')) return 0;
    const maxAge = /max-age\s*=\s*(\d+)/.exec(cc)?.[1];
    if (maxAge !== undefined) {
      const seconds = Number.parseInt(maxAge, 10);
      if (Number.isFinite(seconds)) {
        return Math.min(Math.max(seconds, 0), env.CIMD_CACHE_MAX_TTL);
      }
    }
  }

  const expires = headers['expires'];
  if (expires) {
    const expMs = Date.parse(expires);
    if (Number.isFinite(expMs)) {
      const ttl = Math.floor((expMs - Date.now()) / 1000);
      return Math.min(Math.max(ttl, 0), env.CIMD_CACHE_MAX_TTL);
    }
  }

  return Math.min(env.CIMD_CACHE_DEFAULT_TTL, env.CIMD_CACHE_MAX_TTL);
}

function cacheKey(clientId: string, prefix = CIMD_CACHE_PREFIX): string {
  // Hash the URL so the Redis key is bounded and free of reserved chars.
  return prefix + createHash('sha256').update(clientId).digest('hex');
}

/**
 * The options of the document rules on this node: the bare redirect URI
 * schemes the deployment lists (`REDIRECT_URI_CUSTOM_SCHEMES`, #774), without
 * any it may never list.
 */
export function cimdRuleOptions(): CimdDocumentRuleOptions {
  return {
    allowedRedirectSchemes: allowedRedirectUriSchemes(
      env.REDIRECT_URI_CUSTOM_SCHEMES
    ),
  };
}

/**
 * Map a validated CIMD document to the persistence insert payload.
 *
 * A CIMD client has no SHARED SECRET — the AS never registered it, so there was
 * no exchange in which to issue one — and it therefore defaults to public
 * (`token_endpoint_auth_method=none`, `requirePkce=true`). Since #384 it has a
 * second option: a document that publishes PUBLIC keys and asks for
 * `private_key_jwt` (CIMD §6.2 / RFC 7591 §2) materialises as a CONFIDENTIAL
 * client that authenticates by assertion. PKCE stays required either way.
 *
 * Scopes are intentionally left empty: the authorize route's deny-by-default
 * `filterRequestedScopes` then grants only what the realm/consent layer
 * permits, exactly as for an unknown-scope DCR client.
 *
 * `clientSecretHash` is a non-verifiable sentinel (the column is NOT NULL) in
 * BOTH cases. No `client_secret_post`/`basic` attempt can ever succeed against
 * a CIMD client: the public row is rejected for its `'none'` method and the
 * assertion row for its `'private_key_jwt'` method, before the sentinel is even
 * reached.
 */
export function toCimdClientInsert(
  realmId: string,
  clientId: string,
  doc: CimdDocument,
  sentinelSecretHash: string
): CimdClientInsert {
  // Every rule a document's client meets is `cimdClientFindings` (#604), the
  // rules the CIMD validator shows, run here on every resolution, cached
  // documents and rows already materialised from them included. Its first
  // error refuses the client with `invalid_client`, the finding's reason for
  // the audit log. In the order checked:
  //
  // - RFC 7591 §2 tolerance: `grant_types` / `response_types` values QAuth
  //   does not implement are ignored (the document describes the client
  //   across every AS it talks to); a list with none QAuth supports is
  //   refused.
  // - The `redirect_uris` clear the bar every other source of registered URIs
  //   clears (ANT-2026-D0XJAT8S): a plain-http callback on a non-loopback host
  //   would receive the code in cleartext. A redirect URI is where QAuth would
  //   send a code, so the maintainer decided (2026-10-19) that one URI
  //   registration would refuse makes the whole document unusable, exactly as
  //   Dynamic Client Registration refuses the whole request. The same bar for
  //   `post_logout_redirect_uris` (#675) costs the client only that list, and
  //   the form of `backchannel_logout_uri` (#624) only the URI: its address
  //   was checked at the fetch and is checked again before every logout token.
  // - CIMD §6.2 / RFC 7591 §2 (#384): `jwks` and `jwks_uri` together leave it
  //   ambiguous which key set is authoritative, so the document is refused.
  // - CIMD -03 §5 (#1178): the method comes from the methods the document
  //   offers. One that offers `private_key_jwt` without a key set, or only
  //   methods QAuth does not support, is refused. A key set the document did
  //   not offer `private_key_jwt` for is dropped (below).
  // - RFC 8693 token exchange requires a CONFIDENTIAL client (#381): on a
  //   public one it is dropped, not refused, and a document with nothing left
  //   afterwards is refused.
  const { findings, client } = cimdClientFindings(doc, cimdRuleOptions());
  throwFirstError(findings);
  if (client === undefined) throw new InvalidClientError();
  const usesPrivateKeyJwt =
    client.tokenEndpointAuthMethod === 'private_key_jwt';
  const {
    grantTypes,
    responseTypes,
    redirectUris,
    postLogoutRedirectUris,
    backchannelLogoutUri,
  } = client;

  return {
    realmId,
    clientId,
    clientSecretHash: sentinelSecretHash,
    name: doc.client_name,
    description: 'CIMD client (client_id metadata document)',
    redirectUris,
    postLogoutRedirectUris,
    backchannelLogoutUri,
    backchannelLogoutSessionRequired:
      backchannelLogoutUri !== null &&
      doc.backchannel_logout_session_required === true,
    grantTypes,
    responseTypes,
    tokenEndpointAuthMethod: usesPrivateKeyJwt ? 'private_key_jwt' : 'none',
    jwks: usesPrivateKeyJwt && doc.jwks !== undefined ? doc.jwks : null,
    jwksUri:
      usesPrivateKeyJwt && doc.jwks_uri !== undefined ? doc.jwks_uri : null,
    requirePkce: true,
    enabled: true,
    // NOT OWNABLE, not merely unowned — ADR-012 §3. The `ON CONFLICT` set in
    // `upsertCimdClient` refreshes every field `PATCH /api/clients/{id}` can
    // edit except `scopes`, so an adopted CIMD client would accept a
    // developer's edits and silently revert them on the next resolution of the
    // `client_id` URL. The metadata document IS the management surface.
    developerId: null,
    provisionedByOperator: false,
    idJagTargets: [],
    spawnAllowlist: [],
    registeredRights: {},
    eventAudiences: null,
    dpopBoundAccessTokens: false,
    verifiedDomain: null,
    // The document's `scope` grants nothing: a CIMD client's scopes are the
    // operator's grant in the seed manifest (#770). A scope in QAuth's own
    // `qauth:` namespace there is ignored like every other (#507); the
    // manifest refuses to grant one.
    scopes: [],
    // ADR-007 §2: carry the agent classification from the metadata document.
    isAgent: doc.is_agent ?? false,
    metadata: {
      registrationType: 'cimd',
      client_id_metadata_url: clientId,
      ...(doc.client_uri ? { client_uri: doc.client_uri } : {}),
      ...(doc.logo_uri ? { logo_uri: doc.logo_uri } : {}),
      ...(doc.tos_uri ? { tos_uri: doc.tos_uri } : {}),
      ...(doc.policy_uri ? { policy_uri: doc.policy_uri } : {}),
    },
  };
}

/**
 * Read a cached, already-validated CIMD document from Redis: the fresh copy,
 * or with `prefix` {@link CIMD_LAST_VALID_PREFIX} the last valid one. Returns
 * null on a miss or any cache error (cache is best-effort; a miss just
 * re-fetches).
 */
async function readCache(
  fastify: FastifyInstance,
  clientId: string,
  prefix = CIMD_CACHE_PREFIX
): Promise<CimdDocument | null> {
  try {
    const raw = await fastify.redis.get(cacheKey(clientId, prefix));
    if (!raw) return null;
    const parsed = cimdDocumentSchema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/**
 * Cache a validated document for `ttlSeconds`, and keep it as the last valid
 * copy for `CIMD_CACHE_MAX_TTL` longer (CIMD -03 §6.1, #1178). A response the
 * client marked not to be cached (`ttlSeconds` 0: `no-store`, `no-cache`,
 * `max-age=0`, an `Expires` in the past) is kept in neither, and replaces any
 * copy an earlier response left: a transient failure must never bring back a
 * document the client has since replaced.
 */
async function writeCache(
  fastify: FastifyInstance,
  clientId: string,
  doc: CimdDocument,
  ttlSeconds: number
): Promise<void> {
  if (ttlSeconds <= 0) {
    await dropCache(fastify, clientId);
    return;
  }
  const value = JSON.stringify(doc);
  try {
    // The last valid copy first: when its write fails, the fresh copy is not
    // written either, and the next request fetches the document again. The
    // other order could leave a fresh copy of this document beside a last
    // valid copy of the one it replaced, which a transient failure after the
    // fresh copy expired would bring back.
    await fastify.redis.set(
      cacheKey(clientId, CIMD_LAST_VALID_PREFIX),
      value,
      'EX',
      ttlSeconds + env.CIMD_CACHE_MAX_TTL
    );
    await fastify.redis.set(cacheKey(clientId), value, 'EX', ttlSeconds);
  } catch {
    // Best-effort cache; ignore write failures.
  }
}

/**
 * Forget every copy of a document after a terminal failure (CIMD -03 §6.1,
 * #1178), so a later transient failure cannot bring back a document that was
 * refused since.
 */
async function dropCache(
  fastify: FastifyInstance,
  clientId: string
): Promise<void> {
  try {
    await fastify.redis.del(
      cacheKey(clientId),
      cacheKey(clientId, CIMD_LAST_VALID_PREFIX)
    );
  } catch {
    // Best-effort: both copies expire on their own.
  }
}

/** Whether an egress failure may pass (CIMD -03 §6.1): QAuth could not reach the document now. */
function isTransientEgressFailure(err: EgressError): boolean {
  return (
    err.outcome === 'failed' &&
    (err.reason === 'timeout' ||
      err.reason === 'network' ||
      err.reason === 'busy')
  );
}

/** Whether an answer other than `200` may pass (CIMD -03 §6.1): `429` or a server error. */
function isTransientStatus(status: number): boolean {
  return status === 429 || (status >= 500 && status <= 599);
}

/** What {@link fetchAndValidateCimdDocument} asks about a client that is new or not yet in use. */
export interface CimdNewClientChecks {
  /**
   * Called once with a valid document in hand, before it is cached or
   * returned. Throws to refuse the client.
   */
  readonly admit?: (() => Promise<void>) | undefined;
  /** Called before a fetched document is cached: whether it may be. */
  readonly mayCache?: (() => Promise<boolean>) | undefined;
}

/** Whether a URL's hostname is an IP address, not a name (an IPv6 one stands in brackets). */
function isAddressLiteral(hostname: string): boolean {
  return isIP(hostname.replace(/^\[|\]$/g, '')) !== 0;
}

/**
 * Fetch + validate a CIMD `client_id` URL into a parsed metadata document.
 *
 * Steps (all of which can reject):
 *   1. CIMD enabled in the realm + structural client_id check.
 *   2. The realm's domain trust policy (allowlist / accept-any-https).
 *   3. Document cache hit → return cached doc (HTTP cache-header behaviour).
 *      The cache holds the document of a URL, which is the same for every
 *      realm; steps 1 and 2 are the realm's and run first, on every call.
 *   4. SSRF-guarded https GET (`Accept: application/json`, no redirects,
 *      DNS-pinned, size/time-bounded).
 *   5. 200 + valid JSON + required fields.
 *   6. **client_id == document URL** (exact) — the core CIMD binding.
 *   7. Cache the validated doc per the response cache headers.
 *
 * Throws {@link InvalidClientError} (RFC 6749 §5.2 `invalid_client`) for any
 * terminal failure so the caller surfaces a uniform error and never leaks why
 * the document was rejected; the message carries detail for the caller's audit
 * log only. A terminal failure forgets every cached copy of the document; one
 * caused by a `client_id` mismatch is a {@link CimdClientIdMismatchError}.
 *
 * A fetch that fails for a reason that may pass (CIMD -03 §6.1, #1178: a
 * network error, a timeout, an egress client too busy, a `429` or `5xx`)
 * returns the last valid copy of the document instead, when one is kept, and
 * throws {@link CimdTransientFailure} when none is. It refuses nothing. A host
 * with an address that is not public is answered in the same way, the last valid
 * copy included; without one it throws {@link CimdAddressFailure}. A `client_id`
 * that names such an address itself is a terminal failure.
 *
 * `policy` is the CIMD policy of the realm the request resolved to
 * (`cimdPolicyOf`, ADR-019 Decisions 1 and 10, #534): a realm that switched
 * CIMD off treats a URL `client_id` as unknown, and a realm's trust policy
 * names the hosts it accepts. The cache lifetimes, the document size and the
 * fetch timeout are the deployment's.
 *
 * `newClient` holds the checks of a client that is new to the realm or not yet
 * in use ({@link CimdNewClientChecks}).
 *
 * Returns the validated document; persistence into a client row is the
 * caller's responsibility (see client-resolution.ts).
 */
export async function fetchAndValidateCimdDocument(
  fastify: FastifyInstance,
  clientId: string,
  policy: CimdPolicy,
  newClient: CimdNewClientChecks = {}
): Promise<CimdDocument> {
  if (!policy.enabled) {
    throw new InvalidClientError();
  }
  if (!isCimdClientId(clientId)) {
    throw new InvalidClientError();
  }

  const host = new URL(clientId).hostname;
  enforceTrustPolicy(host, policy);

  // Cache hit: serve without re-fetching (HTTP cache-header behaviour).
  const cached = await readCache(fastify, clientId);
  if (cached) {
    await newClient.admit?.();
    return cached;
  }

  /** A failure that may pass: the last valid copy, else {@link CimdTransientFailure}. */
  const transient = async (
    detail: string,
    Failure: typeof CimdTransientFailure = CimdTransientFailure
  ): Promise<CimdDocument> => {
    const lastValid = await readCache(
      fastify,
      clientId,
      CIMD_LAST_VALID_PREFIX
    );
    if (lastValid) {
      fastify.log.warn(
        { clientId, reason: detail },
        'CIMD document fetch failed transiently; serving the last valid copy'
      );
      await newClient.admit?.();
      return lastValid;
    }
    throw new Failure(detail);
  };
  /** A terminal failure: every cached copy is forgotten, then `error` is thrown. */
  const terminal = async (error: InvalidClientError): Promise<never> => {
    await dropCache(fastify, clientId);
    throw error;
  };

  let result;
  try {
    result = await egressGet(fastify, clientId, {
      purpose: 'cimd',
      source: 'client',
      timeoutMs: env.CIMD_FETCH_TIMEOUT_MS,
      maxBytes: env.CIMD_MAX_DOCUMENT_BYTES,
    });
  } catch (err) {
    if (!isEgressError(err)) return transient('CIMD document fetch failed');
    if (isTransientEgressFailure(err))
      return transient(`CIMD document fetch failed: ${err.reason}`);
    // The address of a name is what the answer must not tell. One written in
    // the `client_id` itself is no news to the caller: it is refused for good.
    if (
      err.outcome === 'blocked' &&
      err.reason === 'address' &&
      !isAddressLiteral(host)
    ) {
      return transient(
        `CIMD fetch blocked: ${err.message}`,
        CimdAddressFailure
      );
    }
    // Distinguish in the error chain for the caller's audit log, but still
    // present invalid_client to the client.
    return terminal(
      new InvalidClientError(
        err.outcome === 'blocked'
          ? `CIMD fetch blocked: ${err.message}`
          : `CIMD document fetch failed: ${err.reason}`
      )
    );
  }

  if (result.status !== 200) {
    if (isTransientStatus(result.status)) {
      return transient(`CIMD document fetch returned ${result.status}`);
    }
    return terminal(
      new InvalidClientError(`CIMD document fetch returned ${result.status}`)
    );
  }

  let json: unknown;
  try {
    json = JSON.parse(result.body);
  } catch {
    return terminal(new InvalidClientError('CIMD document is not valid JSON'));
  }

  // The document's rules (#604): its shape, its `client_id` against the URL
  // and its client's, the rules the CIMD validator shows.
  const read = cimdDocumentFindings(clientId, json, cimdRuleOptions());
  // Core CIMD binding: the document's own client_id MUST equal the URL it
  // was fetched from, exactly. This stops a document hosted at URL A from
  // impersonating client B. A document that names another `client_id` is a
  // mismatch whatever else is wrong with it: the client's refresh tokens are
  // revoked for it (-03 §6.1), so a malformed field must not hide it.
  if (read.findings.some((finding) => finding.code === 'client_id_mismatch')) {
    return terminal(new CimdClientIdMismatchError());
  }
  if (read.document === undefined) {
    return terminal(
      new InvalidClientError('CIMD document is missing required fields')
    );
  }

  const document = await withRegistrableBackchannelLogoutUri(
    fastify,
    read.document
  );
  // A document QAuth cannot materialise is invalid, and an invalid document
  // is never cached (CIMD -03 §6.2): its redirect URIs, its grant and
  // response types and its authentication method (-03 §5) are checked before
  // the cache write, as well as on every resolution.
  try {
    toCimdClientInsert('', clientId, document, '');
  } catch (err) {
    if (err instanceof InvalidClientError) return terminal(err);
    throw err;
  }
  await newClient.admit?.();
  const ttl = resolveCacheTtlSeconds(result.headers);
  // Not to be cached reads as `no-store`: an earlier copy goes too.
  const cache = ttl > 0 && (await (newClient.mayCache?.() ?? true));
  await writeCache(fastify, clientId, document, cache ? ttl : 0);

  return document;
}

/**
 * The document without its `backchannel_logout_uri` (#624) when the URI's
 * form is refused or the egress client refuses its host: a client registers
 * such a URI itself, so a private, loopback or otherwise non-public address
 * is refused, never opened by the allowlist (ADR-019 Decision 8). As for
 * `post_logout_redirect_uris`, the field costs the document nothing: the
 * client resolves and gets no logout token. Checked before the document is
 * cached, so a cached document holds no URI the egress client refused.
 *
 * A check that failed rather than refused (the name did not resolve now, a
 * timeout, a busy client) keeps the URI: a refresh during a DNS outage must
 * not clear a working URI and drop the client's logout tokens until the next
 * refresh. Nothing is sent now, and delivery checks the addresses again
 * before every logout token, so a URI that later resolves to a private
 * address still gets nothing.
 */
async function withRegistrableBackchannelLogoutUri(
  fastify: FastifyInstance,
  doc: CimdDocument
): Promise<CimdDocument> {
  const uri = doc.backchannel_logout_uri;
  if (uri === undefined) return doc;
  if (
    backchannelLogoutUriProblem(uri) === undefined &&
    (await checkBackchannelLogoutDestination(fastify, uri)) !== 'blocked'
  ) {
    return doc;
  }
  const {
    backchannel_logout_uri: _uri,
    backchannel_logout_session_required: _required,
    ...rest
  } = doc;
  return rest;
}
