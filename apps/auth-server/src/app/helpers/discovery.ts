/**
 * Helpers for building OAuth 2.0 / OIDC discovery metadata documents.
 *
 * - `/.well-known/oauth-authorization-server` — RFC 8414.
 * - `/.well-known/openid-configuration` — OIDC Discovery 1.0.
 *
 * We intentionally keep the builder pure (no Fastify / env dependency) so
 * the route layer controls caching and the tests can exercise shape directly.
 */

import {
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
  PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER,
  PQC_VERSIONS_METADATA_MEMBER,
} from '@qauth-labs/core-crypto';
import type {
  BuiltServerItemId,
  ExperimentalItem,
} from '@qauth-labs/shared-stability';
import { isReservedQauthScope } from '@qauth-labs/shared-validation';

import {
  ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
  DEVICE_CODE_GRANT_TYPE,
  ID_JAG_GRANT_PROFILE,
  JWT_BEARER_GRANT_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from '../schemas/oauth';
import { PQC_SIGNATURE_ENDPOINT_PATH } from './pqc-signature-store';

/**
 * Default scopes advertised when a realm-specific list is not configured.
 *
 * Covers the canonical OIDC scopes (`openid`, `profile`, `email`) plus
 * `offline_access` — useful once the refresh_token grant lands on main, and
 * harmless to advertise in the meantime since unknown scopes are ignored
 * per the authorize route's deny-by-default allowlist.
 */
export const DEFAULT_SCOPES_SUPPORTED: readonly string[] = [
  'openid',
  'profile',
  'email',
  'offline_access',
] as const;

/**
 * Input to {@link buildAuthorizationServerMetadata} — pre-resolved issuer
 * and any optional overrides. The caller is responsible for ensuring
 * `issuer` has no trailing slash (RFC 8414 §2 recommends this).
 */
export interface DiscoveryMetadataInput {
  /** `iss` value; also used as the base URL for well-known endpoints. */
  issuer: string;
  /**
   * Supported scopes list; defaults to {@link DEFAULT_SCOPES_SUPPORTED}. A
   * scope in the reserved `qauth:` namespace is never advertised (#507).
   */
  scopesSupported?: readonly string[];
  /**
   * Whether the server accepts Client ID Metadata Documents (CIMD) —
   * draft-ietf-oauth-client-id-metadata-document-00 / MCP 2025-11-25.
   * When true, `client_id_metadata_document_supported: true` is advertised
   * so MCP clients know they can present an https-URL `client_id`. Defaults
   * to false here; the route layer passes the realm's
   * `registration.cimd.enabled` (#534).
   */
  clientIdMetadataDocumentSupported?: boolean;
  /**
   * Whether the realm takes dynamic client registrations (RFC 7591) at
   * `/oauth/register`: `registration.dynamicRegistrationEnabled` (#696).
   * While it does not, `registration_endpoint` is left out (RFC 8414 §2: it
   * is OPTIONAL), as the endpoint refuses every registration. Defaults to
   * true here, as the policy does.
   */
  dynamicRegistrationEnabled?: boolean;
  /**
   * `id_token_signing_alg_values_supported` to advertise (OIDC Discovery 1.0 /
   * RFC 8414). Defaults to {@link DEFAULT_ID_TOKEN_SIGNING_ALG_VALUES} (`EdDSA`).
   * The route passes the plugin's live value: `['RS256','EdDSA']` when an RS256
   * signing key is configured (#309, needed for OIDC Basic/Config certification,
   * #286), otherwise `['EdDSA']`; a realm that signs with P-384 keys lists
   * `ES384` in place of or before `EdDSA` (#1245). MUST reflect the keys
   * actually published in the JWKS — advertising an algorithm with no matching
   * key is a conformance failure.
   */
  idTokenSigningAlgValuesSupported?: readonly string[];
  /**
   * Whether the Identity Assertion Authorization Grant (ID-JAG) is enabled —
   * the EMA cross-domain grant of ADR-011. The route layer passes
   * `env.ID_JAG_ENABLED`; defaults to false here, matching the config default.
   *
   * Gates BOTH `urn:ietf:params:oauth:grant-type:jwt-bearer` in
   * `grant_types_supported` and the whole
   * `authorization_grant_profiles_supported` member. When the flag is off the
   * token endpoint answers `unsupported_grant_type`, so advertising either
   * would be a false capability claim — the same reason
   * `client_id_metadata_document_supported` is emitted conditionally.
   *
   * NOTE this is only the FIRST of two gates: even with the flag on, an empty
   * `ID_JAG_TRUSTED_ISSUERS` rejects every assertion. Discovery advertises the
   * grant's availability, not the existence of any particular trusted issuer —
   * which issuers an AS trusts is deployment policy and is not published.
   */
  idJagEnabled?: boolean;
  /**
   * The JWS algorithms the token endpoint accepts in a DPoP proof (RFC 9449
   * §5.1), published as `dpop_signing_alg_values_supported`. The route passes
   * the verifier's allowlist while `DPOP_ENABLED` is on and nothing while it is
   * off, so the member is absent exactly when no `DPoP` header is read (#480).
   */
  dpopSigningAlgValuesSupported?: readonly string[];
  /**
   * The `type` values the authorization endpoint takes in
   * `authorization_details`, published as `authorization_details_types_supported`
   * (rfc9396@rfc9396 §10). The route passes them while `AUTHORITY_TREE_ENABLED`
   * is on and nothing while it is off, so the member is absent exactly when the
   * parameter is ignored (#1695).
   */
  authorizationDetailsTypesSupported?: readonly string[];
  /**
   * Whether this deployment sends back-channel logout tokens (OpenID Connect
   * Back-Channel Logout 1.0 §2.1, #624): publishes
   * `backchannel_logout_supported` and `backchannel_logout_session_supported`,
   * both `true`, in the OpenID Provider metadata. The route passes it once the
   * delivery role carries the back-channel logout route, which it always
   * does; defaults to false here, so a document built without it claims
   * nothing it does not deliver.
   */
  backchannelLogoutSupported?: boolean;
  /**
   * Whether the server signs hybrid tokens (`HYBRID_SIGNING_ENABLED`): the
   * metadata then names the reference endpoint of their detached
   * post-quantum signatures as `pqc_signature_endpoint` (ADR-022 §2, #1232),
   * and the carrier version they carry in `pqc_ver` as
   * `pqc_ver_values_supported` (#1199). Defaults to false here, so a document
   * built without it names no endpoint of a signature the server does not
   * make, and no version of a carrier it does not sign.
   */
  hybridSigningEnabled?: boolean;
  /**
   * Whether the realm publishes a hash-based (SLH-DSA) token key (#1248):
   * with hybrid signing on, `pqc_ver_values_supported` then names
   * `v1-rc.1`, the carrier of the tokens such a key set signs, beside
   * `v1-rc.0`, which every other set signs and older tokens carry. Defaults
   * to false.
   */
  hashBasedKeyPublished?: boolean;
  /**
   * The experimental items this deployment turns on (ADR-018 §5), as
   * `listEnabledExperimental()` (`config/experimental-features.ts`) lists
   * them. Each adds the discovery members its registry entry lists, and only
   * those; see {@link experimentalDiscoveryMembers}. Defaults to none, so an
   * item that is off adds nothing.
   */
  experimentalItems?: readonly ExperimentalDiscoveryItem[];
  /**
   * Whether the realm offers sign-up (`realmOffersRegistration`, #640): the
   * OpenID Provider metadata's `prompt_values_supported` lists `create` only
   * then (OpenID Connect Prompt Create 1.0 §4.2). Defaults to false, so a
   * document built without it claims no registration.
   */
  registrationOffered?: boolean;
  /**
   * What the members of each experimental item hold. Defaults to
   * {@link EXPERIMENTAL_MEMBER_VALUES}; a test passes the values of an
   * item it makes up.
   */
  experimentalMemberValues?: ExperimentalMemberValues;
}

/** What discovery reads of an experimental item: its id and the members it adds. */
export type ExperimentalDiscoveryItem = Pick<
  ExperimentalItem,
  'id' | 'discoveryMembers'
>;

/** The members one experimental item adds, from the issuer identifier. */
export type ExperimentalMembersOf = (
  issuer: string
) => Readonly<Record<string, unknown>>;

/** What the members of each experimental item hold, by item id. */
export type ExperimentalMemberValues = Readonly<
  Record<string, ExperimentalMembersOf | undefined>
>;

/**
 * What each built server item of the experimental-feature registry
 * (`@qauth-labs/shared-stability`) adds to discovery. The type names every
 * built server item, so building one without saying what it adds fails to
 * compile; an item that adds nothing returns `{}`. Each must return exactly
 * the members its registry entry lists, which the tests check.
 */
export const EXPERIMENTAL_MEMBER_VALUES: {
  readonly [Id in BuiltServerItemId]: ExperimentalMembersOf;
} = {
  // FiPA §8 "Authorization Server Metadata" (#646): where the authorization
  // challenge endpoint is, on the realm's issuer.
  'fipa-challenge-endpoint': (issuer) => ({
    authorization_challenge_endpoint: `${issuer}/oauth/authorize-challenge`,
  }),
  // A verifier profile changes how a wallet presentation is requested and
  // checked. No discovery member describes it.
  'oid4vp-1.0-base': () => ({}),
  // A plugin's routes are the sign-in pages' callbacks under /upstream/<type>;
  // no discovery member describes them.
  'plugin-api': () => ({}),
};

/**
 * The discovery members of the experimental items that are on (ADR-018 §5).
 *
 * A registry item lists the members it adds (`discoveryMembers`), and this
 * publishes those names only: a value whose name the item does not list is
 * dropped, so the registry is the whole list of what an experimental item can
 * put into discovery. An item that is not passed in adds nothing. Its members
 * are then absent, never `null` or `false`: RFC 8414 §2 has no "supported but
 * off" state, the same reason `client_id_metadata_document_supported` is
 * emitted only while CIMD is on.
 */
export function experimentalDiscoveryMembers(
  issuer: string,
  enabledItems: readonly ExperimentalDiscoveryItem[],
  values: ExperimentalMemberValues = EXPERIMENTAL_MEMBER_VALUES
): Record<string, unknown> {
  const members: Record<string, unknown> = {};
  for (const item of enabledItems) {
    const produced = values[item.id]?.(issuer) ?? {};
    for (const member of item.discoveryMembers) {
      if (Object.hasOwn(produced, member) && produced[member] !== undefined) {
        members[member] = produced[member];
      }
    }
  }
  return members;
}

/**
 * The `prompt` values `/oauth/authorize` accepts whatever the realm allows
 * (OpenID Connect Core 1.0 §3.1.2.1). `create` joins them while the realm
 * offers sign-up (#640), and `select_account` always (#657): the published
 * list keeps that order ({@link buildOpenIdConfiguration}).
 */
export const BASE_PROMPT_VALUES_SUPPORTED: readonly string[] = Object.freeze([
  'none',
  'login',
  'consent',
]);

/**
 * Default `id_token_signing_alg_values_supported`. EdDSA is always available;
 * RS256 is added by the route only when an RS256 key is configured (#309).
 */
export const DEFAULT_ID_TOKEN_SIGNING_ALG_VALUES: readonly string[] = [
  'EdDSA',
] as const;

/**
 * OAuth 2.0 Authorization Server Metadata (RFC 8414).
 *
 * We keep the return type permissive (`Record<string, unknown>`) so the
 * OIDC variant can spread this and add OIDC-only fields without type
 * gymnastics. The well-known route schemas pin the exact wire shape.
 */
export function buildAuthorizationServerMetadata(
  input: DiscoveryMetadataInput
): Record<string, unknown> {
  const base = resolveIssuerIdentifier(input.issuer);

  return {
    issuer: base,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: `${base}/oauth/token`,
    introspection_endpoint: `${base}/oauth/introspect`,
    revocation_endpoint: `${base}/oauth/revoke`,
    // RFC 8628 §4 (#659): the device authorization endpoint, which a client
    // the device grant was given starts the grant at.
    device_authorization_endpoint: `${base}/oauth/device_authorization`,
    userinfo_endpoint: resolveUserinfoEndpoint(input.issuer),
    // DCR (#149), while the realm takes registrations (#696).
    ...(input.dynamicRegistrationEnabled === false
      ? {}
      : { registration_endpoint: `${base}/oauth/register` }),
    jwks_uri: `${base}/.well-known/jwks.json`,

    response_types_supported: ['code'],
    // refresh_token is advertised eagerly: a sibling branch is implementing
    // the grant handler. Token endpoint still rejects unsupported grants.
    // The token-exchange grant (RFC 8693, ADR-007 §2) powers agent
    // on-behalf-of delegation; only agent clients may use it (handler-gated).
    // The RFC 7523 jwt-bearer grant is appended ONLY when ID-JAG is enabled
    // (ADR-011): it is the sole consumer of that grant, and with the flag off
    // /oauth/token answers `unsupported_grant_type`.
    grant_types_supported: [
      'authorization_code',
      'client_credentials',
      'refresh_token',
      TOKEN_EXCHANGE_GRANT_TYPE,
      // RFC 8628 §4 (#659): only a client given the grant may use it.
      DEVICE_CODE_GRANT_TYPE,
      ...(input.idJagEnabled ? [JWT_BEARER_GRANT_TYPE] : []),
    ],
    code_challenge_methods_supported: ['S256'],
    // `private_key_jwt` (RFC 7523 §2.2, #384) is advertised unconditionally:
    // it needs no feature flag, it is opt-in per client via the registered
    // `token_endpoint_auth_method`, and the token endpoint accepts a client
    // assertion from any client provisioned for it. The introspection and
    // revocation endpoints accept it too, on the same path (#626), so their
    // lists below name it as well.
    token_endpoint_auth_methods_supported: [
      'client_secret_basic',
      'client_secret_post',
      'private_key_jwt',
      'none',
    ],
    // RFC 8414 §2 / OIDC Discovery §3: REQUIRED whenever a JWT-based client
    // authentication method is advertised, and required by the ext-auth
    // client-credentials draft for the same reason. Sourced from the SAME
    // constant the assertion verifiers pass to `jose`, so the advertised set
    // and the accepted set cannot drift. Asymmetric algorithms only — `none`
    // is impossible and `HS*` belongs to `client_secret_jwt`, which QAuth does
    // not implement.
    token_endpoint_auth_signing_alg_values_supported: [
      ...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
    ],
    // The introspection and revocation endpoints authenticate a client as the
    // token endpoint does (#626, ADR-017 Decision 11), with the same three
    // methods. The revocation endpoint takes `none` too: a public client
    // revokes its own tokens. Introspection does not. RFC 8414 §2
    // requires each endpoint's signing-algorithm member once `private_key_jwt`
    // is listed for it; both come from the verifier's own list, like the
    // token endpoint's.
    introspection_endpoint_auth_methods_supported: [
      'client_secret_basic',
      'client_secret_post',
      'private_key_jwt',
    ],
    introspection_endpoint_auth_signing_alg_values_supported: [
      ...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
    ],
    revocation_endpoint_auth_methods_supported: [
      'client_secret_basic',
      'client_secret_post',
      'private_key_jwt',
      'none',
    ],
    revocation_endpoint_auth_signing_alg_values_supported: [
      ...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
    ],
    // QAuth's own scopes are never advertised (#507, ADR-019 Decision 7): the
    // admin API's belong to clients the operator provisions, and a client that
    // discovers them from here would only ask for what it can never be
    // granted. Any scope in the reserved `qauth:` namespace is dropped,
    // whatever list the caller passes.
    scopes_supported: Array.from(
      input.scopesSupported ?? DEFAULT_SCOPES_SUPPORTED
    ).filter((scope) => !isReservedQauthScope(scope)),
    // Public subject identifiers — no pairwise salts today.
    subject_types_supported: ['public'],
    // #309: reflects the keys actually configured/published. `['EdDSA']` by
    // default; `['RS256','EdDSA']` when an RS256 key is present (RS256 is the
    // default ID-token signature then). MUST match the JWKS.
    id_token_signing_alg_values_supported: Array.from(
      input.idTokenSigningAlgValuesSupported ??
        DEFAULT_ID_TOKEN_SIGNING_ALG_VALUES
    ),
    // RFC 8707 §3: advertise Resource Indicator support. Clients that want
    // audience-scoped tokens can rely on this metadata flag.
    resource_indicators_supported: true,
    // RFC 9207 §2.3 (#282): an AS that emits `iss` in authorization responses
    // MUST advertise it, so clients know they can (and should) validate the
    // parameter instead of ignoring an unrecognised one. Hard-coded true
    // rather than configurable: /oauth/authorize emits `iss` unconditionally
    // — a deployment cannot turn it off, so the flag cannot go stale. Set on
    // the AS metadata so `buildOpenIdConfiguration` inherits it too. The
    // published MCP Authorization 2026-07-28 revision requires an AS that
    // emits `iss` to advertise this flag, and both it and RFC 9207 signal a
    // future SHOULD→MUST upgrade of the emission itself.
    authorization_response_iss_parameter_supported: true,
    // RFC 8414 §2 / OIDC Discovery §3 (#286). Both are OPTIONAL, but their
    // OMITTED defaults disagree: `request_parameter_supported` defaults to
    // false, `request_uri_parameter_supported` defaults to TRUE. QAuth
    // supports neither — `authorizeQuerySchema` declares no `request` or
    // `request_uri` field and uses Zod's default strip, so both params are
    // silently dropped. Omitting `request_uri_parameter_supported` therefore
    // published a FALSE capability claim: an RP would read discovery, believe
    // it could pass a request object by reference, and have it ignored with no
    // error. Stated explicitly — including the redundant-but-unambiguous
    // `false` for `request` — so the document matches behaviour on both the
    // OIDC and RFC 8414 endpoints.
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    // CIMD (draft-ietf-oauth-client-id-metadata-document-00 / MCP
    // 2025-11-25): advertise that an https-URL `client_id` resolves to a
    // metadata document fetched on demand. Only emitted when enabled so a
    // realm that turns CIMD off does not over-advertise.
    ...(input.clientIdMetadataDocumentSupported
      ? { client_id_metadata_document_supported: true }
      : {}),
    // Identity Assertion Authorization Grant (ADR-011). Announces that this AS
    // implements the ID-JAG profile of the jwt-bearer grant — both consuming an
    // assertion from a trusted enterprise IdP and minting one via RFC 8693
    // token exchange. Emitted only when `ID_JAG_ENABLED`, for the same reason
    // the grant type above is: with the flag off nothing here is reachable, and
    // an empty member would be worse than an absent one (RFC 8414 §2 has no
    // "supported but disabled" state). Contrast
    // `authorization_response_iss_parameter_supported`, which is hard-coded
    // true precisely because no deployment switch can turn it off.
    ...(input.idJagEnabled
      ? { authorization_grant_profiles_supported: [ID_JAG_GRANT_PROFILE] }
      : {}),
    // RFC 9449 §5.1 (#480): announces DPoP and the proof algorithms the token
    // endpoint accepts. Emitted only while `DPOP_ENABLED` is on, from the same
    // allowlist the verifier enforces, so the advertised set and the accepted
    // set cannot drift. With DPoP off no `DPoP` header is read, so the member
    // is absent and the document is the one served before DPoP.
    ...(input.dpopSigningAlgValuesSupported !== undefined
      ? {
          dpop_signing_alg_values_supported: [
            ...input.dpopSigningAlgValuesSupported,
          ],
        }
      : {}),
    // rfc9396@rfc9396 §10 (#1695): what an agent type may ask for in
    // `authorization_details`, only while the Authority Tree is on.
    ...(input.authorizationDetailsTypesSupported !== undefined
      ? {
          authorization_details_types_supported: [
            ...input.authorizationDetailsTypesSupported,
          ],
        }
      : {}),
    // Both named only while hybrid signing is on: with it off the server signs
    // no hybrid token.
    // - ADR-022 §2 (#1232): where a verifier fetches a hybrid token's detached
    //   ML-DSA signature by the digest of its JWS Signing Input, with no
    //   credentials. The endpoint itself stays up either way, so a token
    //   signed before the switch went off keeps its signature.
    // - ADR-018 §3 (#1199): the versioned identifier of the carrier, the
    //   `pqc_ver` every hybrid token carries, so a verifier learns from
    //   discovery which version of the carrier the issuer speaks. The values
    //   the server's signer writes: v1-rc.0 for a key set without an SLH-DSA
    //   key, and v1-rc.1 too while the realm publishes one, for the tokens
    //   its set signs with the hash-based signature (#1248).
    ...(input.hybridSigningEnabled === true
      ? {
          [PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER]: `${base}${PQC_SIGNATURE_ENDPOINT_PATH}`,
          [PQC_VERSIONS_METADATA_MEMBER]:
            input.hashBasedKeyPublished === true
              ? [PQC_PARALLEL_HYBRID_ID_V1_RC_0, PQC_PARALLEL_HYBRID_ID]
              : [PQC_PARALLEL_HYBRID_ID_V1_RC_0],
        }
      : {}),
    // ADR-018 §5 (#477): an experimental item adds its members only while its
    // switch is on, and only the ones its registry entry lists. Spread last,
    // after every stable member; the tests check no registry member shares a
    // stable member's name.
    ...experimentalDiscoveryMembers(
      base,
      input.experimentalItems ?? [],
      input.experimentalMemberValues
    ),
  };
}

/**
 * OIDC Discovery 1.0 document. Superset of the AS metadata with a handful
 * of OIDC-specific fields. Reuses the same base to avoid drift between
 * the two endpoints.
 */
export function buildOpenIdConfiguration(
  input: DiscoveryMetadataInput
): Record<string, unknown> {
  const asMetadata = buildAuthorizationServerMetadata(input);

  return {
    ...asMetadata,
    // OpenID Connect RP-Initiated Logout 1.0 §2.1 (#675): where an app sends
    // the browser to sign it out. No front-channel logout (ADR-018).
    end_session_endpoint: `${resolveIssuerIdentifier(input.issuer)}/oauth/end-session`,
    // OpenID Connect Back-Channel Logout 1.0 §2.1 (#624): a session's end is
    // POSTed to each client with a `backchannel_logout_uri`, as a logout token
    // that carries `sid` (the `sid` ID tokens carry, #549) and `sub`.
    ...(input.backchannelLogoutSupported === true
      ? {
          backchannel_logout_supported: true,
          backchannel_logout_session_supported: true,
        }
      : {}),
    // OpenID Connect Prompt Create 1.0 §4.2 (#640): the `prompt` values the
    // authorization endpoint accepts. `create` only while the realm offers
    // sign-up: a request with it is refused otherwise, as an unsupported
    // value is (§4.1). `select_account` (OpenID Connect Core 1.0 §3.1.2.1)
    // shows the account chooser (#657).
    prompt_values_supported: [
      ...BASE_PROMPT_VALUES_SUPPORTED,
      ...(input.registrationOffered === true ? ['create'] : []),
      'select_account',
    ],
    // OIDC Core §5.1 — `sub` is always emitted. `nonce` is echoed in the ID
    // token when the client supplies it (OIDC Core §3.1.3.6). `name` is emitted
    // when the user has a display name set. This list MUST stay consistent with
    // the ID token (token endpoint) and the userinfo response.
    // Discovery §3 lists claims the OP "MAY be able to supply" — conditional
    // emission is compliant. Since #229, email/email_verified are released
    // only when a VERIFIED email attribute exists (omitted entirely
    // otherwise), so they stay listed here unchanged. `auth_time` and `amr`
    // (#662) say how and when the user signed in: on the ID token and the
    // JWT access token of a browser sign-in, never after a registration or
    // a reset, and `amr` only when the sign-in proved a method.
    // `qauth_upstream` (#1176) names the upstream provider a sign-in went
    // through, on the same tokens, and only for such a sign-in.
    claims_supported: [
      'sub',
      'iss',
      'aud',
      'exp',
      'iat',
      'auth_time',
      'amr',
      'qauth_upstream',
      'nonce',
      'email',
      'email_verified',
      'name',
    ],
    // We only issue compact-serialized JWT access tokens; IdP-signed userinfo
    // JWTs are not yet supported, so userinfo_signing_alg_values_supported
    // is intentionally omitted rather than emitted as `['none']`.
  };
}

/**
 * Canonicalise a configured issuer URL into THE authorization server's issuer
 * identifier — the exact string published as `issuer` in discovery metadata.
 *
 * The only transformation is dropping a trailing slash (RFC 8414 §2). It is
 * deliberately NOT a URL normalisation: the value is never round-tripped
 * through `new URL(...)`, which would case-fold the authority, elide default
 * ports and rewrite percent-encoding.
 *
 * This is the shared choke point for #282. A realm's issuer is stored in this
 * form (the default realm's boot step shapes `JWT_ISSUER` with it, and a CHECK
 * refuses a trailing slash), and `/oauth/authorize` echoes that stored value
 * as the RFC 9207 `iss` response parameter (`realmIssuer`,
 * `helpers/realm-url.ts`, #490), so the redirect value is byte-identical to
 * the advertised `issuer`. Clients compare the two by simple string comparison
 * (RFC 9207 §2.4, RFC 3986 §6.2.1) and MUST NOT normalise before comparing — a
 * one-character divergence is a failed authorization, so this must stay the
 * only place the issuer string is shaped.
 */
export function resolveIssuerIdentifier(url: string): string {
  return url.endsWith('/') ? url.slice(0, -1) : url;
}

/**
 * The userinfo endpoint URL, exactly as discovery publishes it as
 * `userinfo_endpoint`.
 *
 * `/oauth/userinfo` also accepts an access token whose `aud` names this URL,
 * so the advertised value and the accepted audience come from this one
 * function and cannot drift apart.
 */
export function resolveUserinfoEndpoint(issuer: string): string {
  return `${resolveIssuerIdentifier(issuer)}/oauth/userinfo`;
}
