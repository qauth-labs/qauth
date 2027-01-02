import {
  PQC_HBS_HEADER_ALG_MEMBER,
  PQC_HBS_SIGNATURE_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_SIGNATURE_MEMBER,
} from '@qauth-labs/core-crypto';
import {
  AGENT_HANDLE_PATTERN,
  AGENT_HANDLE_UUID_PATTERN,
  AGENT_TASK_TYPE,
  agentTaskDetailsSchema,
  boundedArray,
  idTokenSignedResponseAlgSchema,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import {
  OAUTH_OPAQUE_PARAM_MAX_LENGTH,
  OAUTH_SCOPE_PARAM_MAX_LENGTH,
  OAUTH_URI_PARAM_MAX_LENGTH,
} from '../constants';
import { AUTHORIZATION_ACTIONS } from '../helpers/authorization-actions';
import {
  accessTokenPqcSignatureMember,
  clientIdParamSchema,
  exactUrl,
  idTokenPqcSignatureMembers,
} from './common';
import { ID_TOKEN_HINT_MAX_LENGTH } from './end-session';

/**
 * RFC 8707 §2: `resource` is an absolute URI without fragment, identifying
 * the protected resource the access token is intended for. Clients MAY
 * include multiple values (one per resource). We accept either a single
 * string or an array; the route normalizes to an array.
 *
 * Coerced to string[] so downstream code (authorize/token routes, DB
 * repositories, `resolveAudience`) can treat all cases uniformly.
 *
 * {@link exactUrl}, not `z.url()`: the value is compared with the resource set
 * bound to an authorization code and becomes the token audience, so it must
 * reach the handler as sent. exactUrl() also checks the 2048-character bound
 * and the character set BEFORE it parses the value; a `.max()` chained here
 * would only run after the parse.
 */
const resourceEntrySchema = exactUrl(OAUTH_URI_PARAM_MAX_LENGTH).refine(
  (v) => !v.includes('#'),
  {
    message: 'resource must not contain a fragment',
  }
);

export const resourceParamSchema = z
  .union([resourceEntrySchema, boundedArray(z.array(resourceEntrySchema), 10)])
  .optional()
  .transform((v) => (v === undefined ? undefined : Array.isArray(v) ? v : [v]));

/**
 * OIDC Core §3.1.2.1 `max_age`, in seconds. A query string or a form body
 * carries it as a digit string, a JSON body as a number.
 *
 * Only a digit string is converted. Every other value reaches `z.number()` as
 * it came and is refused by type. This is deliberately NOT
 * `z.coerce.number()`, which runs `Number()` on the raw value before it checks
 * the type. Both routes that take the parameter also accept JSON bodies, and
 * `Number()` of an array joins it recursively, so an array nested a few
 * thousand levels deep cost seconds of event-loop time on an unauthenticated
 * route.
 *
 * The published JSON Schema is the inner `z.number()`'s.
 */
export const maxAgeParamSchema = z
  .preprocess(
    (v) => (typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : v),
    z.number().int().min(0).max(315360000)
  )
  .optional();

/**
 * The longest `login_hint` the authorization endpoint takes, in bytes of
 * UTF-8 (#628): the longest identifier the sign-in takes (ADR-017 Decision 3),
 * an email address of at most 254 bytes.
 */
export const LOGIN_HINT_MAX_BYTES = 254;

/**
 * The longest `ui_locales` accepted: room for eight BCP 47 tags of 31
 * characters, space-separated. The consent step reads at most eight tags of up
 * to 35 characters each (`uiLocalesOf`), the rest is skipped.
 */
export const UI_LOCALES_MAX_LENGTH = 255;

/**
 * OpenID Connect Core 1.0 §3.1.2.1 `ui_locales` (#1087): the person's
 * preferred languages for the screens, as space-separated BCP 47 tags,
 * preferred first. The consent step shows a registered protected resource's
 * consent text in the first of them the text is given in, else in English
 * (`helpers/protected-resources.ts`). A malformed or unsupported tag is
 * skipped, never refused; a value longer than {@link UI_LOCALES_MAX_LENGTH}
 * is refused with `invalid_request`, as it round-trips through the sign-in.
 */
export const uiLocalesParamSchema = z
  .string()
  .max(UI_LOCALES_MAX_LENGTH)
  .optional()
  .meta({
    description:
      "OpenID Connect Core 1.0 §3.1.2.1: the person's preferred languages, as space-separated BCP 47 tags, preferred first, at most 255 characters. The consent screen shows a registered protected resource's consent text for its scopes in the first of them the resource gives one in, and in English otherwise. A malformed or unsupported tag is skipped.",
  });

/**
 * OpenID Connect Core 1.0 §3.1.2.1 `login_hint` (#628): a hint at the
 * identifier the person signs in with, at most {@link LOGIN_HINT_MAX_BYTES}
 * bytes in UTF-8; a longer one is refused with `invalid_request`. It
 * pre-fills the identifier step: its personal data, never its params. Nothing is checked or looked up with it: the person
 * still answers the identifier step, and may answer it with another one.
 */
export const loginHintParamSchema = z
  .string()
  .max(LOGIN_HINT_MAX_BYTES)
  .refine((value) => Buffer.byteLength(value, 'utf8') <= LOGIN_HINT_MAX_BYTES, {
    message: `login_hint is longer than ${LOGIN_HINT_MAX_BYTES} bytes`,
  })
  .optional()
  .meta({
    description:
      'OpenID Connect Core 1.0 §3.1.2.1: a hint at the identifier the person signs in with, at most 254 bytes in UTF-8. When the browser is signed in to several accounts of the realm, it picks the one whose sign-in identifier or `sub` it names; one that names none of them asks for a sign-in, or, with `prompt=none`, is answered `login_required`. It pre-fills the identifier step of the sign-in; the person may answer it with another identifier.',
  });

/**
 * QAuth's direct-routing parameter (#639): the type of one of the realm's
 * upstream identity providers (`oidc_corp`), hidden ones included. When the
 * request needs a sign-in, the endpoint starts that provider at once instead
 * of showing the first sign-in step. A value that names no provider the
 * realm has on is ignored, as it is with `prompt=none` and for a browser
 * already signed in.
 */
/**
 * The `prompt` values `/oauth/authorize` accepts (OpenID Connect Core 1.0
 * §3.1.2.1; `create` from Initiating User Registration via OpenID Connect
 * 1.0, #640), one per request: no value combines with another, so `none`
 * never combines with one that shows a page (§3.1.2.1). Discovery's
 * `prompt_values_supported` lists them, `create` only while the realm allows
 * sign-up; `select_account` shows the account chooser (#657).
 */
export const PROMPT_VALUES = [
  'none',
  'login',
  'consent',
  'create',
  'select_account',
] as const;

export const upstreamRouteParamSchema = z.string().max(64).optional().meta({
  description:
    "QAuth's direct-routing parameter: the type of one of the realm's upstream identity providers (`oidc_<alias>`), hidden ones included. When the request needs a sign-in, the sign-in starts at that provider instead of the first sign-in step. A value that names no provider the realm has on is ignored, as it is when no sign-in is needed.",
});

export const upstreamLinkParamSchema = z.string().max(64).optional().meta({
  description:
    "QAuth's link parameter (#670): the type of one of the realm's upstream identity providers (`oidc_<alias>`), hidden ones included, whose account the person links to theirs. The request starts at that provider, then asks for a fresh sign-in to the existing account with its own factors, whatever session the browser has; the identity joins the account that sign-in proved. Honoured only for an operator-flagged first-party client while the interaction UI is on; any other value, or any other client's, is ignored.",
});

export const qauthActionParamSchema = z
  .enum(AUTHORIZATION_ACTIONS)
  .optional()
  .meta({
    description:
      "QAuth's set-up parameter (#1108, #1507): a change to the account's sign-in methods that runs on the realm origin. `setup_passkey` adds a passkey: a fresh sign-in, whatever session the browser has, then the passkey enrolment, then the code at the redirect URI. The person may decline the enrolment; the code comes back either way, and the account API's passkey list tells what was bound. `link_wallet` links a wallet: the same fresh sign-in, then the wallet link page, then the code; it comes back once the link succeeded or could not, the account API's wallet list tells which, and a person who cancels there sends `access_denied`. Only a client whose `audience` lists `urn:qauth:aud:account:v1-rc.1` may ask for either (else `unauthorized_client`), never with `prompt=create` or `qauth_link`, and only while the interaction UI and the method, passkey or wallet sign-in, are on (else `invalid_request`).",
  });

/* -------------------------------------------------------------------------- */
/*        Grant-type, token-type and client-assertion URNs (one place)        */
/* -------------------------------------------------------------------------- */

/**
 * RFC 8693 OAuth 2.0 Token Exchange grant + token-type URIs.
 *
 * QAuth's agent-native on-behalf-of delegation (ADR-007 §2): an agent client
 * exchanges a user's `subject_token` (and optionally an `actor_token`) for a
 * delegated access token whose `sub` is the user and whose `act` claim
 * identifies the agent. This is an MCP auth *extension* (ext-auth), not core.
 */
export const TOKEN_EXCHANGE_GRANT_TYPE =
  'urn:ietf:params:oauth:grant-type:token-exchange';
export const TOKEN_TYPE_ACCESS_TOKEN =
  'urn:ietf:params:oauth:token-type:access_token';
export const TOKEN_TYPE_REFRESH_TOKEN =
  'urn:ietf:params:oauth:token-type:refresh_token';
export const TOKEN_TYPE_JWT = 'urn:ietf:params:oauth:token-type:jwt';

/**
 * RFC 8693 §3 ID Token token-type URN. Note the underscore (`id_token`), which
 * differs from the hyphenated `id-jag` below — they are distinct registry
 * entries and neither spelling is interchangeable.
 *
 * Used as a `subject_token_type` on the ID-JAG minting path: an enterprise
 * client presents the OIDC ID token QAuth already issued it as proof of the
 * end-user's authenticated identity, and exchanges it for an ID-JAG targeted
 * at a third-party MCP server's authorization server.
 */
export const TOKEN_TYPE_ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';

/**
 * Identity Assertion Authorization Grant (ID-JAG) token-type URN — the
 * Enterprise-Managed Agents (EMA) cross-domain credential (ADR-011).
 *
 * An ID-JAG is NOT a bearer access token. It is a short-lived, single-use,
 * audience-restricted assertion that says "this enterprise IdP asserts that
 * user U authorized client C to obtain access to resource R". The holder
 * presents it to R's OWN authorization server, which exchanges it for an
 * access token. Consequently an ID-JAG response MUST report
 * `token_type: "N_A"` (RFC 8693 §2.2.1) — see {@link idJagTokenResponseSchema}.
 */
export const TOKEN_TYPE_ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';

/**
 * RFC 7523 §2.1 JWT assertion authorization grant. QAuth's CONSUME side of
 * ID-JAG (ADR-011): a client presents an ID-JAG minted by a trusted enterprise
 * IdP in the `assertion` parameter and receives an access token restricted to
 * the audience named by the assertion's `resource` claim.
 *
 * FAIL-CLOSED: the grant is rejected with `unsupported_grant_type` unless
 * `ID_JAG_ENABLED=true`, and every assertion is rejected unless its `iss` is
 * byte-equal to an entry in `ID_JAG_TRUSTED_ISSUERS` (empty by default).
 */
export const JWT_BEARER_GRANT_TYPE =
  'urn:ietf:params:oauth:grant-type:jwt-bearer';

/**
 * RFC 8628 §3.4 device authorization grant (#659): a device that cannot run
 * a browser polls the token endpoint with its `device_code` while the person
 * approves the request on a second device. Offered only to a client whose
 * `grant_types` list it; any other is `unauthorized_client`.
 */
export const DEVICE_CODE_GRANT_TYPE =
  'urn:ietf:params:oauth:grant-type:device_code';

/**
 * RFC 7523 §2.2 client-assertion type URN — the only value QAuth accepts for
 * `client_assertion_type`. It selects `private_key_jwt` client authentication
 * (#384): the client proves possession of the private key matching a JWK in
 * its registered `jwks` / `jwks_uri`.
 *
 * NOTE the URN is `client-assertion-type`, NOT the `grant-type` URN above.
 * They differ by one path segment and are frequently confused; a request that
 * swaps them MUST be rejected, never leniently accepted.
 */
export const CLIENT_ASSERTION_TYPE_JWT_BEARER =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

/**
 * Authorization-grant profile URN advertised in discovery when ID-JAG is
 * enabled (`authorization_grant_profiles_supported`).
 */
export const ID_JAG_GRANT_PROFILE =
  'urn:ietf:params:oauth:grant-profile:id-jag';

/* -------------------------------------------------------------------------- */
/*                   Assertion bounds and accepted algorithms                 */
/* -------------------------------------------------------------------------- */

/**
 * Maximum length of any assertion JWT accepted at the token endpoint — both
 * the RFC 7523 §2.1 `assertion` (an ID-JAG) and the §2.2 `client_assertion`
 * (private_key_jwt). Matches the existing `subject_token` / `actor_token`
 * ceiling so every JWT-shaped token-endpoint parameter is bounded identically.
 *
 * These are UNAUTHENTICATED inputs — the assertion is what establishes the
 * caller's identity, so the bound is applied before any signature work and
 * caps the cost of a forged-signature flood.
 */
export const ASSERTION_MAX_LENGTH = 8192;

/** Maximum length of an assertion *type* URN parameter. */
export const ASSERTION_TYPE_MAX_LENGTH = 256;

/** Upper bound on a presented `client_secret`, far above any secret QAuth issues. */
export const CLIENT_SECRET_MAX_LENGTH = 1024;

/** Upper bound on a presented authorization `code`, far above any code QAuth issues. */
const AUTHORIZATION_CODE_MAX_LENGTH = 512;

/** Upper bound on the `token` a caller introspects or revokes: more than a request header can carry. */
const PRESENTED_TOKEN_MAX_LENGTH = 32 * 1024;

/**
 * The JWS algorithms QAuth will verify an assertion with — RFC 7523 client
 * assertions (`private_key_jwt`) and ID-JAG assertions from a trusted issuer
 * alike.
 *
 * THIS IS THE SINGLE SOURCE OF TRUTH. `discovery.ts` publishes it as
 * `token_endpoint_auth_signing_alg_values_supported`, and the verifiers MUST
 * pass this exact list to `jose`'s `algorithms` option. Advertising an
 * algorithm the verifier rejects — or accepting one that is not advertised —
 * is a conformance failure, so neither side may hard-code its own copy.
 *
 * ASYMMETRIC ONLY, and `alg: none` is impossible by construction. `HS*` is
 * deliberately ABSENT: an HMAC assertion is verified with the shared client
 * secret (that is `client_secret_jwt`, a different auth method QAuth does not
 * implement), and allowing it here would let a client that only knows a secret
 * authenticate through the private-key path.
 */
export const ASSERTION_SIGNING_ALG_VALUES_SUPPORTED = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
] as const;

export type AssertionSigningAlg =
  (typeof ASSERTION_SIGNING_ALG_VALUES_SUPPORTED)[number];

/* -------------------------------------------------------------------------- */
/*                    Shared client-authentication parameters                 */
/* -------------------------------------------------------------------------- */

/**
 * The client-authentication parameters every token-endpoint grant accepts,
 * spread into each grant body so the surface can never drift between grants,
 * and into the revocation and introspection bodies (#626), which accept the
 * same three mechanisms under the same rules.
 *
 * All four are optional at the SCHEMA level and the actual requirement is
 * decided by the handler, which knows the client's registered
 * `token_endpoint_auth_method`. That split is deliberate: an authentication
 * failure must surface as RFC 6749 §5.2 `invalid_client` (401 with
 * `WWW-Authenticate`), never as a generic Zod 400.
 *
 * - `client_id` / `client_secret` — `client_secret_post`; `client_secret_basic`
 *   supplies the same pair via the `Authorization` header instead.
 * - `client_assertion_type` / `client_assertion` — RFC 7523 §2.2
 *   `private_key_jwt` (#384). Per RFC 7521 §4.2 `client_id` MAY be omitted when
 *   an assertion is present, since the assertion's `sub` names the client.
 *
 * SECURITY (for the #384 implementer): presenting MORE than one authentication
 * method in a single request MUST be rejected (`invalid_client`), per RFC 6749
 * §2.3 — never "try each until one passes". A client registered for
 * `private_key_jwt` MUST NOT be allowed to fall back to a secret, and a client
 * registered for a secret MUST NOT be allowed to authenticate with an
 * assertion. Adding these fields must not make any EXISTING client's
 * authentication easier to satisfy.
 */
export const clientAuthenticationFields = {
  client_id: clientIdParamSchema.optional(),
  client_secret: z.string().min(1).max(CLIENT_SECRET_MAX_LENGTH).optional(),
  client_assertion_type: z
    .string()
    .min(1)
    .max(ASSERTION_TYPE_MAX_LENGTH)
    .optional(),
  client_assertion: z.string().min(1).max(ASSERTION_MAX_LENGTH).optional(),
} as const;

/**
 * OpenID Connect Core 1.0 §3.1.2.1 `id_token_hint` (#548): an ID token this
 * realm issued to the client, expired or not, naming the account the request
 * is for among those the browser is signed in to. One that does not verify,
 * or was issued to another client, is ignored.
 */
export const idTokenHintParamSchema = z
  .string()
  .min(1)
  .max(ID_TOKEN_HINT_MAX_LENGTH)
  .optional()
  .meta({
    description:
      'OpenID Connect Core 1.0 §3.1.2.1: an ID token this realm issued to the client, expired or not. When the browser is signed in to several accounts of the realm, it picks the account it was issued for (its `sub`); when the browser holds no session of that account, the person signs in, or, with `prompt=none`, the request is answered `login_required`. One that does not verify, or names another client in its `aud`, names no signed-in account: the person signs in, or, with `prompt=none`, the request is answered `login_required`.',
  });

/** How many times `dpop_jkt` may repeat in one request; every repeat is refused while DPoP is on. */
const DPOP_JKT_PARAM_MAX_REPEATS = 10;

/**
 * RFC 9449 §10 `dpop_jkt` (#480): the base64url SHA-256 thumbprint of the DPoP
 * key the authorization request binds its code to.
 *
 * Accepted here in the shapes a query string or a form body gives it, a
 * string of any length or the same parameter repeated, and read only while
 * `DPOP_ENABLED` is on, where `readAuthorizationDpopJkt` refuses anything but
 * a thumbprint. Before DPoP the schema stripped the unknown parameter, so a
 * request carrying it, repeated or of any length, went on; with DPoP off it
 * still does, and the response is the one it was.
 *
 * Nothing else: both routes also take a JSON body, and the POST form of
 * /oauth/authorize rebuilds its URL from the body. `String()` of an array
 * joins it at every level, so an array nested a few thousand levels deep held
 * the event loop for a second or more on an unauthenticated route.
 *
 * The published schema says what a valid value is: a string. The `anyOf` the
 * union would publish beside it is left out, so the document stays as it was.
 */
export const dpopJktParamSchema = z
  .union([
    z.string(),
    boundedArray(z.array(z.string()), DPOP_JKT_PARAM_MAX_REPEATS),
  ])
  .optional()
  .meta({
    type: 'string',
    anyOf: undefined,
    description:
      'RFC 9449 §10: the base64url SHA-256 JWK thumbprint of the DPoP key to bind the authorization code to. Read only when the server has DPoP on.',
  });

/**
 * rfc9396@rfc9396 §2 `authorization_details` (#1695): what an agent asks to do
 * and where. Taken here in any shape and read only while `AUTHORITY_TREE_ENABLED`
 * is on, by `readAgentTask`, which measures it before it parses it and refuses
 * everything but the one type with `invalid_authorization_details`. Before the
 * Authority Tree the schema stripped the unknown parameter, so with the switch
 * off a request that carries it goes on as it did, whatever it holds.
 */
export const authorizationDetailsParamSchema = z
  .unknown()
  .optional()
  .meta({
    type: 'string',
    description: `RFC 9396 §2: what an agent asks to do and where, as a JSON array of 1 to 8 objects in at most 4096 bytes. The one \`type\` taken is \`${AGENT_TASK_TYPE}\`. Read only while the server has the Authority Tree on, and then only from an agent type: any other client, type or value is refused with \`invalid_authorization_details\`.`,
  });

/** A `qauth_binding_code`: at most eight capital letters and digits (ADR-014 §1). */
export const bindingCodeSchema = z.string().regex(/^[A-Z0-9]{1,8}$/);

/**
 * QAuth's `qauth_binding_code` (ADR-014 §1, #1714): a short code the agent's
 * session shows too, for the person to compare with the consent step. Taken here
 * in any shape and read only while `AUTHORITY_TREE_ENABLED` is on, by
 * `readBindingCode`, which refuses everything but one {@link bindingCodeSchema}
 * of an agent type. With the switch off a request that carries it goes on as one
 * without it.
 */
export const bindingCodeParamSchema = z.unknown().optional().meta({
  type: 'string',
  description:
    'QAuth’s binding code: 1 to 8 characters of A-Z and 0-9 that the agent’s session shows too, so that the person can compare them on the consent screen. It proves nothing and no rule reads it. Read only while the server has the Authority Tree on, and then only from an agent type: from any other client, given twice or in another form it is refused with `invalid_request`.',
});

/**
 * How an authorization request names an agent (ADR-014 §13): by its handle, or by
 * its id. A handle never reads as a UUID, so a value is one or the other.
 */
export const agentNameSchema = z.union([
  z.uuid(),
  z
    .string()
    .regex(AGENT_HANDLE_PATTERN)
    .refine((value) => !AGENT_HANDLE_UUID_PATTERN.test(value)),
]);

/**
 * QAuth's `agent_id` (ADR-014 §13, #1696): the agent of the person's own that the
 * tree roots in. Taken here in any shape and read only while
 * `AUTHORITY_TREE_ENABLED` is on, by `readAgentName`, which refuses everything but
 * one {@link agentNameSchema} of an agent type. With the switch off a request that
 * carries it goes on as one without it.
 */
export const agentIdParamSchema = z.unknown().optional().meta({
  type: 'string',
  description:
    'The agent of the person’s own that the grant is for, by its handle or its id. The consent screen names it, and introspection returns it for every token of the grant. Read only while the server has the Authority Tree on, and then only from an agent type: from any other client, given twice or in another form it is refused with `invalid_request` before anyone signs in. Once the person signed in, it is refused with `invalid_request` unless the agent is active and the person owns it with a verified account, and the request with `invalid_scope` when it asks for a scope the agent’s root ceiling does not hold. Until a later release it is not taken beside `authorization_details`: the request is refused with `invalid_authorization_details`.',
});

/**
 * `authorization_details` (rfc9396@rfc9396 §6) on the grants of a tree that give
 * back all the person approved: while `AUTHORITY_TREE_ENABLED` is on, a request
 * with it is refused with `invalid_request`, and while it is off the parameter is
 * ignored (#1695).
 */
const unusedAuthorizationDetailsSchema = z.unknown().optional().meta({
  type: 'string',
  description:
    'RFC 9396 §6: not taken on this grant. While the server has the Authority Tree on, a client that sends it is refused with `invalid_request`. It is ignored otherwise.',
});

/**
 * `authorization_details` (rfc9396@rfc9396 §6) on a token exchange (#1710): what
 * of the subject token's the new token has. Taken here in any shape and read only
 * while `AUTHORITY_TREE_ENABLED` is on, by `readAgentTaskPart`. With the switch
 * off it is ignored, and so it is in the exchange of a CI job's workload token,
 * which is in no tree.
 */
const exchangeAuthorizationDetailsSchema = z
  .unknown()
  .optional()
  .meta({
    type: 'string',
    description: `RFC 9396 §6: what an agent type narrows its own token to, as a JSON array of 1 to 8 objects of the type \`${AGENT_TASK_TYPE}\` in at most 4096 bytes. One object of \`subject_token\` must hold all the \`locations\` and all the \`actions\` of each, and the operator must have registered the agent type for them: anything else, and what it names of the token of another agent, is refused with \`invalid_authorization_details\`. Without it the new token has none. A \`spawn_assertion\` has its own, so the parameter beside one is refused with \`invalid_request\`, and so is one in a request for an ID-JAG. Read only while the server has the Authority Tree on, and ignored otherwise, as in the token exchange of a CI job, which authenticates no client.`,
  });

/**
 * `spawn_assertion` on a token exchange (ADR-014 §4(b), #1694): the statement by
 * which an agent starts another under a key of that one's own. Taken here in any
 * shape and read only while `AUTHORITY_TREE_ENABLED` is on, by
 * `checkSpawnAssertion`, which refuses everything but one compact JWT of at most
 * 8192 characters. With the switch off a request that carries it goes on as one
 * without it.
 */
const spawnAssertionParamSchema = z.unknown().optional().meta({
  type: 'string',
  maxLength: 8192,
  description:
    'QAuth’s spawn assertion, one compact JWT of the type `spawn-assertion+jwt`: signed by the agent whose token `subject_token` is, with the DPoP key that token is bound to, it lets the client that authenticates have a token under the other DPoP key it proves. Its claim `authorization_details`, a JSON array, is what that client may do of what `subject_token` holds: refused with `invalid_authorization_details` as the parameter of that name is, and without it the new token has none. Good for one exchange. Its `exp` is at most 60 seconds after its `iat`, and the server allows a clock that is up to 60 seconds off. Refused with `invalid_request` when it does not hold, when `subject_token` is bound to no key or to the key of this request, and beside an `actor_token` or `authorization_details`; with `actor_unauthorized` when the operator does not let the one agent type start the other. Read only while the server has the Authority Tree on, and ignored otherwise.',
});

/**
 * RFC 7636 §4.2 `code_challenge`: `43*128unreserved`. The bound
 * `mintAuthorizationCode` holds every code to, applied at the edge so a
 * request it would refuse is a 400, never a server error.
 */
export const codeChallengeParamSchema = z
  .string()
  .min(43)
  .max(128)
  .regex(/^[A-Za-z0-9._~-]+$/);

/**
 * OAuth 2.1 authorize query parameters (GET /oauth/authorize).
 * RFC 6749 4.1.1, RFC 7636 PKCE, RFC 8707 Resource Indicators.
 */
export const authorizeQuerySchema = z.object({
  response_type: z.literal('code'),
  // Bounded before the CIMD path parses it or a refusal audits it.
  client_id: clientIdParamSchema,
  // exactUrl(), not z.url(): matched as an exact string against the client's
  // registered redirect URIs, and compared again at /token. Length and
  // character set are checked before the parse.
  redirect_uri: exactUrl(),
  code_challenge: codeChallengeParamSchema,
  code_challenge_method: z.literal('S256'),
  // `state` / `nonce` are opaque, client-owned, round-tripped params, bound
  // centrally (OAUTH_OPAQUE_PARAM_MAX_LENGTH).
  state: z.string().max(OAUTH_OPAQUE_PARAM_MAX_LENGTH).optional(),
  // Bounded for the same reason (#316 follow-up): the interaction that holds
  // the request is written to Redis BEFORE the user authenticates, so an
  // unbounded parameter is an unauthenticated write primitive. See
  // OAUTH_SCOPE_PARAM_MAX_LENGTH.
  scope: z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH).optional(),
  nonce: z.string().max(OAUTH_OPAQUE_PARAM_MAX_LENGTH).optional(),
  // OIDC Core §3.1.2.1 step-up parameters (ADR-007 §2, #185). `prompt` forces
  // a fresh authentication (`login`) or re-consent (`consent`); `max_age`
  // bounds, in seconds, how old the existing authentication may be before a
  // re-authentication is required (`0` ⇒ always re-authenticate). `create`
  // (Initiating User Registration via OpenID Connect 1.0, #640) starts a
  // registration, where the realm and the client allow it. Only the values
  // QAuth acts on are accepted; anything else is rejected at the edge.
  // `select_account` (#548): the person chooses which of the browser's
  // accounts the request is for, or signs in to another.
  prompt: z.enum(PROMPT_VALUES).optional(),
  max_age: maxAgeParamSchema,
  resource: resourceParamSchema,
  // RFC 9449 §10 (#480): the thumbprint of the DPoP key to bind the code to.
  dpop_jkt: dpopJktParamSchema,
  // rfc9396@rfc9396 §2 (#1695): what an agent asks to do and where.
  authorization_details: authorizationDetailsParamSchema,
  // OIDC Core §3.1.2.1 (#628): pre-fills the identifier step of an interaction.
  login_hint: loginHintParamSchema,
  // OIDC Core §3.1.2.1 (#548): picks among the browser's signed-in accounts.
  id_token_hint: idTokenHintParamSchema,
  // OIDC Core §3.1.2.1 (#1087): the language of a protected resource's consent text.
  ui_locales: uiLocalesParamSchema,
  // QAuth's direct-routing parameter (#639): start the realm's upstream
  // provider of this type at once.
  qauth_upstream: upstreamRouteParamSchema,
  // QAuth's link parameter (#670): link an account of this upstream provider.
  qauth_link: upstreamLinkParamSchema,
  // QAuth's set-up parameter (#1108): add a passkey on the realm origin.
  qauth_action: qauthActionParamSchema,
  // QAuth's binding code (#1714): what the person compares with the agent's session.
  qauth_binding_code: bindingCodeParamSchema,
  // QAuth's agent parameter (#1696): the agent the tree roots in.
  agent_id: agentIdParamSchema,
});

export type AuthorizeQuery = z.infer<typeof authorizeQuerySchema>;

/**
 * OAuth 2.1 token exchange body (POST /oauth/token, authorization_code grant).
 * RFC 6749 4.1.3, RFC 7636 PKCE. client_secret_post (MVP).
 *
 * Client authentication comes from {@link clientAuthenticationFields}: the
 * `client_id` / `client_secret` pair (also expressible as
 * `client_secret_basic` via the HTTP `Authorization: Basic ...` header) or an
 * RFC 7523 §2.2 `client_assertion`. The route handler enforces that exactly
 * one method is used and that it matches the client's registered method.
 */
export const tokenExchangeAuthCodeBodySchema = z.object({
  grant_type: z.literal('authorization_code'),
  code: z.string().min(1).max(AUTHORIZATION_CODE_MAX_LENGTH),
  // Optional here, required by the code (ADR-017 Decision 10): a code of the
  // redirect flow wants the URI its authorization request named, exactly; a
  // code of the authorization challenge endpoint names none, and takes the
  // challenge request's `redirect_uri` again or nothing. A missing or empty
  // value where one is needed is a mismatch, `invalid_grant` (RFC 6749 §5.2),
  // not a malformed request: whether the parameter is needed depends on the
  // code, which the schema cannot see, and RFC 6749 §3.2 treats a parameter
  // sent without a value as omitted.
  redirect_uri: z.string().optional(),
  code_verifier: z
    .string()
    .min(43)
    .max(128)
    .regex(/^[A-Za-z0-9._~-]+$/),
  // RFC 8707 §2: when present, MUST match the resource set bound to the
  // authorization code. Enforced in the handler, not the schema.
  resource: resourceParamSchema,
  authorization_details: unusedAuthorizationDetailsSchema,
  ...clientAuthenticationFields,
});

/**
 * The body of a token request that redeems a code of the authorization
 * challenge endpoint minted without PKCE (ADR-017 Decisions 2 and 10, #664):
 * {@link tokenExchangeAuthCodeBodySchema} with no `code_verifier`, which
 * draft-ietf-oauth-v2-1@17 §4.1.3 forbids where no challenge was sent.
 *
 * Not a schema of the route: the route keeps requiring a `code_verifier`, so
 * every request it refused before is refused the same way. `/oauth/token`
 * parses a refused body with this one only to see whether it names such a
 * code, and goes on with it only then.
 */
export const tokenExchangePkceLessAuthCodeBodySchema =
  tokenExchangeAuthCodeBodySchema.extend({
    // Absent: any value, an empty one included, is refused.
    code_verifier: z.never().optional(),
  });

/**
 * OAuth 2.1 client credentials grant body (POST /oauth/token).
 * RFC 6749 4.4. Used for machine-to-machine authentication.
 * `scope` is optional and space-separated.
 */
export const tokenExchangeClientCredsBodySchema = z.object({
  grant_type: z.literal('client_credentials'),
  // Bounded like `scope` on every other grant: the handler checks each
  // requested name against the client's allowlist.
  scope: z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH).optional(),
  // RFC 8707 §2: machine clients request a resource at mint time; handler
  // uses it as the token `aud` (overrides client.audience when present).
  resource: resourceParamSchema,
  ...clientAuthenticationFields,
});

/**
 * OAuth 2.1 refresh_token grant body (POST /oauth/token).
 * RFC 6749 §6. Supports rotation and optional scope down-scoping.
 *
 * `client_id` / `client_secret` remain optional here — confidential
 * clients authenticate via `client_secret_basic` or `client_secret_post`;
 * public clients (PKCE, `token_endpoint_auth_method: none`) present only
 * their `client_id` and rely on refresh-token ownership for binding.
 *
 * The refresh-token format is the hex pair produced by
 * `jwtUtils.generateRefreshToken()` (64-char lowercase hex). Strict
 * validation keeps malformed tokens out of DB lookups.
 */
export const tokenExchangeRefreshBodySchema = z.object({
  grant_type: z.literal('refresh_token'),
  refresh_token: z
    .string()
    .length(64, 'refresh_token must be exactly 64 characters')
    .regex(/^[0-9a-fA-F]{64}$/, 'refresh_token must be a valid hex string'),
  // Bounded like `scope` on every other grant. The handler checks each
  // requested name against the refresh token's scopes and stores the result
  // on the rotated token.
  scope: z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH).optional(),
  // RFC 8707 §2: on refresh, resource MUST be a subset of the one bound
  // to the original authorization code. Enforced in the handler.
  resource: resourceParamSchema,
  authorization_details: unusedAuthorizationDetailsSchema,
  ...clientAuthenticationFields,
});

/**
 * OAuth 2.0 Token Exchange body (POST /oauth/token, RFC 8693 §2.1).
 *
 * - `subject_token` / `subject_token_type` (REQUIRED): the token representing
 *   the party on whose behalf the request is made (the end-user).
 * - `actor_token` / `actor_token_type` (OPTIONAL): the token representing the
 *   acting party. `actor_token_type` is REQUIRED when `actor_token` is present
 *   (enforced in the handler so we can return a structured OAuth error).
 * - `scope` / `resource` / `audience` (OPTIONAL): requested down-scoping /
 *   audience targeting. Scope and audience are preserved or NARROWED, never
 *   widened (handler-enforced).
 * - `requested_token_type` (OPTIONAL): the desired issued-token type. Two
 *   values are meaningful: `...:token-type:access_token` (the delegated
 *   access token, the default when omitted) and — only when `ID_JAG_ENABLED`
 *   — {@link TOKEN_TYPE_ID_JAG}, which asks QAuth to MINT an ID-JAG for the
 *   third-party resource AS named by `audience` (ADR-011).
 *
 * - `spawn_assertion` (OPTIONAL, ADR-014 §4): what lets the token move to another
 *   DPoP key than the one `subject_token` is bound to. It is no `actor_token`.
 * - `authorization_details` (OPTIONAL, ADR-014 §5): what an agent type narrows its
 *   own token to. None is none, and not all of the subject token's.
 *
 * Token-type *values* are validated in the handler (not the schema) so an
 * unsupported type surfaces as RFC 6749 §5.2 `invalid_request` rather than a
 * generic Zod validation error, per RFC 8693 §2.2.2. The existing
 * access_token-only gate in `token.ts` therefore still stands and must be
 * relaxed DELIBERATELY, one URN at a time, by the ID-JAG implementation —
 * this schema does not and must not do it implicitly.
 *
 * Client authentication comes from {@link clientAuthenticationFields}. The
 * handler authenticates the client and gates the grant on the agent
 * classification (default-deny).
 */
export const tokenExchangeTokenExchangeBodySchema = z.object({
  grant_type: z.literal(TOKEN_EXCHANGE_GRANT_TYPE),
  subject_token: z.string().min(1).max(ASSERTION_MAX_LENGTH),
  subject_token_type: z.string().min(1).max(ASSERTION_TYPE_MAX_LENGTH),
  actor_token: z.string().min(1).max(ASSERTION_MAX_LENGTH).optional(),
  actor_token_type: z.string().min(1).max(ASSERTION_TYPE_MAX_LENGTH).optional(),
  requested_token_type: z
    .string()
    .min(1)
    .max(ASSERTION_TYPE_MAX_LENGTH)
    .optional(),
  scope: z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH).optional(),
  // RFC 8693 §2.1 `audience` — logical target name(s). Accepted as string or
  // array; the handler treats it together with `resource` for aud narrowing.
  //
  // ID-JAG MINT (ADR-011): on a `requested_token_type=...:id-jag` request this
  // carries the ISSUER IDENTIFIER of the target resource's authorization
  // server, and becomes the minted assertion's `aud`. Exactly one value is
  // meaningful there — an assertion cannot be audience-restricted to two
  // authorization servers at once — so the handler MUST reject a multi-valued
  // `audience` on that path rather than silently picking the first.
  audience: z
    .union([
      z.string().min(1).max(2048),
      boundedArray(z.array(z.string().min(1).max(2048)), 10),
    ])
    .optional()
    .transform((v) =>
      v === undefined ? undefined : Array.isArray(v) ? v : [v]
    ),
  // RFC 8707 §2: resource indicators; MUST be a subset of the subject token's
  // audience. Enforced in the handler. On the ID-JAG mint path this is the MCP
  // server the assertion authorizes access to (the assertion's `resource`).
  resource: resourceParamSchema,
  spawn_assertion: spawnAssertionParamSchema,
  authorization_details: exchangeAuthorizationDetailsSchema,
  ...clientAuthenticationFields,
});

/**
 * RFC 7523 §2.1 JWT-assertion grant body (POST /oauth/token) — QAuth's CONSUME
 * side of ID-JAG (ADR-011).
 *
 * The client presents an ID-JAG minted by a trusted enterprise IdP and gets
 * back an access token restricted to the MCP server the assertion names.
 *
 * - `assertion` (REQUIRED): the ID-JAG, a compact-serialized JWS.
 * - `scope` (OPTIONAL): requested down-scoping. The assertion's own `scope`
 *   claim is the CEILING — the granted scope is the intersection, never a
 *   union, and never wider than what the enterprise IdP authorized.
 * - `resource` (OPTIONAL, RFC 8707 §2): when present it MUST be consistent
 *   with the assertion's `resource` claim. The CLAIM is authoritative; this
 *   parameter can only narrow, and a mismatch is a rejection, not a merge.
 *
 * Everything that decides trust lives in the assertion's signature and the
 * operator allowlist — never in these parameters. In particular there is no
 * issuer/JWKS parameter here BY DESIGN: keys are resolved by OIDC discovery
 * against an issuer already present in `ID_JAG_TRUSTED_ISSUERS`.
 */
export const tokenExchangeJwtBearerBodySchema = z.object({
  grant_type: z.literal(JWT_BEARER_GRANT_TYPE),
  assertion: z.string().min(1).max(ASSERTION_MAX_LENGTH),
  scope: z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH).optional(),
  resource: resourceParamSchema,
  ...clientAuthenticationFields,
});

/** The longest `device_code` accepted: QAuth's are 43 characters; anything longer names none. */
const DEVICE_CODE_MAX_LENGTH = 128;

/**
 * RFC 8628 §3.4 device access token request body (POST /oauth/token, #659).
 *
 * - `device_code` (REQUIRED): the code the device authorization response
 *   gave the device. One QAuth did not issue answers `invalid_grant`.
 * - `resource` (OPTIONAL, RFC 8707 §2): MUST be a subset of the resource set
 *   the device authorization request named; enforced in the handler.
 *
 * Client authentication comes from {@link clientAuthenticationFields}: a
 * public client sends its `client_id` alone (RFC 8628 §3.4), a confidential
 * client authenticates as it registered.
 */
export const tokenExchangeDeviceCodeBodySchema = z.object({
  grant_type: z.literal(DEVICE_CODE_GRANT_TYPE),
  device_code: z.string().min(1).max(DEVICE_CODE_MAX_LENGTH),
  resource: resourceParamSchema,
  ...clientAuthenticationFields,
});

/**
 * Discriminated union of supported token grant bodies.
 */
export const tokenExchangeBodySchema = z.discriminatedUnion('grant_type', [
  tokenExchangeAuthCodeBodySchema,
  tokenExchangeClientCredsBodySchema,
  tokenExchangeRefreshBodySchema,
  tokenExchangeTokenExchangeBodySchema,
  tokenExchangeJwtBearerBodySchema,
  tokenExchangeDeviceCodeBodySchema,
]);

/** The `grant_type` values the token endpoint serves: the union's discriminators. */
export const TOKEN_GRANT_TYPES: readonly string[] =
  tokenExchangeBodySchema.options.map(
    (option) => option.shape.grant_type.value
  );

/**
 * An authorization_code grant's body as its handler reads it: the route's, or
 * one without `code_verifier` for a code minted without PKCE
 * ({@link tokenExchangePkceLessAuthCodeBodySchema}).
 */
export type TokenExchangeAuthCodeBody =
  | z.infer<typeof tokenExchangeAuthCodeBodySchema>
  | z.infer<typeof tokenExchangePkceLessAuthCodeBodySchema>;
export type TokenExchangeClientCredsBody = z.infer<
  typeof tokenExchangeClientCredsBodySchema
>;
export type TokenExchangeRefreshBody = z.infer<
  typeof tokenExchangeRefreshBodySchema
>;
export type TokenExchangeTokenExchangeBody = z.infer<
  typeof tokenExchangeTokenExchangeBodySchema
>;
export type TokenExchangeJwtBearerBody = z.infer<
  typeof tokenExchangeJwtBearerBodySchema
>;
export type TokenExchangeDeviceCodeBody = z.infer<
  typeof tokenExchangeDeviceCodeBodySchema
>;
export type TokenExchangeBody = z.infer<typeof tokenExchangeBodySchema>;

/**
 * OAuth token response.
 * RFC 6749 5.1. `refresh_token` and `scope` are optional (client_credentials
 * grants MUST NOT include refresh_token per RFC 6749 4.4.3).
 *
 * `issued_token_type` (RFC 8693 §2.2.1) is REQUIRED in a token-exchange
 * response and absent for the other grants; we always emit
 * `...:access_token` for the delegated token-exchange path.
 *
 * `id_token` (OIDC Core §3.1.3.3) is present only on an authorization_code
 * exchange whose granted scope includes `openid`. It is a signed JWT (EdDSA)
 * asserting the end-user's authentication to the client; absent otherwise.
 *
 * `token_type` is `DPoP` when the access token is bound to the key of the
 * request's DPoP proof (RFC 9449 §5, #480), which only happens while
 * `DPOP_ENABLED` is on; `Bearer` otherwise.
 *
 * `access_token_pqc_signature` (ADR-022 §3, #1233) is the access token's
 * detached ML-DSA signature, present exactly when the access token is hybrid,
 * for every grant this schema answers.
 */
export const tokenExchangeResponseSchema = z.object({
  access_token: z.string(),
  ...accessTokenPqcSignatureMember,
  refresh_token: z.string().optional(),
  expires_in: z.number(),
  token_type: z.enum(['Bearer', 'DPoP']),
  scope: z.string().optional(),
  issued_token_type: z.string().optional(),
  id_token: z.string().optional(),
  ...idTokenPqcSignatureMembers,
  authorization_details: agentTaskDetailsSchema.optional().meta({
    description:
      'RFC 9396 §7: what the agent may do and where, as the access token carries it. On the authorization code and refresh token grants of an agent type, all its person approved, when the authorization request had `authorization_details`. On a token exchange, what of it the exchange named, and absent when it named none.',
  }),
});

export type TokenExchangeResponse = z.infer<typeof tokenExchangeResponseSchema>;

/**
 * Response returned when QAuth MINTS an Identity Assertion Authorization Grant
 * (ID-JAG) via RFC 8693 token exchange (ADR-011).
 *
 * Structurally an RFC 8693 §2.2.1 token-exchange response, but with two
 * differences from {@link tokenExchangeResponseSchema} that make it a separate
 * schema rather than a widening of that one:
 *
 *  1. `token_type` is `"N_A"`, not `"Bearer"`. RFC 8693 §2.2.1 requires exactly
 *     this when the issued token is not usable as a bearer access token, and an
 *     ID-JAG is not: it is presented to the target resource's OWN authorization
 *     server to be exchanged, never sent to a protected resource. Emitting
 *     `"Bearer"` here would invite clients to use it as an access token.
 *  2. `issued_token_type` is REQUIRED and pinned to {@link TOKEN_TYPE_ID_JAG},
 *     so a client can never mistake a minted assertion for an access token.
 *
 * There is deliberately NO `refresh_token`: an ID-JAG is a short-lived,
 * single-use hand-off credential (`ID_JAG_ISSUED_LIFETIME`, default 5 min), and
 * a refreshable one would defeat that. `access_token` carries the assertion
 * because RFC 8693 names the field that way regardless of issued token type.
 */
export const idJagTokenResponseSchema = z.object({
  /** The minted ID-JAG (compact JWS). Named `access_token` per RFC 8693 §2.2.1. */
  access_token: z.string(),
  // The ID-JAG's detached signature when it is hybrid (ADR-022 §3 and §5,
  // #1235), under the member every token-exchange response uses.
  ...accessTokenPqcSignatureMember,
  issued_token_type: z.literal(TOKEN_TYPE_ID_JAG),
  token_type: z.literal('N_A'),
  expires_in: z.number(),
  scope: z.string().optional(),
});

export type IdJagTokenResponse = z.infer<typeof idJagTokenResponseSchema>;

/**
 * The full 200 response surface of `POST /oauth/token`.
 *
 * Use THIS as the route's `response: { 200: ... }` schema once ID-JAG minting
 * lands — `tokenExchangeResponseSchema` alone pins `token_type: 'Bearer'` and
 * would strip or reject a valid `N_A` ID-JAG response at serialization time.
 * Order matters: the ID-JAG variant is listed first so a response carrying
 * `token_type: 'N_A'` matches it instead of failing the Bearer literal.
 */
export const tokenEndpointResponseSchema = z.union([
  idJagTokenResponseSchema,
  tokenExchangeResponseSchema,
]);

export type TokenEndpointResponse = z.infer<typeof tokenEndpointResponseSchema>;

/**
 * RFC 8628 §3.1 device authorization request body (POST
 * /oauth/device_authorization, #659).
 *
 * - `scope` (OPTIONAL): the scopes asked for, space-separated, granted as at
 *   the authorization endpoint (RFC 6749 §3.3).
 * - `resource` (OPTIONAL, RFC 8707 §2): the resource servers the access
 *   token is for, checked as at the authorization endpoint.
 *
 * The client authenticates as at the token endpoint (RFC 8628 §3.1), with
 * {@link clientAuthenticationFields}. A parameter sent twice is refused
 * (`invalid_request`): a repeated `scope` reaches the schema as an array.
 */
export const deviceAuthorizationRequestSchema = z.object({
  scope: z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH).optional(),
  resource: resourceParamSchema,
  ...clientAuthenticationFields,
});

export type DeviceAuthorizationRequest = z.infer<
  typeof deviceAuthorizationRequestSchema
>;

/** RFC 8628 §3.2 device authorization response (#659). */
export const deviceAuthorizationResponseSchema = z.object({
  device_code: z.string().meta({
    description:
      'RFC 8628 §3.2: the code the device polls the token endpoint with. Single use, never shown to the user.',
  }),
  user_code: z.string().meta({
    description:
      'RFC 8628 §3.2: the code the user enters at `verification_uri`: 8 characters of the 20 consonants BCDFGHJKLMNPQRSTVWXZ, shown as XXXX-XXXX. Case, spaces and dashes are ignored on entry.',
  }),
  verification_uri: z.string().meta({
    description:
      "RFC 8628 §3.2: the realm's code-entry page, `{issuer}/device`, which the device shows the user.",
  }),
  verification_uri_complete: z.string().meta({
    description:
      'RFC 8628 §3.3.1: `verification_uri` with the user code, for a QR code or a link. The page still asks the user to confirm the code.',
  }),
  expires_in: z.int().meta({
    description: 'RFC 8628 §3.2: the lifetime, in seconds, of both codes.',
  }),
  interval: z.int().meta({
    description:
      'RFC 8628 §3.2: the least time, in seconds, the device waits between two token requests.',
  }),
});

export type DeviceAuthorizationResponse = z.infer<
  typeof deviceAuthorizationResponseSchema
>;

/**
 * Token introspection request body (POST /oauth/introspect).
 * RFC 7662 2.1. Uses application/x-www-form-urlencoded in transport.
 *
 * Client authentication comes from {@link clientAuthenticationFields}, as at
 * the token endpoint (#626): `client_secret_post` in the body,
 * `client_secret_basic` in the HTTP `Authorization` header, or the RFC 7523
 * §2.2 `private_key_jwt` assertion. All are optional here; the route enforces
 * that exactly one mechanism is used, and refuses a request with none.
 */
export const introspectRequestSchema = z.object({
  token: z.string().min(1).max(PRESENTED_TOKEN_MAX_LENGTH),
  token_type_hint: z.string().max(64).optional(),
  ...clientAuthenticationFields,
});

export type IntrospectRequest = z.infer<typeof introspectRequestSchema>;

/**
 * Token revocation request body (POST /oauth/revoke).
 * RFC 7009 §2.1. The client authenticates with {@link clientAuthenticationFields},
 * as at the token endpoint (#626): `client_secret_post` (body),
 * `client_secret_basic` (Authorization header) or the RFC 7523 §2.2
 * `private_key_jwt` assertion; the route enforces that exactly one mechanism
 * is used. A public client sends its `client_id` alone. `token_type_hint` is advisory only (§2.1): the server still
 * determines the actual token type.
 */
export const revokeRequestSchema = z.object({
  token: z.string().min(1).max(PRESENTED_TOKEN_MAX_LENGTH),
  token_type_hint: z.enum(['access_token', 'refresh_token']).optional(),
  ...clientAuthenticationFields,
});

export type RevokeRequest = z.infer<typeof revokeRequestSchema>;

/**
 * Where a token stands in its Authority Tree (ADR-014 §2, #1690): a member of
 * QAuth's own (RFC 7662 §2.2), which is not the registered JWT claim
 * `delegation`. Open: members are added to it. An entry of `chain` is closed, so
 * that no other member of a token above gets into an answer by mistake. Its `jkt`
 * and `scope` are for a node of the same tree alone (#1724).
 */
const qauthDelegationSchema = z.looseObject({
  node_id: z.string().meta({
    description:
      'The node the token belongs to: the holder of its key, or the token by itself when it was made under none. A token narrowed under the same key stays in its node, and so does a refresh of the tree’s first token.',
  }),
  parent_jti: z.string().optional().meta({
    description:
      'The `jti` of the token this one was made from: the last of `chain`. Absent for the first token of a tree and for each refresh of it.',
  }),
  depth: z.number().meta({
    description: 'How many nodes are above the token’s: 0 for the first node.',
  }),
  revoked: z.boolean().meta({
    description:
      'Always false in an active answer: a token that was revoked is not active.',
  }),
  agent: z
    .object({
      id: z.string(),
      handle: z.string().meta({
        description:
          'Its handle now: the owner may change it until the agent is bound to a platform. `id` never changes.',
      }),
    })
    .optional()
    .meta({
      description:
        'The agent the tree is rooted in, the same on every token of it. Absent when the request the person allowed named none. Another thing than `act`, which names agent types.',
    }),
  chain: z
    .array(
      z.object({
        jti: z.string(),
        client_id: z.string(),
        issued_at: z.number().meta({
          description: 'When the token was issued, in seconds, as `iat` is.',
        }),
        jkt: z.string().optional().meta({
          description:
            'The thumbprint (RFC 7638) of the DPoP key the token was asked for with. Answered only to a node of the same tree, and absent when there was no key.',
        }),
        scope: z.string().optional().meta({
          description:
            'The scopes of the token, space-separated. Answered only to a node of the same tree, and absent when the token has none.',
        }),
      })
    )
    .meta({
      description:
        'The tokens this one comes from, root first and without the token itself. It has an entry for each token and `act` names actors, so the two do not match by position. An agent of the same tree that proves itself also gets the `jkt` and the `scope` of each. For audit and display, never for an access decision.',
    }),
});

/**
 * Token introspection response body.
 * RFC 7662 2.2.
 */
export const introspectResponseSchema = z.object({
  active: z.boolean(),
  sub: z.string().optional(),
  client_id: z.string().optional(),
  exp: z.number().optional(),
  iat: z.number().optional(),
  iss: z.string().optional(),
  aud: z.union([z.string(), z.array(z.string())]).optional(),
  scope: z.string().optional(),
  /** `DPoP` for a DPoP-bound token (RFC 9449 §6.2), `Bearer` otherwise. */
  token_type: z.enum(['Bearer', 'DPoP']).optional(),
  /**
   * RFC 9449 §6.2: the key a DPoP-bound token is confirmed by, as a top-level
   * `cnf` with the `jkt` thumbprint. The resource server checks the request's
   * DPoP proof against it; introspection itself checks no proof. Absent for a
   * Bearer token.
   */
  cnf: z.object({ jkt: z.string() }).optional(),
  /**
   * ADR-005 / #275 — reference delivery of the post-quantum component.
   *
   * When the server issues hybrid (Ed25519 + ML-DSA-65 or ML-DSA-87) tokens,
   * the bearer itself stays a small Ed25519 compact JWS and the detached ML-DSA
   * signature (~4.4 KB for ML-DSA-65, ~6.2 KB for ML-DSA-87) is delivered HERE, in the introspection body (no header/cookie
   * ceiling). A PQC-capable resource server verifies it over the token's JWS
   * signing-input using the `AKP` key published in JWKS.
   *
   * Present only for `active: true` hybrid tokens; omitted entirely on a
   * classical deployment, so existing RFC 7662 consumers are unaffected.
   *
   * SECURITY: `pqc_alg` here is informational. The authoritative version,
   * algorithm and key id are the `pqc_ver` / `pqc_alg` / `pqc_kid` members of
   * the token's Ed25519-SIGNED protected header (#248 F1/F5, #740) — a verifier
   * MUST negotiate and resolve keys from those, never from this body.
   *
   * The member names are the carrier's (`hybrid-constants.ts`, #1199): the
   * body's `pqc_alg` is the header member's value under the header member's
   * name.
   */
  [PQC_SIGNATURE_MEMBER]: z.string().optional(),
  [PQC_HEADER_ALG_MEMBER]: z.string().optional(),
  /**
   * The hash-based (SLH-DSA-SHA2-128f) signature of a hybrid token whose key
   * set has an SLH-DSA key, and its algorithm (ADR-022, the 2026-12-05
   * amendment; #1248): about 22.8 KB more. As informational as `pqc_alg`:
   * the authoritative copies are the token's signed `pqc_hbs_alg` and
   * `pqc_hbs_kid`.
   */
  [PQC_HBS_SIGNATURE_MEMBER]: z.string().optional(),
  [PQC_HBS_HEADER_ALG_MEMBER]: z.string().optional(),
  /**
   * The members of a token of an Authority Tree (ADR-014 §2, #1690). Absent
   * for every other token, and while `AUTHORITY_TREE_ENABLED` is off.
   */
  jti: z.string().optional().meta({
    description:
      'The token’s own `jti`. Answered only for a token of an Authority Tree, as `tree_id`, `token_use`, `act` and `qauth_delegation` are.',
  }),
  tree_id: z.string().optional().meta({
    description:
      'The Authority Tree the token belongs to: the token’s own `tree_id`, the same on every token of the tree.',
  }),
  token_use: z.string().optional().meta({
    description: 'The token’s own `token_use`: `access`.',
  }),
  // Loose, and its nested actors unread: the answer repeats the token's claim,
  // with the members this schema does not know.
  act: z.looseObject({ sub: z.string() }).optional().meta({
    description:
      'The token’s own `act` (RFC 8693 §4.1), when it has one: the newest actor, with the actor before it in a nested `act`. For audit and display, never for an access decision.',
  }),
  qauth_delegation: qauthDelegationSchema.optional().meta({
    description:
      'Where the token stands in its Authority Tree, by QAuth’s record of it.',
  }),
  authorization_details: agentTaskDetailsSchema.optional().meta({
    description:
      'RFC 9396 §9.2: what the agent may do and where, as the token carries it. Absent when the token has none, as an exchanged token whose exchange named none.',
  }),
});

export type IntrospectResponse = z.infer<typeof introspectResponseSchema>;

/**
 * Dynamic Client Registration request body (POST /oauth/register).
 * RFC 7591 §2. Accepts the common subset of client metadata fields; any
 * unknown keys are allowed and echoed back per §3.2.1 (server MAY omit,
 * but we round-trip recognized fields only to keep DB shape bounded).
 *
 * Policy notes:
 *   - `token_endpoint_auth_method=none` marks the client as public
 *     (PKCE required).
 *   - Grant/response type consistency is enforced in the route handler,
 *     not in the schema, so we can surface a structured OAuth error.
 *   - `scope` is space-separated per RFC 7591 §2 / RFC 6749 §3.3.
 *   - RFC 7591 §3.2 requires servers to ignore unrecognized metadata fields,
 *     so this schema uses Zod's default strip behaviour (no `.strict()`).
 *
 * DELIBERATE OMISSIONS — do not "complete" these without an explicit maintainer
 * decision:
 *   - `jwks` / `jwks_uri` and `token_endpoint_auth_method: 'private_key_jwt'`
 *     (#384). A client MUST NOT be able to self-register the keys that
 *     authenticate it, nor hand the AS a URL to dereference, through an
 *     unauthenticated endpoint. `private_key_jwt` is provisioned by an
 *     operator (`db:seed-oauth-clients` manifest / admin), exactly like
 *     `max_agent_mode` and `environment`.
 *   - `urn:ietf:params:oauth:grant-type:jwt-bearer` in `grant_types`
 *     (ADR-011). ID-JAG consumption depends on an operator-configured issuer
 *     allowlist; letting a client add the grant to itself would suggest a
 *     capability it cannot actually reach and muddies the trust boundary.
 *   - `id_jag_targets` (ADR-011, #434): the foreign authorization servers and
 *     MCP servers a client may name in an ID-JAG. Operator-set through the
 *     seed manifest only, like `max_agent_mode`; the route pins it to `[]`.
 *   - `spawn_allowlist` (ADR-014 §11, #1687): the agent types an agent type may
 *     start, which join the `aud` of its tokens. Operator-set through a realm
 *     file only; the route pins it to `[]`.
 *   - `registered_rights` (ADR-014 §5, #1701): the most an agent type may ever
 *     hold. Operator-set through a realm file only; the route pins it to `{}`.
 *   - `event_audiences` (ADR-014 §7, #1678): the resources a client may report the
 *     actions of agents for. Operator-set through the seed manifest only; the route
 *     pins it to NULL.
 *   - `urn:ietf:params:oauth:grant-type:device_code` in `grant_types` (RFC
 *     8628, #659), refused here as on CIMD. The grant's known abuse is remote
 *     phishing (RFC 8628 §5.4): an attacker starts a device authorization and
 *     talks a person into entering its user code at QAuth's own verification
 *     page. A client that holds the grant is set up by an operator or by a
 *     signed-in developer, so an account answers for the name the consent
 *     page shows; an anonymous registrant would answer for nothing.
 * Since Zod strips unknown keys here, a registration request carrying any of
 * them is silently ignored rather than honoured — which is the fail-closed
 * outcome, but callers should not rely on it as the enforcement mechanism.
 *
 * ADMITTED, and why it differs from `jwt-bearer` above (#381):
 * `urn:ietf:params:oauth:grant-type:token-exchange` IS accepted here. Note the
 * asymmetry is deliberate. `jwt-bearer` is excluded because a self-registered
 * client could not reach the capability at all — the issuer allowlist is
 * operator-set, so advertising it to the client would be a lie. Token exchange
 * is the opposite: the capability IS reachable, and reaching it confers nothing
 * the client did not already hold. `handleTokenExchange` requires a
 * cryptographically valid subject token the client must already possess, and
 * preserves-or-narrows its scope and audience (GATE 4) — the delegated token is
 * never wider than the one presented. The one axis where a grant could add
 * authority, the reserved `agent:*` scope modes, is clamped to the OPERATOR-set
 * `max_agent_mode` (GATE 4c), which self-registration deliberately never sets,
 * so it stays NULL and yields no agent mode at all. What the exchange does add
 * is an `act` claim naming the agent — strictly more auditable, not less.
 *
 * Refusing it here instead would have meant withdrawing the grant from
 * `grant_types_supported` (`helpers/discovery.ts`) and from ADR-007 §2's
 * agent-native surface, i.e. deleting a shipped feature rather than finishing
 * its provisioning.
 */
export const dynamicClientRegistrationRequestSchema = z.object({
  client_name: z.string().min(1).max(255).optional(),
  // Every array goes through `boundedArray`: its length is checked before any
  // element, so the caller cannot choose how many issues the request produces.
  redirect_uris: boundedArray(
    z.array(z.string().min(1).max(2048)),
    20
  ).optional(),
  // OpenID Connect RP-Initiated Logout 1.0 §3.1 (#675): where the end-session
  // route may send the browser after a logout. Bounded like `redirect_uris`;
  // the handler checks each entry by the redirect URI rule.
  post_logout_redirect_uris: boundedArray(
    z.array(z.string().min(1).max(2048)),
    20
  ).optional(),
  // OpenID Connect Back-Channel Logout 1.0 §2.2 (#624): where QAuth POSTs a
  // logout token when a session that signed a user in to this client ends.
  // The handler checks its form, then its addresses through the egress
  // client: a private or loopback address is refused.
  backchannel_logout_uri: z.string().min(1).max(2048).optional(),
  // Back-Channel Logout 1.0 §2.2: the client needs `sid` in every logout token.
  backchannel_logout_session_required: z.boolean().optional(),
  // OpenID Connect Dynamic Client Registration 1.0 §2 (#1241): the algorithm
  // of the client's ID tokens and logout tokens. The handler refuses one the
  // realm does not sign ID tokens with now; omitted, the realm's rule.
  id_token_signed_response_alg: idTokenSignedResponseAlgSchema.optional().meta({
    description:
      "The algorithm the client's ID tokens, and the logout tokens it is sent, are signed with: one of the realm's id_token_signing_alg_values_supported it signs with now, else invalid_client_metadata. An ML-DSA value gives a plain ML-DSA JWS (RFC 9964) with no classical signature. Omitted: the realm's own algorithm.",
  }),
  grant_types: boundedArray(
    z.array(
      z.enum([
        'authorization_code',
        'refresh_token',
        'client_credentials',
        TOKEN_EXCHANGE_GRANT_TYPE,
      ])
    ),
    8
  ).optional(),
  response_types: boundedArray(z.array(z.enum(['code'])), 4).optional(),
  token_endpoint_auth_method: z
    .enum(['none', 'client_secret_basic', 'client_secret_post'])
    .optional(),
  scope: z.string().max(2048).optional(),
  // exactUrl() checks the length and character set before it parses the value;
  // `z.url().max(2048)` parsed first and measured afterwards.
  client_uri: exactUrl().optional(),
  logo_uri: exactUrl().optional(),
  tos_uri: exactUrl().optional(),
  policy_uri: exactUrl().optional(),
  contacts: boundedArray(z.array(z.email().max(255)), 10).optional(),
  software_id: z.string().max(255).optional(),
  software_version: z.string().max(64).optional(),
  /**
   * QAuth extension metadata (ADR-007 §2): marks the client as an autonomous
   * AI agent. RFC 7591 §2 permits a server to define additional client
   * metadata; this QAuth-specific flag is a plain boolean and defaults to a
   * standard (non-agent) client when omitted. Persisted as
   * `oauth_clients.is_agent` and echoed back per §3.2.1. Nothing is gated on
   * it yet — delegation / scope modes / step-up are later ADR-007 §2 issues.
   *
   * TRUST: this is self-asserted, unverified client input — the client sets
   * it in its own registration request. Later gating must treat it as
   * untrusted (verify, don't trust) and default-deny, since a client can
   * also *omit* it to dodge agent-specific controls.
   */
  is_agent: z.boolean().optional(),
});

export type DynamicClientRegistrationRequest = z.infer<
  typeof dynamicClientRegistrationRequestSchema
>;

/**
 * Dynamic Client Registration response body.
 * RFC 7591 §3.2.1. `client_secret` is omitted for public clients.
 * `client_id_issued_at` / `client_secret_expires_at` are seconds-since-epoch
 * (not milliseconds).
 */
export const dynamicClientRegistrationResponseSchema = z.object({
  client_id: z.string(),
  client_secret: z.string().optional(),
  client_id_issued_at: z.number().int().nonnegative(),
  // RFC 7591: 0 means "does not expire". We emit 0 for non-expiring secrets.
  client_secret_expires_at: z.number().int().nonnegative().optional(),
  client_name: z.string().optional(),
  redirect_uris: z.array(z.string()).optional(),
  /** Echoed when the client registered at least one (#675). */
  post_logout_redirect_uris: z.array(z.string()).optional(),
  /** Echoed when the client registered one (#624). */
  backchannel_logout_uri: z.string().optional(),
  /** Echoed with the URI (#624). */
  backchannel_logout_session_required: z.boolean().optional(),
  /** Echoed when the client registered one (#1241). */
  id_token_signed_response_alg: z.string().optional(),
  grant_types: z.array(z.string()),
  response_types: z.array(z.string()),
  token_endpoint_auth_method: z.string(),
  scope: z.string().optional(),
  client_uri: z.string().optional(),
  logo_uri: z.string().optional(),
  tos_uri: z.string().optional(),
  policy_uri: z.string().optional(),
  contacts: z.array(z.string()).optional(),
  software_id: z.string().optional(),
  software_version: z.string().optional(),
  /** QAuth extension: echoed back when the client was registered as an agent. */
  is_agent: z.boolean().optional(),
});

export type DynamicClientRegistrationResponse = z.infer<
  typeof dynamicClientRegistrationResponseSchema
>;

/**
 * OIDC userinfo response schema (GET /userinfo).
 * Returns selected claims for the authenticated end-user.
 *
 * Claims kept consistent with the ID token and discovery `claims_supported`
 * (OIDC Core §5.3 / §5.1): `sub` always; `email`, `email_verified`, `name`
 * when available. Beside them, the claims the realm's token mappers give the
 * userinfo response (#703), whatever their names: the object is loose, so
 * the serializer keeps them. No mapper writes a member named here: each is
 * reserved (`@qauth-labs/shared-claim-mappers`).
 */
export const userinfoResponseSchema = z.looseObject({
  sub: z.string().min(1),
  email: z.email().optional(),
  email_verified: z.boolean().optional(),
  name: z.string().optional(),
});

export type UserinfoResponse = z.infer<typeof userinfoResponseSchema>;
