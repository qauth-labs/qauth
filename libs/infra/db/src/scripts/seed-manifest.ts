/**
 * The seed manifest's schema, and the schemas of its sections, which the
 * realm file (`@qauth-labs/realm-file`) takes as its own `clients`,
 * `cimd_clients`, `resources` and `system_client` sections. The seed script
 * (`db:seed-oauth-clients`, the auth server's `src/seed-oauth-clients.ts`)
 * reads every manifest as a realm file since #533: {@link manifestSchema}
 * stays as the manifest's shape, which the realm file's tests hold to be a
 * subset of the format.
 */
import {
  ADMIN_API_AUDIENCE,
  agentRightsSchema,
  authorizationResponseParameterIn,
  backchannelLogoutUriProblem,
  DEVELOPER_API_AUDIENCE,
  FIRST_PARTY_PROFILES,
  FIRST_PARTY_REASON_MAX_LENGTH,
  type FirstPartyPolicy,
  firstPartyPolicySchema,
  hostedFlowsSchema,
  idTokenSignedResponseAlgSchema,
  InvalidVerifiedDomainError,
  InvalidWebAuthnOriginError,
  isNativeBrowserLegRedirectUri,
  isReservedAudience,
  isReservedQauthScope,
  normaliseVerifiedDomain,
  normaliseWebAuthnOrigin,
  protectedResourceAccessTokenAlgSchema,
  protectedResourceClientsSchema,
  protectedResourceIndicatorProblem,
  protectedResourceIndicatorSchema,
  protectedResourceNameSchema,
  protectedResourceScopesSchema,
  protectedResourceStatusSchema,
  redirectTarget,
  SPAWN_ALLOWLIST_MAX_ENTRIES,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import {
  agentModeEnum,
  grantTypeEnum,
  responseTypeEnum,
  tokenEndpointAuthMethodEnum,
} from '../lib/schema/enums';
import { systemClientSpecSchema } from '../lib/system-client/provision';
import { publicJwkSchema } from '../lib/system-client/public-jwk';

// Reuse pgEnum values to stay in lock-step with the database schema. If
// someone adds a grant type or auth method to the enum, the manifest
// validator picks it up automatically.
const grantTypeZ = z.enum(grantTypeEnum.enumValues);
const responseTypeZ = z.enum(responseTypeEnum.enumValues);
const tokenEndpointAuthMethodZ = z.enum(tokenEndpointAuthMethodEnum.enumValues);
const agentModeZ = z.enum(agentModeEnum.enumValues);

/** The grants a client listed for the management API may hold (#656). */
const MANAGEMENT_API_GRANTS: ReadonlySet<string> = new Set([
  'authorization_code',
  'refresh_token',
]);

/**
 * A single JWK inside a manifest-supplied key set: public only, with the
 * members its key type needs (`publicJwkSchema`, shared with the system
 * client's provisioner). The AS only ever needs a client's PUBLIC key to
 * verify a `private_key_jwt` assertion, so a manifest carrying a private
 * component is an operator mistake worth failing loudly on rather than
 * silently persisting into the database.
 */
const clientJwkZ = publicJwkSchema;

/**
 * One operator-set passkey origin (#467), written in the form a browser puts in
 * `clientDataJSON.origin`: an https origin, or an Android app's
 * `android:apk-key-hash:` origin. The refusal names the entry, since it is the
 * operator's own manifest.
 */
const webauthnOriginZ = z.string().transform((value, ctx) => {
  try {
    return normaliseWebAuthnOrigin(value);
  } catch (error) {
    if (!(error instanceof InvalidWebAuthnOriginError)) throw error;
    ctx.addIssue({ code: 'custom', message: `"${value}": ${error.message}` });
    return z.NEVER;
  }
});

/**
 * The domain the operator verified for the client (#593), stored in the form
 * the screens show it: lower case, `xn--` labels for an internationalised name.
 */
const verifiedDomainZ = z.string().transform((value, ctx) => {
  try {
    return normaliseVerifiedDomain(value);
  } catch (error) {
    if (!(error instanceof InvalidVerifiedDomainError)) throw error;
    ctx.addIssue({ code: 'custom', message: `"${value}": ${error.message}` });
    return z.NEVER;
  }
});

/**
 * A URL the consent screen can show where the code goes to (ADR-019 Decision
 * 6, #593). A post-logout redirect URI (#675) passes this rule.
 */
const showableUriZ = z
  .url()
  .refine((uri) => redirectTarget(uri) !== undefined, {
    error: (issue) =>
      `"${String(issue.input)}": the consent screen cannot show where this redirect URI goes: name a DNS host of valid labels, an IPv4 address or a loopback address, or a scheme of at most 64 characters`,
  });

/**
 * One redirect URI: a {@link showableUriZ} whose query carries no parameter of
 * the authorization response (OAuth 2.1, draft-ietf-oauth-v2-1@17 §2.3, #929).
 * The rule is the redirect URI's alone: a logout's answer is no authorization
 * response.
 */
const redirectUriZ = showableUriZ.refine(
  (uri) => authorizationResponseParameterIn(uri) === undefined,
  {
    error: (issue) =>
      `"${String(issue.input)}": the query carries "${authorizationResponseParameterIn(String(issue.input))}", a parameter of the authorization response, which a redirect URI must not carry`,
  }
);

/**
 * The agent types an agent type may start, each once (ADR-014 §11, #1687).
 * Whether an entry names one, and whether the client itself is one, depends on
 * the realm too: the import checks it (`spawnAllowlistIssues`).
 */
const spawnAllowlistZ = z
  .array(z.string().min(1).max(255))
  .max(SPAWN_ALLOWLIST_MAX_ENTRIES)
  .superRefine((entries, ctx) => {
    for (const [index, entry] of entries.entries()) {
      if (entries.indexOf(entry) === index) continue;
      ctx.addIssue({
        code: 'custom',
        message: `"${entry}" is in spawn_allowlist already: list each agent type once`,
        path: [index],
      });
    }
  })
  .meta({ uniqueItems: true });

/**
 * A resource a client may report about (ADR-014 §7, #1678), by the rules of a
 * registered resource. The refusal names the entry, since it is the operator's own
 * manifest.
 */
const eventAudienceZ = z.string().superRefine((value, ctx) => {
  const problem = protectedResourceIndicatorProblem(value);
  if (problem !== undefined)
    ctx.addIssue({
      code: 'custom',
      message: `"${value}": an entry of event_audiences ${problem}`,
    });
});

export const clientSpecSchema = z
  .object({
    client_id: z.string().min(1).max(255),
    name: z.string().min(1).max(255),
    description: z.string().max(2000).optional(),
    grant_types: z.array(grantTypeZ).min(1),
    response_types: z.array(responseTypeZ).optional(),
    scopes: z.array(z.string().min(1)).optional(),
    // #891: the scopes the `client_credentials` grant may issue, out of
    // `scopes`. Its tokens name no user, so a client that also signs users in
    // (a relying party that receives SSF events, say) lists only the scopes it
    // needs as itself, `ssf:stream`, and keeps the scopes its users grant it
    // on their tokens. Operator-set only, like `id_jag_targets`: no
    // registration path accepts it. Omitted ⇒ NULL ⇒ the grant may issue any
    // scope of `scopes`.
    client_credentials_scopes: z
      .array(z.string().min(1))
      .min(1, {
        error:
          'client_credentials_scopes is empty: to let the client get no token as itself, leave client_credentials out of grant_types',
      })
      .optional(),
    audience: z.array(z.string().min(1)).nullable().optional(),
    // Each one a URI the consent screen can show where the code goes to
    // (ADR-019 Decision 6, #593), as every registration path requires.
    redirect_uris: z.array(redirectUriZ).optional(),
    // OpenID Connect RP-Initiated Logout 1.0 §3.1 (#675): where the
    // end-session route may send the browser after a logout, matched exactly.
    // Each entry passes the redirect URI rule. Omitted ⇒ `[]` ⇒ never
    // redirect.
    post_logout_redirect_uris: z.array(showableUriZ).optional(),
    // OpenID Connect Back-Channel Logout 1.0 §2.2 (#624): where QAuth POSTs a
    // logout token when a session that signed a user in to this client ends.
    // An https URI with no credentials and no fragment. The operator sets it
    // as an admin (ADR-019 Decision 8): delivery checks its addresses through
    // the egress client, and only the deployment allowlist lets it reach a
    // private one. Omitted ⇒ NULL ⇒ no logout token.
    backchannel_logout_uri: z
      .string()
      .superRefine((uri, ctx) => {
        const problem = backchannelLogoutUriProblem(uri);
        if (problem !== undefined) {
          ctx.addIssue({
            code: 'custom',
            message: `"${uri}": backchannel_logout_uri ${problem}`,
          });
        }
      })
      .optional(),
    // Back-Channel Logout 1.0 §2.2: the client needs `sid` in every logout
    // token. Omitted ⇒ false.
    backchannel_logout_session_required: z.boolean().optional(),
    // OpenID Connect Dynamic Client Registration 1.0 §2 (#1241): the
    // algorithm of the client's ID tokens and the logout tokens it is sent.
    // The import refuses one the realm does not sign ID tokens with when it
    // applies the file. An ML-DSA value gives a plain ML-DSA JWS with no
    // classical signature. Omitted ⇒ NULL ⇒ the realm's own algorithm.
    id_token_signed_response_alg: idTokenSignedResponseAlgSchema.optional(),
    require_pkce: z.boolean().optional(),
    token_endpoint_auth_method: tokenEndpointAuthMethodZ.optional(),
    // ADR-007 §2: classify a seeded client as an autonomous AI agent.
    // Defaults to false (standard client) when omitted, mirroring the schema
    // column default so existing manifests are unaffected.
    is_agent: z.boolean().optional(),
    // ADR-007 §2 (#184): operator-set MAXIMUM agent scope mode. This is the
    // intended provisioning path for the cap — it is deliberately NOT
    // accepted from a client's own DCR/CIMD registration (an escalation
    // control must be server-set). Omitted ⇒ NULL ⇒ no agent mode permitted
    // (deny-by-default). Only meaningful together with `is_agent: true`.
    max_agent_mode: agentModeZ.optional(),
    // ADR-014 §1 and §11 (#1687): the agent types this agent type may start,
    // by `client_id`, itself among them when it may start its own type. Like
    // `max_agent_mode`, no registration path, CIMD document or the developer
    // API accepts it. Omitted ⇒ `[]` ⇒ it starts none, and the `aud` of its
    // tokens stays what it is.
    spawn_allowlist: spawnAllowlistZ.optional(),
    // ADR-014 §5 (#1701): the most an agent of this type may ever hold, by
    // credential adapter: its `actions` and, where the operator bounds them,
    // its `locations`. Like `spawn_allowlist`, no registration path, CIMD
    // document or the developer API accepts it. Omitted ⇒ `{}` ⇒ no right at
    // all: an authorization request that asks for one is refused.
    registered_rights: agentRightsSchema.optional(),
    // ADR-014 §7 (#1678): the resources this client may report the actions of
    // agents for, each exactly as the `aud` of a token names it. Like
    // `max_agent_mode`, no registration path, CIMD document or the developer API
    // accepts it. Omitted or `[]` ⇒ NULL ⇒ no report of the client is taken.
    event_audiences: z.array(eventAudienceZ).optional(),
    // ADR-011 (#434): the foreign authorization servers and MCP servers this
    // client may name when it mints an ID-JAG, and the resources it may redeem
    // one for. Separate from `audience`, which bounds the QAuth tokens
    // `client_credentials` issues. Like `max_agent_mode`, this manifest is the
    // only path that sets it. Omitted ⇒ `[]` ⇒ no ID-JAG target (deny).
    id_jag_targets: z.array(z.string().min(1)).optional(),
    // RFC 7591 §2 client JWKS, consumed by `private_key_jwt` client
    // authentication (#384). This is the ONLY provisioning path for it:
    // `POST /oauth/register` (DCR) does not accept `jwks` / `jwks_uri` or the
    // `private_key_jwt` auth method, so a client cannot self-register the keys
    // that authenticate it — same operator-set posture as `max_agent_mode`.
    jwks: z.object({ keys: z.array(clientJwkZ).min(1).max(20) }).optional(),
    jwks_uri: z.url().max(2048).optional(),
    // ADR-017 Decision 14 (#467): the origins a native app's passkey
    // ceremonies may come from, beside the realm's own. Operator-set only, like
    // `jwks`: no registration path accepts it, so a client cannot widen where
    // its passkeys may be used.
    webauthn_allowed_origins: z.array(webauthnOriginZ).max(20).optional(),
    // RFC 9449 §5.2 (ADR-014 §3, ADR-017 phase F3, #480): the client always
    // uses DPoP at the token endpoint, so a token request without a proof is
    // refused while DPOP_ENABLED is on. Operator-set only, like
    // `max_agent_mode`: no registration path accepts it. Omitted ⇒ true for a
    // `native_backend` client (ADR-017 question 24, #716) and, while the Authority
    // Tree is on, for an agent type (#1691), false for any other.
    dpop_bound_access_tokens: z.boolean().optional(),
    // ADR-019 Decision 6 (#593): the domain consent, device-code entry, logout
    // and the account console show first for this client, above the name it
    // declares. Admin-set only: setting it is a security operation of the
    // admin API (`clients.update`), and until that ships this manifest is the
    // only path. No registration path accepts it. Omitted ⇒ NULL ⇒ the
    // screens say the app is unverified.
    verified_domain: verifiedDomainZ.optional(),
    // ADR-017 Decision 2 (#631): the client's first-party profile. Set it only
    // for an app the entity that operates this server controls and that users
    // see under that entity's brand; another entity's app, a tenant's
    // included, uses `/oauth/authorize` as a third party. `web_redirect` earns
    // the consent waiver at `/oauth/authorize`; `native_backend` reaches the
    // authorization challenge endpoint. Operator-set only, like
    // `max_agent_mode`: no registration path accepts it, and the database
    // refuses it on a dynamic, CIMD, agent or developer-owned client. Removing
    // it on `--rotate` revokes every refresh token of the client. Omitted ⇒
    // NULL ⇒ not first party.
    first_party_profile: z.enum(FIRST_PARTY_PROFILES).optional(),
    // A `native_backend` client's policy: `flows` (default `["login"]`),
    // `email_code_after_password` (only false for now), `pkce_required` (default
    // true). Strict: an unknown member is refused. Omitted on a native
    // profile ⇒ the defaults.
    first_party_policy: firstPartyPolicySchema.optional(),
    // The operator's written reason for the profile, stored with the client
    // and recorded in its `client.first_party_changed` event. Required with a
    // profile, refused without one.
    first_party_reason: z
      .string()
      .trim()
      .min(1)
      .max(FIRST_PARTY_REASON_MAX_LENGTH)
      .optional(),
    // ADR-017 Decision 8 (#640): the hosted flows this redirect-flow client
    // may start beyond sign-in. `["register"]` lets it start registration with
    // `prompt=create`, while the realm allows sign-up too (`accounts.allowSignUp`).
    // Operator-set only, like `first_party_profile`: no registration path
    // accepts it. Omitted ⇒ NULL ⇒ none; removed on `--rotate` ⇒ cleared.
    hosted_flows: hostedFlowsSchema.optional(),
    // ADR-017 Decision 7 (#643): a registration this client starts passes
    // the bot challenge first, whatever the realm's policy. Operator-set
    // only, like `hosted_flows`. Omitted or false ⇒ NULL ⇒ the realm's
    // policy decides; removed on `--rotate` ⇒ cleared.
    registration_challenge: z.boolean().optional(),
    // ADR-017 Decision 12 and question 8 (#656): the management API's
    // allowlist. `true` lets the management API (`/api/clients` and a
    // dynamic registration's attribution) take this
    // client's access tokens beside the system client's: an operator-listed
    // public CLI client that signs a developer in with the code flow, PKCE
    // and a loopback redirect, so scripts get management tokens. Its tokens
    // still need the developer API's audience as their only audience and the
    // developer scope of each operation. Operator-set only, like
    // `registration_challenge`: no registration path, CIMD or the developer
    // API accepts it, and the database refuses it on a dynamic, CIMD, agent
    // or developer-owned client. Omitted or false ⇒ NULL ⇒ not listed;
    // removed on `--rotate` or `--sync` ⇒ cleared.
    management_api_access: z.boolean().optional(),
  })
  .strict()
  // RFC 7591 §2: "The `jwks_uri` and `jwks` parameters MUST NOT both be
  // present in the same request or response." Enforced HERE, at the validation
  // layer, rather than as a DB CHECK so the operator gets a message naming the
  // conflict instead of a constraint violation.
  .refine(
    (spec) =>
      spec.hosted_flows === undefined ||
      spec.hosted_flows.length === 0 ||
      spec.grant_types.includes('authorization_code'),
    {
      message:
        'hosted_flows requires the authorization_code grant: a hosted flow ends in an authorization code',
      path: ['hosted_flows'],
    }
  )
  .refine((spec) => !(spec.jwks && spec.jwks_uri), {
    message:
      'jwks and jwks_uri are mutually exclusive (RFC 7591 §2) — set at most one',
    path: ['jwks'],
  })
  // #522: no client that authenticates with a secret, or as a public client,
  // holds the admin API's audience: the token endpoint would refuse it on
  // every grant, so the seed says so first.
  .refine(
    (spec) =>
      !(spec.audience ?? []).includes(ADMIN_API_AUDIENCE) ||
      spec.token_endpoint_auth_method === 'private_key_jwt',
    {
      message: `audience lists the admin API's audience (${ADMIN_API_AUDIENCE}), which only a client with token_endpoint_auth_method=private_key_jwt may hold: no client_secret_* or public client gets an admin token`,
      path: ['audience'],
    }
  )
  // Fail closed on a half-provisioned private_key_jwt client: without a key
  // set there is nothing to verify an assertion against, so the client could
  // never authenticate. Surfacing that at seed time beats a runtime
  // `invalid_client` nobody can explain.
  .refine(
    (spec) =>
      spec.token_endpoint_auth_method !== 'private_key_jwt' ||
      Boolean(spec.jwks || spec.jwks_uri),
    {
      message:
        'token_endpoint_auth_method=private_key_jwt requires either jwks or jwks_uri',
      path: ['token_endpoint_auth_method'],
    }
  )
  // #1678: a public client proves nothing by its `client_id`, so nothing it says
  // of an agent is taken.
  .refine(
    (spec) =>
      (spec.event_audiences ?? []).length === 0 ||
      spec.token_endpoint_auth_method !== 'none',
    {
      message:
        'event_audiences cannot be set on a public client (token_endpoint_auth_method=none): only a client that proves who it is may report what an agent did',
      path: ['event_audiences'],
    }
  )
  // #891: the list narrows `scopes` for one grant, so it names only scopes
  // the client holds, and only on a client that has the grant.
  .refine(
    (spec) =>
      spec.client_credentials_scopes === undefined ||
      spec.grant_types.includes('client_credentials'),
    {
      message:
        'client_credentials_scopes applies only to a client with the client_credentials grant',
      path: ['client_credentials_scopes'],
    }
  )
  .superRefine((spec, ctx) => {
    const held = new Set(spec.scopes ?? []);
    for (const scope of spec.client_credentials_scopes ?? []) {
      if (held.has(scope)) continue;
      ctx.addIssue({
        code: 'custom',
        message: `"${scope}" is in client_credentials_scopes but not in scopes: the list may name only scopes the client holds`,
        path: ['client_credentials_scopes'],
      });
    }
  })
  // ADR-017 Decision 2 (#631). The database CHECKs hold the profile's shape
  // on every path; these say what is wrong in the operator's own terms first,
  // and add the rules only the seed can check.
  .refine(
    (spec) =>
      spec.first_party_profile === undefined ||
      spec.first_party_reason !== undefined,
    {
      message:
        "first_party_profile requires first_party_reason: a written reason why this deployment's operator controls the app and users see it under the operator's brand",
      path: ['first_party_reason'],
    }
  )
  .refine(
    (spec) =>
      spec.first_party_reason === undefined ||
      spec.first_party_profile !== undefined,
    {
      message:
        'first_party_reason applies only together with first_party_profile',
      path: ['first_party_reason'],
    }
  )
  .refine(
    (spec) =>
      spec.first_party_policy === undefined ||
      spec.first_party_profile === 'native_backend',
    {
      message:
        'first_party_policy applies only to first_party_profile=native_backend',
      path: ['first_party_policy'],
    }
  )
  .refine(
    (spec) =>
      spec.first_party_profile === undefined ||
      spec.token_endpoint_auth_method === 'private_key_jwt',
    {
      message:
        'first_party_profile requires token_endpoint_auth_method=private_key_jwt: no first-party client authenticates with a secret or as a public client',
      path: ['token_endpoint_auth_method'],
    }
  )
  .refine(
    (spec) => spec.first_party_profile === undefined || spec.is_agent !== true,
    {
      message: 'first_party_profile cannot be set on an agent (is_agent: true)',
      path: ['first_party_profile'],
    }
  )
  .refine(
    (spec) =>
      spec.first_party_profile !== 'native_backend' ||
      Boolean(spec.jwks || spec.jwks_uri),
    {
      message:
        "first_party_profile=native_backend requires the backend's public keys: set jwks or jwks_uri",
      path: ['first_party_profile'],
    }
  )
  .refine(
    (spec) =>
      spec.first_party_profile !== 'native_backend' ||
      spec.grant_types.includes('authorization_code'),
    {
      message:
        'first_party_profile=native_backend requires the authorization_code grant',
      path: ['grant_types'],
    }
  )
  .refine(
    (spec) =>
      spec.first_party_profile !== 'native_backend' ||
      (spec.redirect_uris ?? []).some(isNativeBrowserLegRedirectUri),
    {
      message:
        'first_party_profile=native_backend requires at least one redirect URI for the browser leg: an https URI, a private-use scheme in reverse domain-name form (com.example.app:/callback) or an http loopback IP literal (http://127.0.0.1/callback)',
      path: ['redirect_uris'],
    }
  )
  // #656: a management token names the developer who signed in, so the
  // client signs people in; and it carries the developer API's audience,
  // which the client must list to be issued it. The database refuses the
  // flag on an agent; this says so in the operator's terms first.
  .refine(
    (spec) =>
      spec.management_api_access !== true ||
      spec.grant_types.includes('authorization_code'),
    {
      message:
        'management_api_access requires the authorization_code grant: a management token names the developer who signed in',
      path: ['management_api_access'],
    }
  )
  .refine(
    (spec) =>
      spec.management_api_access !== true ||
      (spec.audience ?? []).includes(DEVELOPER_API_AUDIENCE),
    {
      message: `management_api_access requires audience to list the developer API's audience (${DEVELOPER_API_AUDIENCE}): the management API takes only tokens for it`,
      path: ['audience'],
    }
  )
  .refine(
    (spec) => spec.management_api_access !== true || spec.is_agent !== true,
    {
      message:
        'management_api_access cannot be set on an agent (is_agent: true)',
      path: ['management_api_access'],
    }
  )
  // ADR-017 question 8: the CLI client has no first-party profile, so the
  // ordinary consent rules apply, never the waiver of Decision 9.
  .refine(
    (spec) =>
      spec.management_api_access !== true ||
      spec.first_party_profile === undefined,
    {
      message:
        'management_api_access cannot be set on a first-party client: the person consents to a script, the waiver never stands for it',
      path: ['first_party_profile'],
    }
  )
  // Only the grants a sign-in at the browser gives: no other grant mints
  // the client's tokens without the person at `/oauth/authorize`. The CHECK
  // `oauth_clients_management_api_access_operator_only` holds both rules.
  .refine(
    (spec) =>
      spec.management_api_access !== true ||
      (spec.grant_types ?? []).every((grant) =>
        MANAGEMENT_API_GRANTS.has(grant)
      ),
    {
      message:
        'management_api_access allows only the authorization_code and refresh_token grants: no other grant may mint management tokens without the person at the browser',
      path: ['grant_types'],
    }
  );

/** Printable ASCII without the space: every character RFC 3986 allows in a URI. */
const URI_CHARACTERS = /^[\x21-\x7E]*$/;

/**
 * Whether `value` has the shape the auth server's `isCimdClientId`
 * (`apps/auth-server/src/app/helpers/cimd.ts`) resolves as a CIMD `client_id`:
 * an ASCII `https` URL with a path beyond `/`, no userinfo and no fragment,
 * already in the form the auth server fetches, which it never normalises
 * (CIMD -03 §3, #1178): no upper-case scheme or host, no default port, no dot
 * segment. A `client_id` of any other shape would never be resolved from a
 * document, so the seed refuses it rather than write a row the auth server
 * cannot use.
 */
export function isCimdClientIdShape(value: string): boolean {
  if (!URI_CHARACTERS.test(value) || value.includes('#')) return false;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' || parsed.href !== value) return false;
  if (parsed.username !== '' || parsed.password !== '') return false;
  return parsed.pathname !== '' && parsed.pathname !== '/';
}

/**
 * An operator's grant to a CIMD client (#770): the scopes it may receive, the
 * scopes the `client_credentials` grant may issue it (#956) and the audience
 * its tokens default to. Nothing else, because the client's metadata document
 * owns every other field and re-resolution rewrites them (ADR-012). No secret
 * either: a CIMD client has none.
 */
export const cimdClientSpecSchema = z
  .object({
    client_id: z.string().min(1).max(255).refine(isCimdClientIdShape, {
      message:
        'client_id must be a CIMD client_id: an https URL with a path, no userinfo and no fragment, written as fetched (lower-case host, no default port, no dot segments)',
    }),
    // Required, so an entry always states the grant. An empty list grants
    // nothing, which is how an operator withdraws one. No scope in QAuth's own
    // `qauth:` namespace (#507, ADR-019 Decision 7): a CIMD client is a
    // self-described public client, and the admin API's scopes are reached
    // only through admin grants (#510), never through this file's grant to a
    // document anyone can host.
    scopes: z.array(
      z
        .string()
        .min(1)
        .refine((scope) => !isReservedQauthScope(scope), {
          error: (issue) =>
            `"${String(issue.input)}" is in the "qauth:" scope namespace, which is reserved for QAuth's own scopes: a CIMD client is never granted one`,
        })
    ),
    // #956: the scopes the `client_credentials` grant may issue to the
    // client, out of `scopes`. Its grant types are its document's, so the
    // document's host, not the operator, decides whether it holds the grant
    // (with `private_key_jwt` and a key set), and the grant's tokens name no
    // user. The token endpoint therefore issues a CIMD client nothing on that
    // grant unless this list names the scopes it may get as itself. Omitted
    // ⇒ NULL ⇒ none. Unlike a `clients` entry, the grant cannot be checked
    // here: the document may add or drop it at any re-resolution.
    client_credentials_scopes: z
      .array(z.string().min(1))
      .min(1, {
        error:
          'client_credentials_scopes is empty: leave it out, and the client_credentials grant issues this CIMD client no token',
      })
      .optional(),
    // Never a QAuth API audience (#509, ADR-019 Decision 7): a CIMD client is
    // whoever controls its URL, and it never holds a family audience, as its
    // own document cannot claim one either. A pre-registered client of
    // `clients` may.
    audience: z
      .array(
        z
          .string()
          .min(1)
          .refine((value) => !isReservedAudience(value), {
            error: (issue) =>
              `"${String(issue.input)}" is in the "urn:qauth:aud:" audience namespace, which is reserved for QAuth's own API audiences: a CIMD client is never granted one`,
          })
      )
      .nullable()
      .optional(),
  })
  .strict()
  // #956: the list narrows `scopes` for one grant, so it names only scopes
  // the entry grants, and with them none of QAuth's own.
  .superRefine((spec, ctx) => {
    const held = new Set(spec.scopes);
    for (const scope of spec.client_credentials_scopes ?? []) {
      if (held.has(scope)) continue;
      ctx.addIssue({
        code: 'custom',
        message: `"${scope}" is in client_credentials_scopes but not in scopes: the list may name only scopes the client is granted`,
        path: ['client_credentials_scopes'],
      });
    }
  });

/**
 * A protected resource the realm registers (#1087): its RFC 8707 resource
 * indicator, the scopes it defines with their consent texts by locale, and
 * who may ask for them, `"any_client"` (every client of the realm, CIMD and
 * dynamically registered ones included) or a list of `client_id`s. A scope it
 * defines is granted only when an authorization request names the resource,
 * to a client it is open to, whatever the client's own `scopes` hold. The
 * rules are the admin API's (`@qauth-labs/shared-validation`).
 */
export const resourceSpecSchema = z
  .object({
    resource: protectedResourceIndicatorSchema,
    scopes: protectedResourceScopesSchema,
    clients: protectedResourceClientsSchema,
    // #1177: left out, the resource's access tokens are signed with the
    // realm's own algorithm, as every access token is.
    access_token_signing_alg: protectedResourceAccessTokenAlgSchema
      .optional()
      .describe(
        "The algorithm the resource's access tokens are signed with in place of the realm's own: RS256, with the realm's active RS256 token_signing key, for a resource server that verifies RSA signatures only; or ML-DSA-44, ML-DSA-65 or ML-DSA-87, a plain ML-DSA JWS with no classical signature, with the realm's active ml_dsa_token_signing key of the set (#1241). Left out, they are signed with the realm's classical key, EdDSA or ES384. A token is issued for one algorithm: a request that names this resource beside an audience of the other is refused (invalid_target)."
      ),
    // #605: what the consoles call the resource server, and where it
    // stands. An import reads either left out as none and approved, as an
    // export leaves them out; the seed leaves a stored one as it is.
    name: protectedResourceNameSchema
      .optional()
      .describe(
        'What the consoles call the resource server (#605). Left out, an import stores none; the seed keeps the stored name.'
      ),
    status: protectedResourceStatusSchema
      .optional()
      .describe(
        'Where the resource server stands (#605): approved, the only status in force, or pending, rejected or disabled, in which it binds no scope and no token names it (invalid_target). Left out, an import makes it approved, as an export leaves out an approved one; the seed registers it approved and keeps a stored status.'
      ),
  })
  .strict();

export const manifestSchema = z
  .object({
    realm: z.string().min(1),
    clients: z.array(clientSpecSchema).optional(),
    cimd_clients: z.array(cimdClientSpecSchema).optional(),
    // #1087: the realm's protected resources. Each entry converges the
    // realm's registration of its resource on the entry; a resource the
    // section does not list is left alone, so removing an entry removes
    // nothing (the admin API's `resourceServers.delete` does).
    resources: z.array(resourceSpecSchema).optional(),
    // ADR-017 phase F0 (#631): the developer portal's system client, as a
    // `private_key_jwt` client with the `web_redirect` first-party profile
    // and the portal's callback. A section without `client_id` takes the
    // seed's SYSTEM_CLIENT_ID ({@link parseManifest}), `system` when that is
    // unset, as the auth server does. The migration runner provisions the
    // same row from its SYSTEM_CLIENT_* environment.
    system_client: systemClientSpecSchema.optional(),
  })
  .strict()
  .refine(
    (m) =>
      (m.clients?.length ?? 0) +
        (m.cimd_clients?.length ?? 0) +
        (m.resources?.length ?? 0) >
        0 || m.system_client !== undefined,
    {
      message:
        'the manifest lists nothing: add an entry to clients, cimd_clients, resources or system_client',
      path: ['clients'],
    }
  )
  // One registration per resource indicator, as the realm holds one.
  .superRefine((m, ctx) => {
    const seen = new Set<string>();
    (m.resources ?? []).forEach((entry, index) => {
      if (seen.has(entry.resource)) {
        ctx.addIssue({
          code: 'custom',
          message: `"${entry.resource}" is listed twice in resources`,
          path: ['resources', index, 'resource'],
        });
      }
      seen.add(entry.resource);
    });
  })
  // The system client is provisioned by its own section only, so the rules
  // of its row never meet a `clients` entry's.
  .refine(
    (m) =>
      m.system_client === undefined ||
      ![...(m.clients ?? []), ...(m.cimd_clients ?? [])].some(
        ({ client_id }) => client_id === m.system_client?.client_id
      ),
    {
      message:
        'the system client is listed twice: provision it under system_client only, not under clients or cimd_clients',
      path: ['system_client'],
    }
  )
  // One row per client_id: a CIMD entry may not name a client the manifest
  // also provisions, or another CIMD entry.
  .refine(
    (m) => {
      const seen = new Set((m.clients ?? []).map((c) => c.client_id));
      for (const { client_id } of m.cimd_clients ?? []) {
        if (seen.has(client_id)) return false;
        seen.add(client_id);
      }
      return true;
    },
    {
      message: 'a cimd_clients client_id is listed twice in the manifest',
      path: ['cimd_clients'],
    }
  );

export type ClientSpec = z.infer<typeof clientSpecSchema>;

/** A client's first-party columns, as the manifest sets them. */
export interface ClientFirstPartyColumns {
  readonly profile: (typeof FIRST_PARTY_PROFILES)[number] | null;
  readonly policy: FirstPartyPolicy | null;
  readonly reason: string | null;
}

/**
 * The first-party columns a client entry writes (#631). A `native_backend`
 * entry with no policy gets the policy's defaults, so the stored row always
 * holds every member; every other entry writes NULL for all three, which on
 * `--rotate` removes a profile the row had.
 */
export function firstPartyColumnsOf(spec: ClientSpec): ClientFirstPartyColumns {
  const profile = spec.first_party_profile ?? null;
  if (profile === null) return { profile: null, policy: null, reason: null };
  return {
    profile,
    policy:
      profile === 'native_backend'
        ? (spec.first_party_policy ?? firstPartyPolicySchema.parse({}))
        : null,
    reason: spec.first_party_reason ?? null,
  };
}

/**
 * The `hosted_flows` column a client entry writes (#640): the manifest's list,
 * or NULL when the entry has none or an empty one, so `--rotate` clears a
 * list the manifest no longer names.
 */
export function hostedFlowsColumnOf(spec: ClientSpec): string[] | null {
  const flows = spec.hosted_flows;
  return flows === undefined || flows.length === 0 ? null : [...flows];
}

/**
 * The `registration_challenge` column a client entry writes (#643): `true`
 * when the entry requires the challenge, NULL otherwise, so `--rotate`
 * clears a requirement the manifest no longer names.
 */
export function registrationChallengeColumnOf(spec: ClientSpec): true | null {
  return spec.registration_challenge === true ? true : null;
}
export type CimdClientSpec = z.infer<typeof cimdClientSpecSchema>;
export type ResourceSpec = z.infer<typeof resourceSpecSchema>;
export type Manifest = z.infer<typeof manifestSchema>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Parse a manifest with {@link manifestSchema}. A `system_client` section
 * that names no `client_id` takes `SYSTEM_CLIENT_ID` from `env` when it is
 * set, before the schema's default (`system`) fills it: the auth server and
 * the migration runner use that id, so the seed must provision the same row.
 *
 * @throws ZodError when the manifest is not valid
 */
export function parseManifest(
  raw: unknown,
  env: Readonly<Record<string, string | undefined>> = {}
): Manifest {
  const configured = env['SYSTEM_CLIENT_ID']?.trim();
  if (
    configured &&
    isRecord(raw) &&
    isRecord(raw['system_client']) &&
    raw['system_client']['client_id'] === undefined
  ) {
    return manifestSchema.parse({
      ...raw,
      system_client: { ...raw['system_client'], client_id: configured },
    });
  }
  return manifestSchema.parse(raw);
}
