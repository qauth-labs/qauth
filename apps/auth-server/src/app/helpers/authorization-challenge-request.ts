import { readIdentifier } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import { env } from '../../config/env';
import {
  accessTokenAlgorithmOf,
  AUDIENCE_ALGORITHM_CONFLICT_REASON,
  needsRegisteredResources,
  RESOURCE_NOT_LISTED_REASON,
  unlistedAlgorithmResources,
} from './access-token-algorithm';
import { waivesPkce } from './authorization-code';
import {
  findExceedingAgentScopesForClient,
  firstPartyFieldsOf,
  type OAuthClientLike,
  unlistedReservedAudiences,
} from './client-auth';
import {
  type AdministrativeConsent,
  administrativeConsentFor,
} from './consent';
import { resolveEnvironmentPolicy } from './environment-policy';
import {
  isRedirectUriAllowedForPolicy,
  redirectUriMatchesRegistered,
} from './oauth-redirect';
import {
  grantRequestedScopes,
  registeredResourcesOf,
  RESOURCE_NOT_APPROVED_REASON,
  scopesOnlyAResourceGrants,
  withheldResources,
} from './protected-resources';
import type { RealmRow } from './request-realm';
import { scopeCatalogOf, withCatalogCeiling } from './scope-catalog';

/**
 * THE AUTHORIZATION REQUEST OF THE AUTHORIZATION CHALLENGE ENDPOINT (#665;
 * ADR-017 Decision 3): the parameters round 0 carries, frozen for the
 * transaction, and the checks the engine's rule 4 asks of them on every round.
 *
 * Round 0's parameters are kept as they came (bounded by the route's schema)
 * in the `auth_session` state, and every round checks them again against the
 * client as it is now, as the authorization endpoint would: an operator who
 * removes a redirect URI or a scope mid-transaction is heard at the next
 * round. A later round that carries one of them is refused before its handle
 * is taken ({@link frozenParametersIn}).
 *
 * The checks, in ADR-017 Decision 4's rule-4 order, the first unmet one
 * deciding:
 *
 * 1. `response_type`: `code`, else 400 `unsupported_response_type`.
 * 2. PKCE: `code_challenge` with `code_challenge_method=S256`, both or
 *    neither; neither only for a client whose operator set
 *    `pkce_required: false` (`waivesPkce`). Else 400 `invalid_request`.
 * 3. `redirect_uri`, when sent: one the client registered, which its
 *    environment permits, as at `/oauth/authorize`. Else 400
 *    `invalid_request`.
 * 4. `login_hint`, when sent: an email address (`readIdentifier`), else 400
 *    `invalid_request`.
 * 5. `acr_values`: 400 `unmet_authentication_requirements` (RFC 9470 §5).
 * 6. `prompt`, space-separated: `login`, `consent`, `create` or `none`
 *    alone; any other value, or `none` beside another, is 400
 *    `invalid_request`; `none` is 400 `login_required`; `create` without the
 *    `openid` scope is 400 `invalid_request` (Prompt Create 1.0 §4.1);
 *    `consent` continues in a browser.
 * 7. `scope` and `resource`, as at `/oauth/authorize`: an agent-mode scope
 *    is 400 `invalid_scope`; a resource the client may not be issued a token
 *    for 400 `invalid_target`; a scope the client may not have is dropped;
 *    and a request the administrative consent does not cover (a dangerous
 *    scope, or one only the user's consent covers, ADR-017 Decision 9)
 *    continues in a browser.
 * 8. A registration or a reset under `max_age` or `prompt=login` continues
 *    in a browser: neither proves an authenticator (Decision 8).
 * 9. `interaction_types_supported` absent: continue in a browser.
 *
 * `state` and `nonce` are bound to the code; `state` is never echoed, as
 * this endpoint never redirects.
 */

/**
 * The authorization-request parameters (ADR-017 Decision 3): read at round 0,
 * refused on a later round.
 */
export const AUTHORIZATION_REQUEST_PARAMETERS = [
  'response_type',
  'code_challenge',
  'code_challenge_method',
  'scope',
  'resource',
  'nonce',
  'state',
  'max_age',
  'prompt',
  'acr_values',
  'redirect_uri',
  'interaction_types_supported',
] as const;

export type AuthorizationRequestParameter =
  (typeof AUTHORIZATION_REQUEST_PARAMETERS)[number];

/** The longest value of a frozen parameter: the endpoint's body limit (16 KiB). */
export const FROZEN_PARAMETER_MAX_LENGTH = 16 * 1024;

/** Round 0's authorization request as the transaction keeps it: each parameter as it came. */
export type FrozenAuthorizationRequest = Readonly<
  Partial<Record<AuthorizationRequestParameter | 'login_hint', string>>
>;

/** The `prompt` values this endpoint acts on (ADR-017 Decision 3). */
const CHALLENGE_PROMPT_VALUES: ReadonlySet<string> = new Set([
  'login',
  'consent',
  'create',
  'none',
]);

/** A parameter's value, or `undefined` when it is absent or empty (RFC 6749 §3.1). */
function valueOf(
  body: Readonly<Record<string, unknown>>,
  name: string
): string | undefined {
  const value = body[name];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/** The authorization-request parameters `body` carries, with a value: what round 0 freezes. */
export function frozenRequestOf(
  body: Readonly<Record<string, unknown>>
): FrozenAuthorizationRequest {
  const frozen: Partial<
    Record<AuthorizationRequestParameter | 'login_hint', string>
  > = {};
  for (const name of [
    ...AUTHORIZATION_REQUEST_PARAMETERS,
    'login_hint',
  ] as const) {
    const value = valueOf(body, name);
    if (value !== undefined) frozen[name] = value;
  }
  return frozen;
}

/**
 * The authorization-request parameters a later round carries, with a value:
 * each is refused there (ADR-017 Decision 3). `login_hint` is not among
 * them: it is an answer member too.
 */
export function frozenParametersIn(
  body: Readonly<Record<string, unknown>>
): string[] {
  return AUTHORIZATION_REQUEST_PARAMETERS.filter(
    (name) => valueOf(body, name) !== undefined
  );
}

/** The values of a `prompt`, each once. */
export function promptValuesOf(prompt: string | undefined): string[] {
  return [
    ...new Set((prompt ?? '').split(' ').filter((value) => value.length > 0)),
  ];
}

/** Whether the request asks for a fresh sign-in: `max_age` or `prompt=login` (ADR-017 Decision 3). */
export function asksFreshSignIn(frozen: FrozenAuthorizationRequest): boolean {
  return (
    frozen.max_age !== undefined ||
    promptValuesOf(frozen.prompt).includes('login')
  );
}

/** Why a request is sent on to a browser with `redirect_to_web`. */
export type ChallengeRedirectReason =
  | 'prompt_consent'
  | 'consent_required'
  | 'fresh_sign_in'
  | 'no_interaction_types';

/** Why a check refused the request, as `authorize_challenge.request_rejected` records it. */
export type ChallengeRequestRefusalReason =
  | 'unsupported_response_type'
  | 'pkce_missing'
  | 'pkce_incomplete'
  | 'pkce_method_unsupported'
  | 'redirect_uri_not_registered'
  | 'redirect_uri_not_permitted'
  | 'login_hint_invalid'
  | 'acr_values'
  | 'prompt_unsupported'
  | 'prompt_none'
  | 'create_without_openid'
  | 'agent_scope_mode_exceeded'
  | typeof RESOURCE_NOT_LISTED_REASON
  | typeof RESOURCE_NOT_APPROVED_REASON
  | typeof AUDIENCE_ALGORITHM_CONFLICT_REASON
  | 'reserved_audience_not_listed';

/** A check that refused the request, with the error it answers and why, as the audit records it. */
export interface ChallengeRequestRefusal {
  readonly kind: 'refuse';
  readonly error: string;
  readonly reason: ChallengeRequestRefusalReason;
}

/** What round 0's request grants the code, once it passes. */
export interface ChallengeGrant {
  /** The granted scopes: the requested ones the client may have, in request order. */
  readonly scopes: readonly string[];
  /** RFC 8707 resource indicators, the access token's `aud`. */
  readonly resources: readonly string[];
  readonly nonce: string | null;
  readonly state: string | null;
  /** The `redirect_uri` sent, for the browser leg a `redirect_to_web` continues on. */
  readonly redirectUri: string | null;
  /** The S256 challenge, or `null` for a client that waives PKCE and sent none. */
  readonly codeChallenge: string | null;
  readonly codeChallengeMethod: 'S256' | null;
  /** The administrative consent the code is issued under (ADR-017 Decision 9). */
  readonly administrativeConsent: AdministrativeConsent;
}

/** What {@link checkChallengeRequest} found. */
export type CheckedChallengeRequest =
  | ChallengeRequestRefusal
  | { readonly kind: 'redirect'; readonly reason: ChallengeRedirectReason }
  | {
      readonly kind: 'checked';
      readonly grant: ChallengeGrant;
      /** The `login_hint`, checked and normalised. */
      readonly loginHint?: string;
      /** `max_age` or `prompt=login`: a registration or a reset continues in a browser. */
      readonly freshSignIn: boolean;
      /** Whether the request lists `interaction_types_supported`. */
      readonly listed: boolean;
    };

/** The client the checks read: the stored row, whose redirect URIs authentication does not name. */
export type ChallengeClient = OAuthClientLike & {
  readonly redirectUris?: readonly string[];
  /** The client's own sign-in policy (#1511), as `ResolvedClient`'s in `client-resolution.ts`. */
  readonly signInPolicy: unknown;
};

const refuse = (
  error: string,
  reason: ChallengeRequestRefusalReason
): ChallengeRequestRefusal => ({
  kind: 'refuse',
  error,
  reason,
});

/**
 * Check round 0's authorization request against `client` as it is now (see
 * the module doc for the order). Reads the realm's registered protected
 * resources when the request names a resource or a scope.
 */
export async function checkChallengeRequest(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realm: RealmRow,
  client: ChallengeClient,
  frozen: FrozenAuthorizationRequest
): Promise<CheckedChallengeRequest> {
  // 1. response_type.
  if (frozen.response_type !== 'code') {
    return refuse('unsupported_response_type', 'unsupported_response_type');
  }

  // 2. PKCE: S256, or nothing for a client whose operator waived it.
  const challenge = frozen.code_challenge;
  const method = frozen.code_challenge_method;
  if ((challenge === undefined) !== (method === undefined)) {
    return refuse('invalid_request', 'pkce_incomplete');
  }
  if (method !== undefined && method !== 'S256') {
    return refuse('invalid_request', 'pkce_method_unsupported');
  }
  if (challenge === undefined) {
    const fields = firstPartyFieldsOf(client);
    if (fields === null || !waivesPkce(fields))
      return refuse('invalid_request', 'pkce_missing');
  }

  // 3. redirect_uri, as /oauth/authorize matches it.
  const redirectUri = frozen.redirect_uri;
  if (redirectUri !== undefined) {
    if (!redirectUriMatchesRegistered(redirectUri, client.redirectUris ?? [])) {
      return refuse('invalid_request', 'redirect_uri_not_registered');
    }
    const policy = resolveEnvironmentPolicy(client, realm);
    if (
      !isRedirectUriAllowedForPolicy(
        redirectUri,
        policy,
        env.REDIRECT_URI_CUSTOM_SCHEMES
      )
    ) {
      return refuse('invalid_request', 'redirect_uri_not_permitted');
    }
  }

  // 4. login_hint: an email address, normalised.
  let loginHint: string | undefined;
  if (frozen.login_hint !== undefined) {
    const identifier = readIdentifier(frozen.login_hint);
    if (identifier === null)
      return refuse('invalid_request', 'login_hint_invalid');
    loginHint = identifier;
  }

  // 5. acr_values: no authentication context is met here (RFC 9470 §5).
  if (frozen.acr_values !== undefined) {
    return refuse('unmet_authentication_requirements', 'acr_values');
  }

  // 6. prompt.
  const prompts = promptValuesOf(frozen.prompt);
  if (prompts.some((value) => !CHALLENGE_PROMPT_VALUES.has(value))) {
    return refuse('invalid_request', 'prompt_unsupported');
  }
  if (prompts.includes('none')) {
    return prompts.length > 1
      ? refuse('invalid_request', 'prompt_unsupported')
      : refuse('login_required', 'prompt_none');
  }
  const requested = (frozen.scope ?? '')
    .split(/\s+/)
    .filter((scope) => scope.length > 0);
  if (prompts.includes('create') && !requested.includes('openid')) {
    return refuse('invalid_request', 'create_without_openid');
  }
  if (prompts.includes('consent'))
    return { kind: 'redirect', reason: 'prompt_consent' };

  // 7. scope and resource, as at /oauth/authorize.
  if (findExceedingAgentScopesForClient(frozen.scope, client).length > 0) {
    return refuse('invalid_scope', 'agent_scope_mode_exceeded');
  }
  const resources = frozen.resource === undefined ? [] : [frozen.resource];
  const registered =
    resources.length > 0 || requested.length > 0
      ? await registeredResourcesOf(fastify, realm.id, {
          resources,
          scopes: requested,
        })
      : [];
  if (resources.length > 0 && needsRegisteredResources(resources)) {
    // #605: a registered resource the realm has not approved is the audience
    // of no token.
    if (withheldResources(resources, registered).length > 0) {
      return refuse('invalid_target', RESOURCE_NOT_APPROVED_REASON);
    }
    if (
      unlistedAlgorithmResources(client.audience, resources, registered)
        .length > 0
    ) {
      return refuse('invalid_target', RESOURCE_NOT_LISTED_REASON);
    }
    if (accessTokenAlgorithmOf(resources, registered).kind === 'conflict') {
      return refuse('invalid_target', AUDIENCE_ALGORITHM_CONFLICT_REASON);
    }
  }
  // The realm's scope catalog (#702) narrows the client's own list.
  const ceiling =
    requested.length > 0
      ? withCatalogCeiling(client, await scopeCatalogOf(fastify, realm.id))
      : client;
  const scopes = grantRequestedScopes(
    frozen.scope,
    ceiling,
    resources,
    registered
  );
  if (unlistedReservedAudiences(client, resources).length > 0) {
    return refuse('invalid_target', 'reserved_audience_not_listed');
  }
  const fields = firstPartyFieldsOf(client);
  const administrativeConsent =
    fields === null
      ? null
      : administrativeConsentFor(
          fields,
          scopes,
          scopesOnlyAResourceGrants(scopes, ceiling, registered)
        );
  if (administrativeConsent === null)
    return { kind: 'redirect', reason: 'consent_required' };

  return {
    kind: 'checked',
    grant: {
      scopes,
      resources,
      nonce: frozen.nonce ?? null,
      state: frozen.state ?? null,
      redirectUri: redirectUri ?? null,
      codeChallenge: challenge ?? null,
      codeChallengeMethod: challenge === undefined ? null : 'S256',
      administrativeConsent,
    },
    ...(loginHint === undefined ? {} : { loginHint }),
    freshSignIn: asksFreshSignIn(frozen),
    listed: frozen.interaction_types_supported !== undefined,
  };
}
