import { createHash, randomBytes } from 'node:crypto';

import {
  AUTH_METHOD_CONTRACT,
  AUTH_METHOD_TYPE_PATTERN,
  type AuthMethod,
  type AuthMethodBounce,
  type AuthMethodCallbackRequest,
  type AuthMethodContext,
  type AuthMethodDisplay,
  type AuthMethodParameters,
  authMethodRoutePrefix,
  type AuthMethodRouteRequest,
  MAX_AUTH_METHOD_RAW_CLAIMS_BYTES,
  MAX_UPSTREAM_REDIRECT_LENGTH,
  MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH,
  MAX_UPSTREAM_RESPONSE_MEMBERS,
  UPSTREAM_ID_TOKEN_ONLY_CLAIMS,
  UPSTREAM_OIDC_METHOD_ID,
  UPSTREAM_OIDC_TYPE_PATTERN,
  UPSTREAM_RESPONSE_MEMBER_NAME_PATTERN,
  UPSTREAM_RESPONSE_PARAMETERS,
  UPSTREAM_STEP_URN,
  UPSTREAM_VERIFIED_CLAIM_PAIRS,
  type UpstreamCallbackOutcome,
  type UpstreamIdentityClaims,
  type UpstreamResponseMembers,
  type UpstreamStart,
  type UpstreamStartRequest,
  type UserAttribute,
  type VerifiedIdentity,
} from '@qauth-labs/server-federation';
import type { z } from 'zod';

import {
  UPSTREAM_STANDARD_ATTRIBUTES,
  type UpstreamClaimAttribute,
  upstreamClaimAttributes,
} from './attributes';
import {
  type UpstreamOidcClientConfig,
  type UpstreamOidcConfig,
  upstreamOidcConfigSchema,
} from './config';
import { invalidResponse, UpstreamOidcError } from './errors';
import { isTenantIssuer, sameText, validateIdToken } from './id-token';
import { UpstreamJwksCache } from './jwks';
import {
  fetchDiscoveryDocument,
  resolveProviderMetadata,
  type UpstreamProviderMetadata,
} from './metadata';
import { requireIdTokenPqcSignature } from './pqc-signature';
import { readUserinfo, redeemCode } from './token-request';
import { TtlCache } from './ttl-cache';

/**
 * The generic upstream OpenID Connect client (#601): an AuthMethod (#599)
 * that signs a person in at an OpenID Provider with the authorization code
 * flow and PKCE, and hands the engine the provider's verified claims. It
 * makes no account decision: the upstream sign-in flow (#639) looks the
 * identity up and decides.
 *
 * One method per configured provider, each under its own `type`
 * (`oidc_<alias>`), so each provider has its own callback URL:
 * `/upstream/oidc_<alias>/callback` on the realm host.
 *
 * What it does, in order:
 *
 * 1. `start()`: reads the provider's metadata (discovery, or the endpoints
 *    set by hand), and sends the browser to the authorization endpoint with
 *    `response_type=code`, the client id, the provider's own `redirect_uri`,
 *    the scopes, a fresh `state` (also the binding the host checks), a fresh
 *    `nonce` and a PKCE S256 challenge. The transaction keeps `state`,
 *    `nonce`, the verifier, the provider's type and issuer and the
 *    `redirect_uri`.
 * 2. `GET /callback`: the host has matched `state` and handed over the
 *    transaction. The handler checks the transaction is this provider's (a
 *    response for another provider is refused), checks `iss` (RFC 9207),
 *    ends as `declined` on `access_denied`, redeems the code with the
 *    verifier and the configured client authentication, validates the ID
 *    token and, when configured, reads userinfo.
 * 3. `POST /callback`: a `form_post` response arrives cross-site without the
 *    `SameSite=Lax` flow cookie; the bounce sends the browser on to
 *    `GET /callback` on the same origin, which brings it.
 * 4. `verify()` turns a result of its own callback, once, into the identity:
 *    `externalSub` is the provider's `sub`, `rawClaims` the ID token's
 *    claims over the userinfo claims (the ID token's win, and the protocol
 *    claims, such as `acr` and `auth_time`, come from it alone), `iss`
 *    among them, so the flow can tie the subject to the issuer.
 *
 * EXPERIMENTAL, like the contract it implements.
 *
 * @experimental
 */

// The implementation's `id`, which every configured provider's method
// shares, and a provider's `type` (`oidc_<alias>`): defined in the contract,
// where the plugin loader reserves both, so no plugin can take them.
export { UPSTREAM_OIDC_METHOD_ID, UPSTREAM_OIDC_TYPE_PATTERN };

/** The callback route's path below the method's prefix. */
export const UPSTREAM_OIDC_CALLBACK_PATH = '/callback';

/**
 * The redirect URI an operator registers at the provider for a realm:
 * `<realm origin>/upstream/<type>/callback`. One per provider, so a response
 * meant for one provider cannot be replayed at another's callback. `type` is
 * a generic client's `oidc_<alias>` or a preset plugin's own type (#671),
 * e.g. `example_idp`.
 */
export function upstreamOidcRedirectUri(
  realmOrigin: string,
  type: string
): string {
  const origin = new URL(realmOrigin);
  if (origin.origin !== realmOrigin) {
    throw new TypeError(
      'realmOrigin must be a bare origin, such as https://auth.example.com'
    );
  }
  if (typeof type !== 'string' || !AUTH_METHOD_TYPE_PATTERN.test(type)) {
    throw new TypeError(
      'type must be an AuthMethod type, such as oidc_corp or example_idp'
    );
  }
  return `${origin.origin}${authMethodRoutePrefix(type)}${UPSTREAM_OIDC_CALLBACK_PATH}`;
}

/** What `start()` asks the engine to keep until the callback. */
export interface UpstreamOidcTransaction {
  /** The transaction's format. */
  readonly v: 1;
  /** The provider's `type`: a transaction answers only at its own callback. */
  readonly type: string;
  /** The issuer the request went to. */
  readonly issuer: string;
  /** The `redirect_uri` the authorization request sent. */
  readonly redirectUri: string;
  readonly state: string;
  readonly nonce: string;
  /** The PKCE verifier (RFC 7636 §4.1). */
  readonly codeVerifier: string;
}

/** Options of {@link createUpstreamOidcMethod}. */
export interface UpstreamOidcMethodOptions {
  /** `oidc_<alias>`: see {@link UPSTREAM_OIDC_TYPE_PATTERN}. */
  readonly type: string;
  /** What the sign-in page shows until an admin changes it. */
  readonly display: AuthMethodDisplay;
}

/** How long a discovery document is used before it is read again, in milliseconds. */
export const UPSTREAM_DISCOVERY_TTL_MS = 5 * 60 * 1000;

/**
 * How long a failed discovery read is answered from the cache before the
 * document is read again, in milliseconds. `start()` runs for anyone who
 * opens the sign-in page, so while a provider is down every start in this
 * time shares one failure instead of making its own call of up to the
 * discovery deadline.
 */
export const UPSTREAM_DISCOVERY_FAILURE_TTL_MS = 30 * 1000;

/** How many discovery documents one method keeps. */
const MAX_CACHED_DOCUMENTS = 256;

// What a preset's response members are (#671) is the plugin SDK's: their
// names, their cap and the protocol's own parameters, which the bounce
// carries on and no member may be.
export { MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH };

/** A BCP 47 tag as `ui_locales` may carry it. */
const LOCALE_TAG = /^[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8}){0,7}$/;

/** The most `ui_locales` tags sent. */
const MAX_UI_LOCALES = 8;

/** The longest authorization code the callback accepts. */
const MAX_CODE_LENGTH = 4096;

/** A result of the callback: what `verify()` accepts, once. */
interface UpstreamOidcResult {
  readonly sub: string;
  readonly claims: Readonly<Record<string, unknown>>;
  /** The names of `claims` a preset's `identityClaims` set (#671). */
  readonly presetClaims: ReadonlySet<string>;
  /** The ID token's `auth_time`, in epoch milliseconds, when it carries one. */
  readonly authenticatedAt?: number;
}

/** How many verified identities a method keeps the preset's claims of, at most. */
const MAX_PENDING_ATTRIBUTES = 256;

/** The `claims` parameter that asks for `auth_time` in the ID token. */
const AUTH_TIME_CLAIMS_REQUEST = JSON.stringify({
  id_token: { auth_time: { essential: true } },
});

/** The key of an identity `verify()` resolved: its subject and its claims as JSON. */
function identityKey(
  externalSub: string,
  rawClaims: Readonly<Record<string, unknown>>
): string {
  return `${externalSub}\u0000${JSON.stringify(rawClaims)}`;
}

/**
 * Create the generic upstream OIDC method for one provider type.
 *
 * @throws TypeError when `type` is not `oidc_` and a lower-case alias
 * @experimental
 */
export function createUpstreamOidcMethod(
  options: UpstreamOidcMethodOptions
): AuthMethod<UpstreamOidcConfig, UpstreamOidcTransaction> {
  const { type, display } = options;
  if (typeof type !== 'string' || !UPSTREAM_OIDC_TYPE_PATTERN.test(type)) {
    throw new TypeError(
      'type must be oidc_ and a lower-case alias, such as oidc_corp'
    );
  }
  return upstreamOidcClientMethod({
    id: UPSTREAM_OIDC_METHOD_ID,
    type,
    display,
    configSchema: upstreamOidcConfigSchema,
    providerConfig: (config) => config,
  });
}

/**
 * What {@link upstreamOidcClientMethod} builds a method from: the method's
 * own names and config, and the provider's config, which the client runs
 * on, read from the method's parsed config at every use.
 *
 * @experimental
 */
export interface UpstreamOidcClientParts<TConfig> {
  readonly id: string;
  readonly type: string;
  readonly display: AuthMethodDisplay;
  readonly configSchema: z.ZodType<TConfig>;
  /**
   * The provider's config, parsed, for the method's parsed config: the
   * config itself for the generic client, a preset's mapping for a preset
   * plugin (#951).
   */
  readonly providerConfig: (config: TConfig) => UpstreamOidcClientConfig;
  /**
   * The only origins the provider's endpoints may be on, discovered ones
   * included: a preset's `origins` (#951). Without it, as for the generic
   * client, a discovered endpoint may be on any host.
   */
  readonly endpointOrigins?: ReadonlySet<string>;
  /** A preset's response members (#671): see `UpstreamOidcPresetOptions`. */
  readonly responseMembers?: UpstreamResponseMembers;
  /** A preset's claims from the response and its config (#671): see `UpstreamOidcPresetOptions`. */
  readonly identityClaims?: UpstreamIdentityClaims<TConfig>;
  /** `false`: the provider takes no `prompt=login`. */
  readonly loginPrompt?: false;
  /** A preset's attribute rules (#671); the standard ones unless set. */
  readonly attributes?: readonly UpstreamClaimAttribute[];
}

// A preset's response members and identity claims are the plugin SDK's
// types (#671).
export type { UpstreamIdentityClaims, UpstreamResponseMembers };

/**
 * The client as an AuthMethod under the names and the config `parts` give
 * it: the generic client's (`oidc`, `oidc_<alias>`, its own config) or a
 * preset plugin's (`createUpstreamOidcPresetMethod`). Each method keeps its
 * own discovery documents, key sets and results.
 *
 * @experimental
 */
export function upstreamOidcClientMethod<TConfig>(
  parts: UpstreamOidcClientParts<TConfig>
): AuthMethod<TConfig, UpstreamOidcTransaction> {
  const { type, display } = parts;
  const responseMembers = checkedResponseMembers(parts.responseMembers);
  const attributeRules = parts.attributes ?? UPSTREAM_STANDARD_ATTRIBUTES;
  /** Results the callback produced and `verify()` has not taken yet. */
  const issued = new WeakSet<object>();
  /**
   * The claims a preset set, of the identities `verify()` resolved and
   * `extractAttributes()` has not mapped yet (#671). The host checks the
   * identity between the two calls and hands on a JSON copy, so it is found
   * again by its subject and its claims, never by the object. Two sign-ins
   * that end in the same claims keep the union of what the preset set in
   * each: more claims of unknown provenance, never fewer. A missing entry
   * makes every claim one of unknown provenance.
   */
  const presetClaimsOf = new Map<string, ReadonlySet<string>>();
  const documents = new TtlCache<Record<string, unknown>>(
    UPSTREAM_DISCOVERY_TTL_MS,
    MAX_CACHED_DOCUMENTS,
    UPSTREAM_DISCOVERY_FAILURE_TTL_MS
  );
  const keySets = new UpstreamJwksCache();

  /**
   * The provider's metadata for this realm's config. The discovery document
   * is kept per realm (by the callback URL, which names the realm's host)
   * and issuer: whether its fetch may use the allowlist depends on the realm.
   * Concurrent readers share one fetch, and a failed fetch is kept for
   * {@link UPSTREAM_DISCOVERY_FAILURE_TTL_MS}. Only the fetch is kept: the
   * checks against the config run at every use.
   */
  const metadataFor = async (
    context: AuthMethodContext<UpstreamOidcClientConfig>
  ): Promise<UpstreamProviderMetadata> => {
    const { config } = context;
    const scope = context.routeUrl(UPSTREAM_OIDC_CALLBACK_PATH);
    const metadata = await resolveProviderMetadata(config, () =>
      documents.get(JSON.stringify([scope, config.issuer]), () =>
        fetchDiscoveryDocument(context.egress, config.issuer)
      )
    );
    if (parts.endpointOrigins !== undefined) {
      requireEndpointsOn(metadata, parts.endpointOrigins);
    }
    return metadata;
  };

  async function start(
    request: UpstreamStartRequest,
    methodContext: AuthMethodContext<TConfig>
  ): Promise<UpstreamStart<UpstreamOidcTransaction>> {
    const context = providerContext(methodContext, parts.providerConfig);
    const { config } = context;
    const metadata = await metadataFor(context);
    const redirectUri = context.routeUrl(UPSTREAM_OIDC_CALLBACK_PATH);
    const state = randomToken();
    const nonce = randomToken();
    const codeVerifier = randomToken();

    const url = new URL(metadata.authorizationEndpoint);
    const parameters: [string, string][] = [
      ['response_type', 'code'],
      ['client_id', config.clientId],
      ['redirect_uri', redirectUri],
      ['scope', config.scopes.join(' ')],
      ['state', state],
      ['nonce', nonce],
      ['code_challenge', s256(codeVerifier)],
      ['code_challenge_method', 'S256'],
    ];
    if (config.responseMode === 'form_post')
      parameters.push(['response_mode', 'form_post']);
    const locales = uiLocales(request.uiLocales);
    if (locales !== '') parameters.push(['ui_locales', locales]);
    // A new sign-in (OpenID Connect Core 1.0 §3.1.2.1): `prompt=login` asks
    // for one, and `max_age` makes the provider say when it was, in
    // `auth_time`. The browser carries both, so only the claim proves it.
    // `claims` asks for it again (§5.5), which some providers need.
    if (request.freshSignIn === true) {
      parameters.push(['max_age', '0'], ['claims', AUTH_TIME_CLAIMS_REQUEST]);
      if (parts.loginPrompt !== false) parameters.push(['prompt', 'login']);
    }
    // `set`: a parameter the endpoint's own query already names is replaced.
    for (const [name, value] of parameters) url.searchParams.set(name, value);
    if (url.href.length > MAX_UPSTREAM_REDIRECT_LENGTH) {
      throw invalidResponse(
        `the authorization request is longer than ${MAX_UPSTREAM_REDIRECT_LENGTH} characters`
      );
    }

    return {
      redirectTo: url.href,
      transaction: {
        v: 1,
        type,
        issuer: config.issuer,
        redirectUri,
        state,
        nonce,
        codeVerifier,
      },
      binding: state,
    };
  }

  async function callback(
    request: AuthMethodCallbackRequest<UpstreamOidcTransaction>,
    methodContext: AuthMethodContext<TConfig>
  ): Promise<UpstreamCallbackOutcome<UpstreamOidcResult>> {
    const context = providerContext(methodContext, parts.providerConfig);
    const { config } = context;
    const { query } = request;
    const transaction = ownTransaction(
      request.transaction,
      type,
      config,
      context
    );
    // The host compared `state` already; again here, at no cost.
    const state = single(query, 'state');
    if (state === undefined || !sameText(state, transaction.state)) {
      throw new UpstreamOidcError(
        'transaction_mismatch',
        "the state is not the transaction's"
      );
    }

    const metadata = await metadataFor(context);
    // RFC 9207 §2.4: a response that names another issuer is refused, and
    // so is one without `iss` from a provider that says it sends it. A
    // multi-tenant provider's must fit its issuer template. It is not
    // compared with the ID token's issuer, which the token's own check binds
    // to the token's tenant claim: which tenant such a provider names here
    // is not specified.
    if (Object.hasOwn(query, 'iss')) {
      const iss = single(query, 'iss');
      if (
        iss === undefined ||
        (config.tenantIssuer === undefined
          ? iss !== metadata.issuer
          : !isTenantIssuer(config.tenantIssuer, iss))
      ) {
        throw invalidResponse('the response names another issuer (RFC 9207)');
      }
    } else if (metadata.issParameterSupported) {
      throw invalidResponse(
        'the response carries no iss, which the provider says it sends'
      );
    }

    if (Object.hasOwn(query, 'error')) {
      const error = single(query, 'error');
      if (error === 'access_denied') return { kind: 'declined' };
      throw new UpstreamOidcError(
        'provider_error',
        'the provider answered an error'
      );
    }
    const code = single(query, 'code');
    if (
      code === undefined ||
      code.length === 0 ||
      code.length > MAX_CODE_LENGTH
    ) {
      throw invalidResponse('the response carries no single code');
    }

    const tokens = await redeemCode(context, metadata, {
      code,
      redirectUri: transaction.redirectUri,
      codeVerifier: transaction.codeVerifier,
    });
    const scope = context.routeUrl(UPSTREAM_OIDC_CALLBACK_PATH);
    const location = {
      scope,
      uri: metadata.jwksUri,
      source: metadata.endpointSource,
    } as const;
    const idTokenClaims = await validateIdToken(
      tokens.idToken,
      {
        issuer: config.tenantIssuer ?? metadata.issuer,
        clientId: config.clientId,
        nonce: transaction.nonce,
        algorithms: metadata.idTokenSigningAlgorithms,
      },
      (algorithm, kid) =>
        keySets.candidates(context.egress, location, algorithm, kid),
      // ADR-022 §4 (#1235): the post-quantum half the provider's key set
      // requires, from the token response or its reference endpoint.
      async (verified) =>
        requireIdTokenPqcSignature(context.egress, {
          token: tokens.idToken,
          verified,
          keySet: await keySets.keySet(context.egress, location),
          tokens,
          metadata,
          ...(parts.endpointOrigins === undefined
            ? {}
            : { endpointOrigins: parts.endpointOrigins }),
        })
    );
    const sub = idTokenClaims['sub'] as string;
    const userinfo = config.fetchUserinfo
      ? await readUserinfo(context, metadata, tokens.accessToken, sub)
      : {};
    const { claims, presetClaims } = withIdentityClaims(
      mergedClaims(idTokenClaims, userinfo),
      parts.identityClaims,
      responseMembers === undefined
        ? {}
        : readResponseMembers(query, responseMembers),
      methodContext.config
    );
    if (
      Buffer.byteLength(JSON.stringify(claims), 'utf8') >
      MAX_AUTH_METHOD_RAW_CLAIMS_BYTES
    ) {
      throw invalidResponse('the claims are larger than an identity may carry');
    }
    const result: UpstreamOidcResult = Object.freeze({
      sub,
      claims: Object.freeze(claims),
      presetClaims,
      ...authenticatedAtOf(idTokenClaims),
    });
    issued.add(result);
    return { kind: 'result', result };
  }

  const method: AuthMethod<TConfig, UpstreamOidcTransaction> = {
    contract: AUTH_METHOD_CONTRACT,
    id: parts.id,
    type,
    display,
    configSchema: parts.configSchema,
    steps: Object.freeze([UPSTREAM_STEP_URN]),
    routes: Object.freeze([
      {
        kind: 'callback',
        method: 'GET',
        path: UPSTREAM_OIDC_CALLBACK_PATH,
        async handle(request, context) {
          try {
            return await callback(request, context);
          } catch (error) {
            if (!(error instanceof UpstreamOidcError)) throw error;
            context.log.warn(
              { provider: type, reason: error.reason, problem: error.message },
              'upstream OIDC callback refused'
            );
            return { kind: 'failed', reason: error.reason };
          }
        },
      },
      {
        kind: 'bounce',
        method: 'POST',
        path: UPSTREAM_OIDC_CALLBACK_PATH,
        async handle(
          request: AuthMethodRouteRequest
        ): Promise<AuthMethodBounce> {
          // Only the response's own parameters. A repeated one goes on as an
          // empty value, never dropped: the GET callback refuses an empty
          // state, code or iss, and takes any `error` as an error, so a
          // response with two `error` values cannot become a plain code.
          const carried: Record<string, string> = {};
          for (const name of UPSTREAM_RESPONSE_PARAMETERS) {
            if (!Object.hasOwn(request.form, name)) continue;
            carried[name] = single(request.form, name) ?? '';
          }
          // A preset's own members, as its map makes them; a repeated or
          // unreadable one is dropped: none is a protocol parameter.
          if (responseMembers !== undefined) {
            Object.assign(
              carried,
              readResponseMembers(request.form, responseMembers)
            );
          }
          return { to: UPSTREAM_OIDC_CALLBACK_PATH, query: carried };
        },
      },
    ]),
    start,
    async verify(input: unknown): Promise<VerifiedIdentity> {
      if (typeof input !== 'object' || input === null || !issued.has(input)) {
        throw new Error("not a result of this method's callback");
      }
      issued.delete(input);
      const { sub, claims, presetClaims, authenticatedAt } =
        input as UpstreamOidcResult;
      const rawClaims = { ...claims };
      if (parts.identityClaims !== undefined) {
        const key = identityKey(sub, rawClaims);
        const known = presetClaimsOf.get(key);
        presetClaimsOf.delete(key);
        // Bounded, the oldest going first: an entry is needed only until the
        // host maps the identity, right after this call.
        if (presetClaimsOf.size >= MAX_PENDING_ATTRIBUTES) {
          const oldest = presetClaimsOf.keys().next();
          if (oldest.done !== true) presetClaimsOf.delete(oldest.value);
        }
        presetClaimsOf.set(
          key,
          known === undefined
            ? presetClaims
            : new Set([...known, ...presetClaims])
        );
      }
      return {
        externalSub: sub,
        assuranceLevel: 'low',
        rawClaims,
        ...(authenticatedAt === undefined ? {} : { authenticatedAt }),
      };
    },
    extractAttributes(identity: VerifiedIdentity): UserAttribute[] {
      if (parts.identityClaims === undefined) {
        return upstreamClaimAttributes(
          type,
          identity.rawClaims,
          attributeRules
        );
      }
      // A preset with identity claims: which claims it set is known only for
      // an identity this method verified. Any other identity's claims are
      // all of unknown provenance, so none of its attributes is verified.
      const key = identityKey(identity.externalSub, identity.rawClaims);
      const presetClaims = presetClaimsOf.get(key);
      // Read once: the host maps an identity's attributes once, and the
      // entry holds the person's claims.
      presetClaimsOf.delete(key);
      return upstreamClaimAttributes(
        type,
        identity.rawClaims,
        attributeRules,
        presetClaims ?? new Set(Object.keys(identity.rawClaims))
      );
    },
  };
  return Object.freeze(method);
}

/**
 * Refuse metadata with an endpoint off `origins`: a discovery document that
 * names a token endpoint on another host would have the client send the
 * client secret there, and one whose authorization endpoint or key set is
 * elsewhere would hand the browser, or the ID token's trust, to that host.
 */
function requireEndpointsOn(
  metadata: UpstreamProviderMetadata,
  origins: ReadonlySet<string>
): void {
  const endpoints: [name: string, url: string | undefined][] = [
    ['authorization endpoint', metadata.authorizationEndpoint],
    ['token endpoint', metadata.tokenEndpoint],
    ['JWKS URI', metadata.jwksUri],
    ['userinfo endpoint', metadata.userinfoEndpoint],
    ['post-quantum signature endpoint', metadata.pqcSignatureEndpoint],
  ];
  for (const [name, url] of endpoints) {
    if (url === undefined) continue;
    let origin: string | undefined;
    try {
      origin = new URL(url).origin;
    } catch {
      origin = undefined;
    }
    if (origin === undefined || !origins.has(origin)) {
      throw invalidResponse(
        `the provider names its ${name} off the preset's origins`
      );
    }
  }
}

/**
 * The context the client runs on: the method's own, with the provider's
 * config in place of the method's (the same object for the generic client,
 * whose config is the provider's). Every other member is the host's
 * adapter, as the method was handed it.
 */
function providerContext<TConfig>(
  context: AuthMethodContext<TConfig>,
  providerConfig: (config: TConfig) => UpstreamOidcClientConfig
): AuthMethodContext<UpstreamOidcClientConfig> {
  const config = providerConfig(context.config);
  if ((config as unknown) === context.config) {
    return context as unknown as AuthMethodContext<UpstreamOidcClientConfig>;
  }
  return Object.freeze({ ...context, config });
}

/**
 * The transaction, when it is this provider's own for this realm's config;
 * otherwise a `transaction_mismatch`. A response for provider A that reaches
 * provider B's callback ends here: B holds no transaction of A's.
 */
function ownTransaction(
  value: unknown,
  type: string,
  config: UpstreamOidcClientConfig,
  context: AuthMethodContext<UpstreamOidcClientConfig>
): UpstreamOidcTransaction {
  const mismatch = (problem: string) =>
    new UpstreamOidcError('transaction_mismatch', problem);
  if (typeof value !== 'object' || value === null)
    throw mismatch('no transaction');
  const transaction = value as Record<string, unknown>;
  if (transaction['v'] !== 1)
    throw mismatch('not a transaction of this client');
  if (transaction['type'] !== type)
    throw mismatch("another provider's transaction");
  if (transaction['issuer'] !== config.issuer)
    throw mismatch('a transaction for another issuer');
  if (
    transaction['redirectUri'] !== context.routeUrl(UPSTREAM_OIDC_CALLBACK_PATH)
  ) {
    throw mismatch('a transaction for another callback');
  }
  for (const name of ['state', 'nonce', 'codeVerifier']) {
    if (typeof transaction[name] !== 'string')
      throw mismatch('an incomplete transaction');
  }
  return transaction as unknown as UpstreamOidcTransaction;
}

/**
 * When the provider authenticated the person: the validated ID token's
 * `auth_time` (OpenID Connect Core 1.0 §2), in milliseconds. Nothing when it
 * carries none, or one that is not a time.
 */
function authenticatedAtOf(idToken: Readonly<Record<string, unknown>>): {
  readonly authenticatedAt?: number;
} {
  const seconds = Object.hasOwn(idToken, 'auth_time')
    ? idToken['auth_time']
    : undefined;
  if (
    typeof seconds !== 'number' ||
    !Number.isSafeInteger(Math.floor(seconds * 1000))
  )
    return {};
  return seconds > 0 ? { authenticatedAt: Math.floor(seconds * 1000) } : {};
}

/**
 * Every claim of `UPSTREAM_VERIFIED_CLAIM_PAIRS` (the plugin SDK's): a value
 * or its flag. The claims only the ID token may carry,
 * `UPSTREAM_ID_TOKEN_ONLY_CLAIMS`, are the SDK's too, so the test kit holds a
 * preset to the same lists.
 */
const VOUCHED_CLAIMS: ReadonlySet<string> = new Set(
  UPSTREAM_VERIFIED_CLAIM_PAIRS.flat()
);

/**
 * The identity's claims: the ID token's over the userinfo answer's. The ID
 * token's win: they are signed, and `iss`, `sub` and `aud` stay the checked
 * ones. The protocol claims ({@link UPSTREAM_ID_TOKEN_ONLY_CLAIMS}) come from the ID
 * token alone: an `acr` or `auth_time` the ID token lacks is not filled in
 * from userinfo. A value and its `*_verified` flag are taken together, from
 * the source that holds the value: an ID token's unverified `email` never
 * takes a userinfo answer's `email_verified` for another address.
 */
function mergedClaims(
  idToken: Readonly<Record<string, unknown>>,
  answer: Readonly<Record<string, unknown>>
): Record<string, unknown> {
  const userinfo: Record<string, unknown> = { ...answer };
  for (const name of UPSTREAM_ID_TOKEN_ONLY_CLAIMS) delete userinfo[name];
  const claims: Record<string, unknown> = { ...userinfo, ...idToken };
  for (const [value, flag] of UPSTREAM_VERIFIED_CLAIM_PAIRS) {
    const source = Object.hasOwn(idToken, value)
      ? idToken
      : Object.hasOwn(userinfo, value)
        ? userinfo
        : undefined;
    delete claims[flag];
    if (source !== undefined && Object.hasOwn(source, flag))
      claims[flag] = source[flag];
  }
  return claims;
}

/** A preset's response members, checked: at most four, each a lower-case name and a function. */
function checkedResponseMembers(
  members: UpstreamResponseMembers | undefined
): UpstreamResponseMembers | undefined {
  if (members === undefined) return undefined;
  const entries =
    typeof members === 'object' && members !== null
      ? Object.entries(members)
      : [];
  if (
    entries.length === 0 ||
    entries.length > MAX_UPSTREAM_RESPONSE_MEMBERS ||
    entries.some(
      ([name, map]) =>
        !UPSTREAM_RESPONSE_MEMBER_NAME_PATTERN.test(name) ||
        UPSTREAM_RESPONSE_PARAMETERS.includes(name) ||
        typeof map !== 'function'
    )
  ) {
    throw new TypeError(
      `responseMembers must map one to ${MAX_UPSTREAM_RESPONSE_MEMBERS} lower-case member names, none a protocol parameter, to functions`
    );
  }
  return Object.freeze(Object.fromEntries(entries));
}

/**
 * The preset's response members `parameters` carry, each a single value of
 * at most {@link MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH} characters as its map
 * makes it. A member whose map throws, or makes no such value, is left out.
 */
function readResponseMembers(
  parameters: AuthMethodParameters,
  members: UpstreamResponseMembers
): Record<string, string> {
  const read: Record<string, string> = {};
  for (const [name, map] of Object.entries(members)) {
    const value = single(parameters, name);
    if (
      value === undefined ||
      value.length > MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH
    )
      continue;
    let mapped: unknown;
    try {
      mapped = map(value);
    } catch {
      continue;
    }
    if (
      typeof mapped === 'string' &&
      mapped.length > 0 &&
      mapped.length <= MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH
    ) {
      read[name] = mapped;
    }
  }
  return read;
}

/**
 * The provider's claims with a preset's own over them
 * ({@link UpstreamIdentityClaims}): never `sub` or a claim only the ID token
 * may carry, and a claim the provider vouches for removed at most. A preset
 * whose function throws fails the callback.
 */
function withIdentityClaims<TConfig>(
  claims: Record<string, unknown>,
  identityClaims: UpstreamIdentityClaims<TConfig> | undefined,
  response: Readonly<Record<string, string>>,
  config: TConfig
): { claims: Record<string, unknown>; presetClaims: ReadonlySet<string> } {
  const presetClaims = new Set<string>();
  if (identityClaims === undefined) return { claims, presetClaims };
  let extra: unknown;
  try {
    // A deep copy: a hook that changes a nested claim changes only its copy,
    // so no value of the provider's moves without being recorded below.
    extra = identityClaims({
      claims: Object.freeze(structuredClone(claims)),
      response,
      config,
    });
  } catch (cause) {
    throw invalidResponse("the preset's identity claims failed", { cause });
  }
  if (typeof extra !== 'object' || extra === null || Array.isArray(extra)) {
    throw invalidResponse("the preset's identity claims are not an object");
  }
  const merged: Record<string, unknown> = { ...claims };
  for (const [name, value] of Object.entries(extra)) {
    if (name === 'sub' || UPSTREAM_ID_TOKEN_ONLY_CLAIMS.includes(name))
      continue;
    if (value === undefined) {
      delete merged[name];
      presetClaims.delete(name);
    }
    // A claim the provider vouches for, or its flag, is the provider's to
    // set: a preset only removes one, so a value it makes up, such as one
    // from a response member, is never taken as verified. Every other claim
    // it sets is recorded, and never makes an attribute verified either.
    else if (!VOUCHED_CLAIMS.has(name)) {
      merged[name] = value;
      presetClaims.add(name);
    }
  }
  return { claims: merged, presetClaims };
}

/** One parameter's single value; a missing or repeated one is `undefined`. */
function single(
  parameters: AuthMethodParameters,
  name: string
): string | undefined {
  const value = Object.hasOwn(parameters, name) ? parameters[name] : undefined;
  return typeof value === 'string' ? value : undefined;
}

/** 32 random bytes, base64url: 43 characters, a state, nonce or PKCE verifier. */
function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

/** The S256 code challenge of a PKCE verifier (RFC 7636 §4.2). */
function s256(verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

/** `ui_locales`: the well-formed tags, at most {@link MAX_UI_LOCALES}, space-separated. */
function uiLocales(tags: readonly string[]): string {
  return tags
    .filter((tag) => typeof tag === 'string' && LOCALE_TAG.test(tag))
    .slice(0, MAX_UI_LOCALES)
    .join(' ');
}
