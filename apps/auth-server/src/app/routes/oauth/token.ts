import { randomUUID } from 'node:crypto';

import { isMlDsaAlgorithm } from '@qauth-labs/core-crypto';
import {
  DpopProofError,
  type VerifiedSpawnAssertion,
} from '@qauth-labs/fastify-plugin-dpop';
import type {
  AccessTokenSigningOptions,
  ActClaim,
} from '@qauth-labs/fastify-plugin-jwt';
import {
  ActorUnauthorizedError,
  InvalidAuthorizationDetailsError,
  InvalidClientError,
  InvalidDpopProofError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  JWTExpiredError,
  JWTInvalidError,
  NotFoundError,
  TemporarilyUnavailableError,
  TooManyRequestsError,
  UnauthorizedClientError,
  UnsupportedGrantTypeError,
  UseDpopNonceError,
} from '@qauth-labs/shared-errors';
import {
  type AgentTaskDetail,
  isAgentTypeGrant,
  isReservedQauthScope,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import {
  API_FAMILY_AUDIENCES,
  familyScopeOf,
} from '../../api-conventions/families';
import {
  MIN_RESPONSE_TIME_MS,
  OAUTH_FORM_BODY_LIMIT_BYTES,
} from '../../constants';
import {
  ACCESS_TOKEN_KEY_MISSING_REASON,
  accessTokenAlgorithmOf,
  AUDIENCE_ALGORITHM_CONFLICT_DESCRIPTION,
  AUDIENCE_ALGORITHM_CONFLICT_REASON,
  needsRegisteredResources,
  RESOURCE_NOT_LISTED_DESCRIPTION,
  RESOURCE_NOT_LISTED_REASON,
  unlistedAlgorithmResources,
} from '../../helpers/access-token-algorithm';
import {
  accessTokenIssuedAt,
  accountCredentialRefusal,
  issuedBeforeAgentSessionsEnded,
} from '../../helpers/account-validity';
import { resolveAcrClaims } from '../../helpers/acr-claims';
import {
  adminIssuance,
  type AdminIssuanceRequest,
} from '../../helpers/admin-issuance';
import { isAdminScope } from '../../helpers/admin-scopes';
import { agentActor, withActor } from '../../helpers/agent-actor';
import { actDepth, MAX_DELEGATION_DEPTH } from '../../helpers/agent-audit';
import { grantedAgentTask, readAgentTaskPart } from '../../helpers/agent-task';
import {
  agentSessionsEndedSince,
  assertTreeTakes,
  isNarrow,
  recordTreeToken,
  RefreshUsedError,
  SpawnRefusedError,
  TreeEndedError,
  type TreeToken,
} from '../../helpers/agent-token-ledger';
import { isTreeAgentType } from '../../helpers/agent-type';
import { codeStartsTree, treeIdFor } from '../../helpers/authority-tree';
import { waivesPkce } from '../../helpers/authorization-code';
import {
  enforceAgentScopeCap,
  firstPartyFieldsOf,
  listsAdminAudienceWithoutPrivateKey,
  type OAuthClientLike,
  resolveAudience,
  resolveUserGrantAudience,
  spawnAudienceOf,
  toAgentScopeContext,
  unlistedReservedAudiences,
  userGrantDefaultAudience,
  validateScopes,
  withinGrantedAudience,
} from '../../helpers/client-auth';
import { authenticateClientRequest } from '../../helpers/client-authentication';
import { clientNameClaim } from '../../helpers/client-display';
import { isAgentClient, isCimdClient } from '../../helpers/client-resolution';
import {
  clientCredentialRefusal,
  tokenClientRefusal,
} from '../../helpers/client-validity';
import {
  administrativeConsentStands,
  type ConsentBasis,
  consentCovers,
} from '../../helpers/consent';
import {
  type DeviceAuthorizationApproval,
  type DeviceAuthorizationRedemption,
  deviceReplayMarked,
  findDeviceAuthorization,
  type FoundDeviceAuthorization,
  markDeviceRedemptionSpent,
  markDeviceReplay,
  pollDeviceAuthorization,
  readDeviceDecision,
  readDeviceRedemption,
  redeemDeviceAuthorization,
  spendDeviceAuthorization,
} from '../../helpers/device-authorization';
import { DeviceGrantError } from '../../helpers/device-grant-error';
import { resolveIssuerIdentifier } from '../../helpers/discovery';
import { dpopRefusalError, verifyTokenRequestProof } from '../../helpers/dpop';
import { dpopEventReason } from '../../helpers/dpop-resource';
import { resolveEmailClaimsForScopes } from '../../helpers/email-claims';
import {
  type EnvironmentPolicy,
  resolveAccessTokenLifespanSeconds,
  resolveEnvironmentPolicy,
} from '../../helpers/environment-policy';
import { withFirstPartyBackendPeerCap } from '../../helpers/first-party-peer-rate-limit';
import {
  recordDelegatedAccessToken,
  recordGrantAccessToken,
  revokeGrantAccessTokens,
} from '../../helpers/grant-access-tokens';
import {
  issueAccessTokenWithSignature,
  issueIdTokenWithSignature,
  tokenMembers,
} from '../../helpers/hybrid-token';
import {
  idJagCredentialProviderType,
  IdJagValidationError,
  mintIdJag,
  type ValidatedIdJag,
  validateIdJagAssertion,
} from '../../helpers/id-jag';
import { idTokenSigningOf } from '../../helpers/id-token-algorithm';
import { resolveProfileClaimsForScopes } from '../../helpers/profile-claims';
import {
  isInForce,
  type RegisteredResources,
  registeredResourcesOf,
  RESOURCE_NOT_APPROVED_DESCRIPTION,
  RESOURCE_NOT_APPROVED_REASON,
  scopeCeilingAt,
  withheldResources,
  withoutUngrantedResourceScopes,
} from '../../helpers/protected-resources';
import {
  ADMIN_ACCESS_TOKEN_MAX_LIFESPAN_SECONDS,
  type TokenLifetimes,
  tokenLifetimesOf,
  withClientTokenLifetimes,
} from '../../helpers/realm-policy-readers';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../../helpers/realm-rate-limit';
import { signedOutSinceApproval } from '../../helpers/realm-sign-out';
import { realmIssuer, tokenRealm } from '../../helpers/realm-url';
import {
  isBrowserBasedClient,
  refreshFamilyEnd,
  refreshFamilyEnded,
  refreshTokenExpiresAt,
  rotatedRefreshTokenExpiresAt,
} from '../../helpers/refresh-family';
import {
  denylistReplaced,
  findRefreshRepeat,
  grantsTheSame,
  type RefreshAttempt,
  type RefreshRepeat,
  type StoredRefreshToken,
} from '../../helpers/refresh-repeat';
import { countRefusedBody } from '../../helpers/refused-body';
import { type RealmRow, requestRealm } from '../../helpers/request-realm';
import { isRealmUrl } from '../../helpers/resource-server-registration';
import {
  findRootAgent,
  lockRootAgent,
  type RootAgentRefusal,
} from '../../helpers/root-agent';
import {
  catalogOpens,
  scopeCatalogOf,
  scopesTheCatalogOpens,
  withCatalogCeiling,
} from '../../helpers/scope-catalog';
import { highestAgentModeInScopes } from '../../helpers/scope-modes';
import { serviceAccountRefusal } from '../../helpers/service-accounts';
import {
  checkSpawnAssertion,
  mayStart,
  SpawnAssertionRefusedError,
  spendSpawnAssertion,
  typesOutsideItsList,
} from '../../helpers/spawn-assertion';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import {
  resolveClientRoleClaims,
  resolveMappedClaims,
  withMappedAudiences,
} from '../../helpers/token-claims';
import { isJtiRevoked } from '../../helpers/token-revocation';
import { realmHoldsActiveTokenKey } from '../../helpers/token-signing-key';
import { inactiveSubjectTokenError } from '../../helpers/token-subject';
import {
  authenticatedRequestMax,
  createUnauthenticatedRequests,
} from '../../helpers/unauthenticated-requests';
import {
  emitUserEvent,
  type EventTransaction,
  failureData,
  oauthErrorCode,
  withEventReason,
} from '../../helpers/user-events';
import {
  validateWorkloadToken,
  WorkloadTokenError,
} from '../../helpers/workload-token';
import {
  DEVICE_CODE_GRANT_TYPE,
  type IdJagTokenResponse,
  JWT_BEARER_GRANT_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
  TOKEN_GRANT_TYPES,
  TOKEN_TYPE_ACCESS_TOKEN,
  TOKEN_TYPE_ID_JAG,
  TOKEN_TYPE_JWT,
  type TokenEndpointResponse,
  tokenEndpointResponseSchema,
  type TokenExchangeAuthCodeBody,
  tokenExchangeBodySchema,
  type TokenExchangeClientCredsBody,
  type TokenExchangeDeviceCodeBody,
  type TokenExchangeJwtBearerBody,
  tokenExchangePkceLessAuthCodeBodySchema,
  type TokenExchangeRefreshBody,
  type TokenExchangeResponse,
  type TokenExchangeTokenExchangeBody,
} from '../../schemas/oauth';

/** The event of a token request that issued tokens. */
const TOKEN_ISSUED = 'urn:qauth:event:token.issued:v1-rc.0';
/** The event of a refused token request. */
const TOKEN_REQUEST_FAILED = 'urn:qauth:event:token.request_failed:v1-rc.0';
const TOKEN_FAMILY_REVOKED = 'urn:qauth:event:token.family_revoked:v1-rc.0';
/** The event of a refresh that was repeated, its first answer unused (#1729). */
const TOKEN_REFRESH_REPEATED = 'urn:qauth:event:token.refresh_repeated:v1-rc.0';

/**
 * RFC 6749 §5.2: a `grant_type` the endpoint does not serve is answered
 * `unsupported_grant_type`, not as a malformed request (#513). The body
 * schema is a union keyed on `grant_type`, so without this hook an unknown
 * value failed validation and answered `invalid_request`. A missing or
 * repeated `grant_type` is still the schema's to refuse: that request is
 * malformed. Runs before validation, so it reads the parsed body as sent.
 *
 * The jwt-bearer grant while `ID_JAG_ENABLED` is off is refused here too, as
 * the handler's master gate refuses it (ADR-011): exactly as an unknown grant
 * type, whatever else the body holds or lacks, with the gate's event.
 */
async function rejectUnsupportedGrantType(
  request: FastifyRequest
): Promise<void> {
  const body = request.body;
  const grantType =
    typeof body === 'object' && body !== null
      ? (body as { grant_type?: unknown }).grant_type
      : undefined;
  if (typeof grantType !== 'string') return;
  if (grantType === JWT_BEARER_GRANT_TYPE && !env.ID_JAG_ENABLED) {
    await emitUserEvent(
      request,
      TOKEN_REQUEST_FAILED,
      { grantType, error: 'unsupported_grant_type', reason: 'id_jag_disabled' },
      { actor: 'client' }
    );
    throw new UnsupportedGrantTypeError();
  }
  if (!TOKEN_GRANT_TYPES.includes(grantType)) {
    throw new UnsupportedGrantTypeError();
  }
}

/** A token request's body, as the route's schema or {@link tokenRequestBody} parsed it. */
type TokenRequestBody =
  | TokenExchangeAuthCodeBody
  | TokenExchangeClientCredsBody
  | TokenExchangeRefreshBody
  | TokenExchangeTokenExchangeBody
  | TokenExchangeJwtBearerBody
  | TokenExchangeDeviceCodeBody;

/**
 * The body of a token request, or the route's schema's refusal of it, thrown
 * as it would have been thrown before the handler ran (`attachValidation`).
 *
 * One body the schema refuses goes on: an `authorization_code` request that
 * leaves out `code_verifier`, and is otherwise well formed, for a code of the
 * authorization challenge endpoint minted without PKCE (ADR-017 Decisions 2
 * and 10, #664). draft-ietf-oauth-v2-1@17 §4.1.3 forbids the parameter where
 * no challenge was sent, and such a code is bound to the authenticated client
 * alone. The code is read in the request's realm, before the client
 * authenticates: whoever names it holds the code already. Any other code, or
 * none, a read that fails, and every other refused body, is refused with the
 * schema's own error, so such a request is answered byte for byte as before.
 */
async function tokenRequestBody(
  fastify: FastifyInstance,
  request: FastifyRequest
): Promise<TokenRequestBody> {
  const refusal = request.validationError;
  if (refusal === undefined) return request.body as TokenRequestBody;
  const pkceLess = tokenExchangePkceLessAuthCodeBodySchema.safeParse(
    request.body
  );
  if (!pkceLess.success) throw refusal;
  // A read that fails answers as the schema did: the request is refused
  // either way, and a database fault must not change how.
  const code = await fastify.repositories.authorizationCodes
    .findByCodeIncludingUsed(requestRealm(request).id, pkceLess.data.code)
    .catch(() => undefined);
  if (code === undefined || !isPkceLessChallengeCode(code)) throw refusal;
  return pkceLess.data;
}

/** The event of a refused credential in a body the schema refused, as in the handler. */
async function recordRefusedBodyClient(
  request: FastifyRequest,
  err: InvalidClientError
): Promise<void> {
  const { grant_type: grantType } = request.body as { grant_type?: unknown };
  await emitUserEvent(
    request,
    TOKEN_REQUEST_FAILED,
    {
      ...(typeof grantType === 'string' ? { grantType } : {}),
      error: oauthErrorCode(err),
      reason: 'client_authentication_failed',
    },
    { actor: 'client' }
  );
}

/**
 * Whether a code was minted by the authorization challenge endpoint without
 * PKCE, for a client whose operator set `pkce_required: false` (ADR-017
 * Decisions 2 and 10): the one code bound to its client alone.
 */
function isPkceLessChallengeCode(code: {
  readonly issuedVia: string;
  readonly codeChallenge: string | null;
}): boolean {
  return (
    code.issuedVia === 'authorization_challenge' && code.codeChallenge === null
  );
}

/**
 * POST /oauth/token
 *
 * OAuth 2.1 token endpoint. Supports:
 *  - `authorization_code` grant with PKCE (RFC 6749 4.1.3 + RFC 7636).
 *  - `client_credentials` grant for service-to-service auth (RFC 6749 4.4).
 *  - `refresh_token` grant with rotation + replay detection (RFC 6749 §6,
 *    OAuth 2.1 §4.3.1, RFC 9700 §2.2.2). Confidential and public clients
 *    both dispatch here; public clients authenticate by refresh-token
 *    ownership instead of a client secret.
 *
 *  - `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693) for agent
 *    on-behalf-of delegation, and — when `ID_JAG_ENABLED` — for MINTING an
 *    Identity Assertion Authorization Grant (ID-JAG) targeted at a third-party
 *    resource authorization server (ADR-011).
 *  - `urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523 §2.1) for
 *    CONSUMING an ID-JAG minted by a trusted enterprise IdP, issuing an access
 *    token audience-restricted to the MCP server the assertion names. Available
 *    only when `ID_JAG_ENABLED`; rejected as `unsupported_grant_type` otherwise.
 *  - `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628 §3.4, #659): a
 *    device polls with the device code `POST /oauth/device_authorization`
 *    gave it until the person approves or denies the request on a second
 *    device. Public clients included; only for a client whose `grant_types`
 *    list it.
 *
 * Client auth supports both `client_secret_post` (form body) and
 * `client_secret_basic` (Authorization header, RFC 6749 2.3.1).
 *
 * While the Authority Tree is on, an agent type authenticates by a strict
 * client assertion alone and may use only `authorization_code`,
 * `refresh_token` and token exchange, whatever its row lists (ADR-014 §1,
 * ADR-015 Decision 4, #1673).
 *
 * Issued JWTs include `iss`, `aud` (per-client, RFC 8707 light), `exp`, `iat`,
 * and `scope` (when granted). `client_credentials` tokens set `sub = client_id`,
 * except a service account's (#522), whose `sub` is its account's user id,
 * and do NOT include a refresh token (RFC 6749 4.4.3).
 */
export default async function (fastify: FastifyInstance) {
  // Environment-aware cap (ADR-008 §5, #209): a production realm ceiling
  // forces the strict cap; a development/staging ceiling permits the lenient
  // cap. Resolved from the request's realm (#487). Fail-safe to strict.
  const limitOf = (request: FastifyRequest) =>
    resolveRealmRateLimitMax(request.realm, {
      lenientMax: env.TOKEN_RATE_LIMIT_LENIENT,
      strictMax: env.TOKEN_RATE_LIMIT,
    });
  // The cap counts the requests that prove no client credential; the others
  // count under the route's wide limit alone (`unauthenticated-requests.ts`).
  const unauthenticated = createUnauthenticatedRequests(fastify, {
    route: 'token',
    max: limitOf,
    timeWindow: env.TOKEN_RATE_WINDOW * 1000,
  });

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/token',
    {
      bodyLimit: OAUTH_FORM_BODY_LIMIT_BYTES,
      schema: {
        description:
          'OAuth 2.1 token endpoint. Supports authorization_code (with PKCE) and client_credentials grants. Client auth via client_secret_post or client_secret_basic.',
        tags: ['OAuth', 'Token'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 401, 503],
        body: tokenExchangeBodySchema,
        response: {
          // A UNION, not the Bearer-only schema: an ID-JAG mint (ADR-011) must
          // report `token_type: "N_A"` (RFC 8693 §2.2.1), which the Bearer
          // literal would reject at serialization time. The ID-JAG variant is
          // listed first inside the union so an `N_A` response matches it
          // instead of failing the Bearer branch.
          200: tokenEndpointResponseSchema,
        },
      },
      preValidation: rejectUnsupportedGrantType,
      // A body the schema refuses reaches the handler, which refuses it with
      // the same error before anything else, unless it redeems a code minted
      // without PKCE (`tokenRequestBody`, ADR-017 Decision 10, #664).
      attachValidation: true,
      config: {
        surface: 'api',
        // An OAuth protocol endpoint: errors answer the RFC 6749 §5.2 body
        // (ADR-019 Decision 7, #513).
        errorFormat: 'oauth',
        // A first-party backend listed in FIRST_PARTY_BACKEND_PEERS counts
        // under its own per-minute cap here (ADR-017 Decision 7, #646); every
        // other request keeps the route's cap.
        rateLimit: withFirstPartyBackendPeerCap({
          // Runs before the client is authenticated, so it is the wide limit.
          max: (request: FastifyRequest) =>
            authenticatedRequestMax(limitOf(request)),
          timeWindow: env.TOKEN_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        }),
      },
      onRequest: (request, reply) => unauthenticated.admit(request, reply),
      onError: (request, _reply, error) =>
        unauthenticated.refused(request, error),
    },
    async (request, reply) => {
      const startTime = Date.now();
      let body: TokenRequestBody;
      try {
        body = await tokenRequestBody(fastify, request as FastifyRequest);
      } catch (refusal) {
        try {
          await countRefusedBody(
            fastify,
            request as FastifyRequest,
            reply,
            unauthenticated,
            (err) => recordRefusedBodyClient(request as FastifyRequest, err)
          );
        } finally {
          // As every refusal below: the time does not say what was checked.
          await ensureMinimumResponseTime(
            startTime,
            MIN_RESPONSE_TIME_MS.TOKEN
          );
        }
        throw refusal;
      }
      // The realm and the authenticated client once known, for the event of
      // the catch-all below.
      let realmId: string | undefined;
      let clientId: string | undefined;

      try {
        // ADR-011 MASTER GATE. With `ID_JAG_ENABLED` off the jwt-bearer grant
        // does not exist on this deployment, so it is refused HERE (and in
        // `rejectUnsupportedGrantType`, before validation, for a body the
        // schema would refuse) — before
        // client authentication, before any DB work — exactly as an unknown
        // grant type is. This keeps the flag-off behaviour equivalent to the
        // pre-ADR-011 build (which fell through to `unsupported_grant_type`)
        // and means a disabled feature costs an attacker one string compare.
        // Discovery does not advertise the grant when the flag is off, so this
        // answer leaks nothing a client could not already read there.
        if (body.grant_type === JWT_BEARER_GRANT_TYPE && !env.ID_JAG_ENABLED) {
          await emitUserEvent(
            request as FastifyRequest,
            TOKEN_REQUEST_FAILED,
            {
              grantType: body.grant_type,
              error: 'unsupported_grant_type',
              reason: 'id_jag_disabled',
            },
            { actor: 'client' }
          );
          throw new UnsupportedGrantTypeError();
        }

        const realm = requestRealm(request);
        realmId = realm.id;

        // A CI job's workload token, exchanged for a service account's admin
        // token (#526): the operator realm's token exchange of a JWT subject
        // token. No client authenticates; the workload token is the
        // credential, and the realm policy names the service account it acts
        // as. Every other token exchange, in every realm, takes the agent path
        // below, unchanged.
        if (isWorkloadTokenExchange(body, realm)) {
          await unauthenticated.count(request as FastifyRequest, reply);
          reply
            .header('Cache-Control', 'no-store')
            .header('Pragma', 'no-cache');
          const responseBody = await handleWorkloadTokenExchange(
            fastify,
            request as FastifyRequest,
            reply,
            realm,
            body as TokenExchangeTokenExchangeBody
          );
          return reply.send(responseBody);
        }

        // Authenticate the client. authorization_code (PKCE) and
        // refresh_token both support public clients
        // (OAuth 2.1 §4.1.3 / §4.3.1 / RFC 6749 §6). The PKCE verifier /
        // refresh-token ownership binds the grant to the client; no
        // `client_secret` is required when `token_endpoint_auth_method:
        // 'none'`. client_credentials is confidential-only by definition.
        // `authenticateClientRequest` dispatches on the mechanism the request
        // PRESENTS (secret / `private_key_jwt` assertion / none), rejecting any
        // request that presents more than one (RFC 6749 §2.3), and then checks
        // that mechanism against what the client is REGISTERED for. Both
        // pre-existing branches are preserved exactly: with `allowPublic` it is
        // `authenticateClientPublicOrConfidential`, without it it is
        // `extractClientCredentials` + `authenticateClient`.
        //
        // client_credentials, token-exchange AND jwt-bearer are
        // CONFIDENTIAL-ONLY (`allowPublic: false`). For token-exchange this is a
        // deliberate security floor (RFC 9700, epic #181): on-behalf-of
        // delegation must not be mintable by a public client that proves nothing
        // but knowledge of a `client_id`. A public agent
        // (token_endpoint_auth_method=none) presents no credential at all, so it
        // is refused before any lookup.
        //
        // jwt-bearer is confidential-only DELIBERATELY (ADR-011). RFC 7523 §2.1
        // permits an assertion grant from an unauthenticated client, and this is
        // NOT widened to allow that: MCP EMA §5 has the client authenticate
        // "with its credentials as registered with the Resource Authorization
        // Server", and an ID-JAG's `client_id` claim can only be BOUND to a real
        // caller if that caller proved who it is. Without client authentication,
        // anyone who observed an assertion in transit could redeem it.
        // `private_key_jwt` (#384) satisfies this requirement too — that is the
        // CIMD-client route the EMA spec points at, and it needs no widening.
        let client: OAuthClientLike;
        try {
          client = await authenticateClientRequest(
            fastify,
            realm,
            request as FastifyRequest,
            body,
            {
              // The device grant too (RFC 8628 §3.4): a device with no
              // secret to keep sends its `client_id` alone, and the device
              // code, which only its client may redeem, binds the grant.
              allowPublic:
                body.grant_type === 'authorization_code' ||
                body.grant_type === 'refresh_token' ||
                body.grant_type === DEVICE_CODE_GRANT_TYPE,
              // Other requests of the address may have been refused meanwhile.
              beforeUnprovenClient: () =>
                unauthenticated.count(request as FastifyRequest, reply),
              beforeCredentialCheck: (found) =>
                unauthenticated.beforeCredentialCheck(
                  request as FastifyRequest,
                  reply,
                  found
                ),
            }
          );
        } catch (err) {
          if (err instanceof TooManyRequestsError) throw err;
          // The event records the refusal as a code. The prose
          // `authenticateClientAssertion` attaches to `errorDescription` (the
          // secret path throws bare on purpose) is not an event member: it can
          // name a `jwks_uri` target and the address it resolved to. It goes
          // to the operator's log, the one place it may be read.
          if (err instanceof InvalidClientError && err.errorDescription) {
            fastify.log.warn(
              {
                reqId: request.id,
                grantType: body.grant_type,
                reason: err.errorDescription,
              },
              'token endpoint: client authentication refused'
            );
          }
          await emitUserEvent(
            request as FastifyRequest,
            TOKEN_REQUEST_FAILED,
            {
              grantType: body.grant_type,
              error: oauthErrorCode(err),
              reason: 'client_authentication_failed',
            },
            { realmId: realm.id, actor: 'client' }
          );
          // The reason stops here (ANT-2026-MW7I4DS4). The error handler renders
          // `errorDescription` as `error_description`, and an authentication
          // failure that describes itself is an oracle: it tells an
          // unauthenticated caller which client_ids are registered and enabled,
          // how they authenticate, and what a `jwks_uri` fetch found — including
          // the address an internal name resolves to when the SSRF guard blocks
          // it. Every mechanism answers with the bare `invalid_client`.
          throw err instanceof InvalidClientError
            ? new InvalidClientError()
            : err;
        }
        clientId = client.clientId;
        await unauthenticated.authenticated(
          request as FastifyRequest,
          reply,
          client
        );

        // RFC 6749 §5.1: token responses MUST NOT be cached by intermediaries.
        reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');

        // ADR-014 §1 (#1673): an agent type of the Authority Tree uses only the
        // grants of a tree, so its key alone never mints a token. Here, before
        // any handler and whatever the client's row lists: a grant added to the
        // endpoint is refused to an agent type until the list allows it.
        if (isTreeAgentType(client) && !isAgentTypeGrant(body.grant_type)) {
          await emitUserEvent(
            request as FastifyRequest,
            TOKEN_REQUEST_FAILED,
            {
              grantType: body.grant_type,
              error: 'unauthorized_client',
              reason: 'grant_type_not_allowed',
            },
            { realmId: realm.id, clientId: client.clientId, actor: 'client' }
          );
          throw new UnauthorizedClientError();
        }

        // ADR-014 §5 (#1695): of the grants of a tree, only an exchange for an
        // access token takes `authorization_details` (rfc9396@rfc9396 §6, #1710).
        // A code and a refresh token return all that the person approved, and an
        // ID-JAG carries none. Refused, not ignored: the client would hold a token
        // it takes for narrower than it is. Nothing is spent.
        if (
          env.AUTHORITY_TREE_ENABLED &&
          isAgentTypeGrant(body.grant_type) &&
          (body.grant_type !== TOKEN_EXCHANGE_GRANT_TYPE ||
            body.requested_token_type === TOKEN_TYPE_ID_JAG) &&
          'authorization_details' in body &&
          body.authorization_details !== ''
        ) {
          await emitUserEvent(
            request as FastifyRequest,
            TOKEN_REQUEST_FAILED,
            {
              grantType: body.grant_type,
              error: 'invalid_request',
              reason: 'authorization_details_not_taken',
            },
            { realmId: realm.id, clientId: client.clientId, actor: 'client' }
          );
          throw new InvalidRequestError(
            'authorization_details is not taken on this grant'
          );
        }

        // RFC 9449 §5 (#480): the request's DPoP proof, while DPoP is on. A
        // valid proof binds every access token this request is issued to its
        // key (`cnf.jkt`, `token_type: DPoP`), whatever the grant ("regardless
        // of grant type"), and a client registered with
        // `dpop_bound_access_tokens` must send one (§5.2). Checked after client
        // authentication, so the event names the client and a confidential
        // client with a wrong secret never reaches the replay store (a public
        // client proves nothing but its `client_id`). While DPoP is off no
        // header is read and every access token is a Bearer token, as before.
        // A `native_backend` client's proof must also carry a nonce of the
        // realm (§8, #716): one without is answered `use_dpop_nonce` with a
        // fresh one, before the grant is read, so its code is not spent.
        // An agent type of the Authority Tree owes both, whatever its row says
        // (ADR-014 §3, #1691). The client authenticated before its proof is
        // read, so its next request needs a new client assertion too.
        let dpopThumbprint: string | undefined;
        try {
          dpopThumbprint = await verifyTokenRequestProof(
            fastify,
            request as FastifyRequest,
            reply,
            client
          );
        } catch (err) {
          if (!(err instanceof DpopProofError)) throw err;
          const refusal = dpopRefusalError(err, client);
          // Which check failed goes to the operator's log and the event, never
          // to the wire: it would help tune a forged proof. A replay store
          // outage refuses every proof, so it is logged as the server's error.
          fastify.log[
            err.reason === 'replay-store-unavailable' ? 'error' : 'warn'
          ](
            {
              reqId: request.id,
              grantType: body.grant_type,
              reason: err.reason,
            },
            'token endpoint: DPoP proof refused'
          );
          await emitUserEvent(
            request as FastifyRequest,
            TOKEN_REQUEST_FAILED,
            {
              grantType: body.grant_type,
              error: oauthErrorCode(refusal),
              reason: dpopEventReason(err.reason),
            },
            { realmId: realm.id, clientId: client.clientId, actor: 'client' }
          );
          throw refusal;
        }

        // ADR-008 §5/§7 (#197): resolve the effective environment policy ONCE,
        // here, where both the authenticated client and its realm are in scope.
        // The grant handlers consult this `policy` (token TTL tier, PKCE
        // requirement, refresh rotation) instead of re-deriving rules — the
        // single-resolver pattern from ADR-008 §7. Fail-safe: an unset client
        // or realm resolves to the `production` profile (hardened default).
        const policy = resolveEnvironmentPolicy(client, realm);
        // The realm's token lifetimes (ADR-019 Decision 10, #527), from the
        // same row: no query of its own, each capped by the client's own
        // (#632). Every grant below signs and answers with them, so two
        // realms' tokens, and two clients', can live differently long.
        const tokenLifetimes = withClientTokenLifetimes(
          tokenLifetimesOf(fastify, realm),
          client
        );

        // A CIMD client's first token: from here on its row is in use, and the
        // purge of unused clients leaves it. Never the reason a token that was
        // already issued is not handed out.
        const sendTokens = async (
          responseBody:
            | TokenExchangeResponse
            | TokenEndpointResponse
            | IdJagTokenResponse
        ) => {
          if (client.unusedSince != null) {
            try {
              await fastify.repositories.oauthClients.markCimdClientUsed(
                client.id
              );
            } catch (err) {
              request.log.error(
                { err, clientId: client.clientId },
                'client use not recorded'
              );
            }
          }
          return reply.send(responseBody);
        };

        // Route by grant type.
        if (body.grant_type === 'authorization_code') {
          const responseBody = await handleAuthorizationCode({
            fastify,
            request: request as FastifyRequest,
            client,
            body,
            policy,
            realmId: realm.id,
            ssoMaxLifespan: realm.ssoMaxLifespan,
            tokenLifetimes,
            dpopThumbprint,
          });
          return sendTokens(responseBody);
        }

        if (body.grant_type === 'client_credentials') {
          const responseBody = await handleClientCredentials({
            fastify,
            request: request as FastifyRequest,
            client,
            body,
            policy,
            realmId: realm.id,
            ssoMaxLifespan: realm.ssoMaxLifespan,
            tokenLifetimes,
            dpopThumbprint,
          });
          return sendTokens(responseBody);
        }

        if (body.grant_type === 'refresh_token') {
          const responseBody = await handleRefreshToken({
            fastify,
            request: request as FastifyRequest,
            client,
            body,
            policy,
            realmId: realm.id,
            ssoMaxLifespan: realm.ssoMaxLifespan,
            tokenLifetimes,
            dpopThumbprint,
          });
          return sendTokens(responseBody);
        }

        if (body.grant_type === TOKEN_EXCHANGE_GRANT_TYPE) {
          const responseBody = await handleTokenExchange({
            fastify,
            request: request as FastifyRequest,
            client,
            body,
            policy,
            realmId: realm.id,
            ssoMaxLifespan: realm.ssoMaxLifespan,
            tokenLifetimes,
            dpopThumbprint,
          });
          return sendTokens(responseBody);
        }

        if (body.grant_type === JWT_BEARER_GRANT_TYPE) {
          const responseBody = await handleJwtBearer({
            fastify,
            request: request as FastifyRequest,
            client,
            body,
            policy,
            realmId: realm.id,
            ssoMaxLifespan: realm.ssoMaxLifespan,
            tokenLifetimes,
            dpopThumbprint,
          });
          return sendTokens(responseBody);
        }

        if (body.grant_type === DEVICE_CODE_GRANT_TYPE) {
          const responseBody = await handleDeviceCode({
            fastify,
            request: request as FastifyRequest,
            client,
            body,
            policy,
            realmId: realm.id,
            ssoMaxLifespan: realm.ssoMaxLifespan,
            tokenLifetimes,
            dpopThumbprint,
          });
          return sendTokens(responseBody);
        }

        // `rejectUnsupportedGrantType` should have refused this already, but
        // guard anyway.
        throw new UnsupportedGrantTypeError();
      } catch (error) {
        // A client-secret check shed under load (#751) is thrown only by
        // client authentication, whose catch above already recorded it.
        if (
          error instanceof InvalidGrantError ||
          error instanceof InvalidTargetError ||
          error instanceof ActorUnauthorizedError ||
          error instanceof InvalidAuthorizationDetailsError ||
          error instanceof InvalidClientError ||
          error instanceof InvalidScopeError ||
          error instanceof InvalidRequestError ||
          error instanceof NotFoundError ||
          error instanceof UnsupportedGrantTypeError ||
          error instanceof UnauthorizedClientError ||
          error instanceof InvalidDpopProofError ||
          error instanceof UseDpopNonceError ||
          error instanceof TemporarilyUnavailableError ||
          error instanceof DeviceGrantError ||
          error instanceof TooManyRequestsError
        ) {
          await ensureMinimumResponseTime(
            startTime,
            MIN_RESPONSE_TIME_MS.TOKEN
          );
          throw error;
        }

        await emitUserEvent(
          request as FastifyRequest,
          TOKEN_REQUEST_FAILED,
          { grantType: body.grant_type, ...failureData(error) },
          { realmId, clientId, actor: 'client' }
        );

        await ensureMinimumResponseTime(startTime, MIN_RESPONSE_TIME_MS.TOKEN);
        throw error;
      }
    }
  );
}

type HandlerContext<TBody> = {
  fastify: FastifyInstance;
  request: FastifyRequest;
  client: OAuthClientLike;
  body: TBody;
  /**
   * The resolved environment policy for this (client, realm) (ADR-008 §7,
   * #197). Carries the access-token lifespan tier, PKCE requirement, and
   * refresh-rotation requirement the handler enforces. Always present — the
   * dispatch resolves it fail-safe to `production` before calling any handler.
   */
  policy: EnvironmentPolicy;
  /**
   * The realm the client authenticated in. Resolved once at dispatch alongside
   * the client itself, so a handler that needs a realm-scoped lookup (the
   * ID-JAG consume path resolves the assertion's subject through
   * `user_credentials`, which is keyed by realm) never re-resolves it and can
   * never disagree with the realm the client was authenticated against.
   */
  realmId: string;
  /**
   * The realm's `sso_max_lifespan` in seconds, or null when it sets none: the
   * longest a refresh-token family of the realm may live, counted from its
   * start (ADR-019 Decision 3, #552). Read from the same row as
   * {@link realmId}, the realm resolver's.
   */
  ssoMaxLifespan: number | null;
  /**
   * The realm's token lifetimes (#527): its access, development access and
   * refresh token lifetimes, read from the same row as {@link realmId} by
   * `tokenLifetimesOf`. {@link accessTokenLifespanForPolicy} picks the access
   * lifetime of the {@link policy}'s tier; an ID token gets the access
   * lifetime, a new refresh token the refresh lifetime.
   */
  tokenLifetimes: TokenLifetimes;
  /**
   * The RFC 7638 thumbprint of the request's DPoP proof key (RFC 9449 §5,
   * #480), checked at dispatch; undefined when the request carried no proof or
   * DPoP is off. Every access token the handler issues is bound to it
   * ({@link dpopConfirmation}, {@link tokenTypeFor}), but for a bearer leaf of
   * an agent type ({@link isBearerLeaf}), and a code or refresh
   * token bound to a key is compared with it ({@link dpopBindingRefusal}).
   */
  dpopThumbprint: string | undefined;
};

/**
 * The RFC 9449 §6.1 `cnf` claim of the access token a request is issued:
 * `{ cnf: { jkt } }` to spread into the claims when the request proved a DPoP
 * key, nothing otherwise.
 */
function dpopConfirmation(ctx: { dpopThumbprint: string | undefined }): {
  cnf?: { jkt: string };
} {
  return ctx.dpopThumbprint === undefined
    ? {}
    : { cnf: { jkt: ctx.dpopThumbprint } };
}

/**
 * The `token_type` of the response (RFC 9449 §5): `DPoP` for an access token
 * bound to the request's key, `Bearer` otherwise.
 */
function tokenTypeFor(ctx: {
  dpopThumbprint: string | undefined;
}): 'DPoP' | 'Bearer' {
  return ctx.dpopThumbprint === undefined ? 'Bearer' : 'DPoP';
}

/**
 * How and when the user signed in, as a code or a refresh family records it
 * (#662): `{ authTime, amr, upstream }` to spread into the ID token's and the
 * access token's claims (OIDC Core §2, RFC 9068 §2.2.1), each left out when
 * the record holds none, and `amr` and `upstream` never without `authTime`.
 * `upstream` is the provider whose proof the sign-in took, the
 * `qauth_upstream` claim (#1176). A code from a registration or a reset, and
 * a family it started, hold none of them.
 *
 * `authTime` is left out too for a sign-in that rests on an upstream
 * provider's answer alone which showed no sign-in of that moment: when the
 * person signed in is then not known. A record that does not say (an older
 * release wrote it) is read so when it names a provider and no method, as a
 * session is.
 */
function recordedSignIn(recorded: {
  readonly authTime?: number | null;
  readonly amr?: readonly string[] | null;
  readonly upstream?: string | null;
  readonly silentSignIn?: boolean | null;
}): { authTime?: number; amr?: readonly string[]; upstream?: string } {
  const { authTime, amr, upstream } = recorded;
  if (authTime === null || authTime === undefined) return {};
  const methods = amr ?? [];
  const provider = upstream ?? '';
  const silent =
    recorded.silentSignIn ?? (provider !== '' && methods.length === 0);
  return {
    ...(silent ? {} : { authTime }),
    ...(methods.length === 0 ? {} : { amr: [...methods] }),
    ...(provider === '' ? {} : { upstream: provider }),
  };
}

/**
 * The browser session behind a code, as the access token's `sid`, on the
 * account API's token alone (#663; ADR-019 Decision 7): a token whose one
 * audience is that family's. The account API finds the session through it,
 * since a recovery code that stood in for a lost factor adds no `amr` value
 * (ADR-017 Decision 8), and it is the session the caller's own token came
 * through. Every other access token keeps it out (#549), and a refresh, whose
 * family records no session, never adds it. Empty for a code no browser
 * session backs.
 */
function accountSessionClaim(
  aud: string | string[] | undefined,
  sessionId: string | null | undefined
): { sid?: string } {
  const audiences = aud === undefined ? [] : [aud].flat();
  if (audiences.length !== 1 || audiences[0] !== API_FAMILY_AUDIENCES.account)
    return {};
  return typeof sessionId === 'string' && sessionId.length > 0
    ? { sid: sessionId }
    : {};
}

/** A public client: it authenticates with nothing but its `client_id` (RFC 6749 §2.1). */
function isPublicClient(client: OAuthClientLike): boolean {
  return client.tokenEndpointAuthMethod === 'none';
}

/**
 * Whether an access token with these scopes and audience is an admin token:
 * one that names the admin API's audience or carries an admin scope. A scope
 * of the account or developer API (#933) does not make one.
 */
function isAdminToken(issued: {
  readonly scopes: readonly string[];
  readonly aud: string | readonly string[];
}): boolean {
  return (
    [issued.aud].flat().includes(API_FAMILY_AUDIENCES.admin) ||
    issued.scopes.some((scope) => isAdminScope(scope))
  );
}

/**
 * The key a newly issued refresh token is bound to (RFC 9449 §5): the
 * request's proof key for a PUBLIC client, which nothing else binds, and for
 * a refresh token issued beside an admin token (#520, ADR-019 Decision 7),
 * whatever the client, so that only the key of the admin token refreshes it;
 * otherwise none for a confidential client, whose refresh tokens client
 * authentication already binds, so it may rotate its DPoP key without losing
 * them.
 */
function refreshTokenBinding(
  ctx: HandlerContext<unknown>,
  issued: {
    readonly scopes: readonly string[];
    readonly aud: string | readonly string[];
  }
): string | null {
  return isPublicClient(ctx.client) || isAdminToken(issued)
    ? (ctx.dpopThumbprint ?? null)
    : null;
}

/**
 * Hold a code or refresh token bound to a DPoP key to that key (RFC 9449 §5,
 * §10): the request must carry a proof, already checked at dispatch, under the
 * key with the bound thumbprint. Returns the refusal, or undefined when the
 * artifact is unbound or the binding holds.
 *
 * A bound artifact is refused while DPoP is off (`invalid_grant`): its binding
 * can no longer be checked, and accepting it would turn it into a bearer
 * credential. The artifact is left as it is either way, so a party without the
 * key can neither redeem nor spend it.
 */
function dpopBindingRefusal(
  ctx: HandlerContext<unknown>,
  boundThumbprint: string | null | undefined
):
  | { error: 'invalid_grant' | 'invalid_dpop_proof'; reason: string }
  | undefined {
  if (boundThumbprint === null || boundThumbprint === undefined)
    return undefined;
  if (!ctx.fastify.dpop)
    return { error: 'invalid_grant', reason: 'dpop_disabled' };
  if (ctx.dpopThumbprint === undefined) {
    return { error: 'invalid_dpop_proof', reason: 'dpop_missing_proof' };
  }
  // Thumbprints of public keys: nothing secret to compare in constant time.
  if (ctx.dpopThumbprint !== boundThumbprint) {
    return { error: 'invalid_dpop_proof', reason: 'dpop_key_mismatch' };
  }
  return undefined;
}

/**
 * Map the policy's access-token lifespan TIER to a concrete number of seconds,
 * in ONE place (ADR-008 §5, #197). The concrete numbers are the client's
 * realm's (#527): the `short` tier (staging/production) is its
 * `tokens.accessTokenLifespanSeconds`, the `long` tier (development) its
 * `tokens.developmentAccessTokenLifespanSeconds`. Callers pass the returned
 * value as `signAccessToken({ expiresInOverride })` AND as the response
 * `expires_in` so the advertised lifetime matches the signed `exp`.
 */
function accessTokenLifespanForPolicy(
  lifetimes: TokenLifetimes,
  policy: EnvironmentPolicy
): number {
  return resolveAccessTokenLifespanSeconds(policy.accessTokenLifespanTier, {
    shortSeconds: lifetimes.accessTokenLifespanSeconds,
    longSeconds: lifetimes.developmentAccessTokenLifespanSeconds,
  });
}

/**
 * The access token lifetime of a token with `aud`, the shortest of:
 *
 * - the tier's ({@link accessTokenLifespanForPolicy});
 * - for a token whose audience names the admin API, the realm's
 *   `tokens.adminAccessTokenLifespanSeconds` (ADR-019 Decision 7: admin tokens are
 *   short-lived, at most 900 s), whatever the client's tier gives;
 * - for a token of an Authority Tree, one with a `treeId`, the policy's
 *   `agentAccessTokenLifespan`, and the window of each resource in its audience
 *   that `AGENT_RESOURCE_REVOCATION_WINDOWS` lists (ADR-014 §6, #1703): a resource
 *   that checks the token by itself learns of a revocation only when it expires.
 *
 * `aud` is the audience the token is signed with, the token mappers' included.
 * Callers pass the result as the signed `exp` override and as the response
 * `expires_in`, as for the tier's.
 */
function accessTokenLifespanFor(
  lifetimes: TokenLifetimes,
  policy: EnvironmentPolicy,
  aud: string | readonly string[],
  treeId?: string
): number {
  const audience = [aud].flat();
  const caps = [accessTokenLifespanForPolicy(lifetimes, policy)];
  if (audience.includes(API_FAMILY_AUDIENCES.admin)) {
    caps.push(
      lifetimes.adminAccessTokenLifespanSeconds,
      ADMIN_ACCESS_TOKEN_MAX_LIFESPAN_SECONDS
    );
  }
  if (treeId !== undefined) {
    caps.push(
      policy.agentAccessTokenLifespan,
      ...env.AGENT_RESOURCE_REVOCATION_WINDOWS.filter(({ resource }) =>
        audience.includes(resource)
      ).map(({ seconds }) => seconds)
    );
  }
  return Math.min(...caps);
}

/** What a replay's `token.request_failed` adds: the family it revoked, and how much of it. */
interface ReplayRevocation {
  readonly refreshFamilyId?: string;
  readonly revokedRefreshCount: number;
}

/**
 * Record that a replay revoked a refresh family (`token.family_revoked`,
 * #540), in the transaction of the revocation: a security event, which SSF
 * streams receive as CAEP `session-revoked`. Only when the replay revoked
 * refresh tokens; the `token.request_failed` of the refusal is recorded
 * either way.
 */
async function emitFamilyRevoked(
  ctx: HandlerContext<{ grant_type: string }>,
  reason: 'code_replay' | 'device_code_replay' | 'refresh_replay',
  userId: string,
  revocation: {
    readonly familyId: string | null;
    readonly revokedCount: number;
  },
  tx: EventTransaction
): Promise<void> {
  if (revocation.familyId === null || revocation.revokedCount < 1) return;
  await emitUserEvent(
    ctx.request,
    TOKEN_FAMILY_REVOKED,
    {
      reason,
      refreshFamilyId: revocation.familyId,
      revokedRefreshCount: revocation.revokedCount,
    },
    {
      tx,
      realmId: ctx.realmId,
      userId,
      clientId: ctx.client.clientId,
      actor: 'client',
    }
  );
}

/**
 * Record a refused token request (`token.request_failed`) for a grant
 * handler: the dispatch's realm, the authenticated client as the actor, the
 * request's `grant_type`, and the end user when the grant names one.
 *
 * @param error - the OAuth `error` code the response carries
 * @param reason - why, as a `snake_case` code
 * @param userId - the end user the grant is for, when known
 * @param options - `tx`, the transaction of the change the refusal made (a
 *   replay's revocation), so the event commits with it (ADR-019 Decision 8);
 *   `revocation`, what that change revoked
 */
async function emitRequestFailed(
  ctx: HandlerContext<{ grant_type: string }>,
  error: string,
  reason: string,
  userId: string | null = null,
  options: {
    tx?: EventTransaction;
    revocation?: ReplayRevocation;
    outsideRights?: RootAgentRefusal['outsideRights'];
  } = {}
): Promise<void> {
  const { outsideRights } = options;
  await emitUserEvent(
    ctx.request,
    TOKEN_REQUEST_FAILED,
    {
      grantType: ctx.body.grant_type,
      error,
      reason,
      ...options.revocation,
      ...(outsideRights === undefined ? {} : { outsideRights }),
    },
    {
      ...(options.tx === undefined ? {} : { tx: options.tx }),
      realmId: ctx.realmId,
      userId,
      clientId: ctx.client.clientId,
      actor: 'client',
    }
  );
}

/** What a caller is told about an authorization code it cannot redeem. */
const UNUSABLE_CODE = 'Invalid or expired authorization code';

/**
 * What a caller is told when it leaves out `redirect_uri` for a code that
 * needs it. Only a client that passed authentication and holds a code it was
 * issued gets this far, so the answer tells it nothing about the code it did
 * not already know, and tells a client written for OAuth 2.1 alone what to
 * send.
 */
const REDIRECT_URI_REQUIRED = 'redirect_uri is required for this code';

/**
 * Why a token request's `redirect_uri` does not fit its code, or `null` when
 * it does (ADR-017 Decision 10). An empty value counts as absent (RFC 6749
 * §3.2).
 *
 * - A code of the redirect flow needs it, equal to the stored value: the URI
 *   the authorization request named (RFC 6749 §4.1.3; OAuth 2.1 §10.2 keeps
 *   that rule for a server that also serves OAuth 2.0 clients). Exact string
 *   match, port included. The loopback-port relaxation of
 *   `redirectUriMatchesRegistered` (#414) applies only at the authorization
 *   request: the code stores the URI as requested, with the port the client
 *   actually listened on, so there is nothing to relax here.
 * - A code of the authorization challenge endpoint (#664) takes it absent,
 *   or identical to the `redirect_uri` the challenge request carried
 *   (`challengeRedirectUri`), when it carried one: FiPA §6 leaves the
 *   parameter out, and OAuth 2.1 -16 §10.2 says PKCE makes it "serve no
 *   purpose in the token request".
 *
 * Anything else is `redirect_uri_mismatch`; a code of the redirect flow
 * without one is `redirect_uri_missing`.
 */
function redirectUriRefusal(
  code: {
    readonly issuedVia: string;
    readonly redirectUri: string | null;
    readonly challengeRedirectUri: string | null;
  },
  presented: string | undefined
): 'redirect_uri_missing' | 'redirect_uri_mismatch' | null {
  const uri = presented === undefined || presented === '' ? null : presented;
  if (code.issuedVia === 'authorization_challenge') {
    return uri === null || uri === code.challengeRedirectUri
      ? null
      : 'redirect_uri_mismatch';
  }
  if (uri === null) return 'redirect_uri_missing';
  return uri === code.redirectUri ? null : 'redirect_uri_mismatch';
}

/** What a caller is told about a refresh token it cannot use. */
const UNUSABLE_REFRESH_TOKEN = 'Invalid or expired refresh token';

/**
 * Spend a grant through its compare-and-set (`authorizationCodes.markUsed`,
 * `refreshTokens.revoke`): the one place a token request learns that another
 * request spent the grant first. The repository answers a row that is no
 * longer unspent with `NotFoundError`, and that is never answered as a 404
 * `invalid_request` naming the row's internal id. A lost compare-and-set is a
 * grant already spent, which the client may not use (RFC 6749 §5.2
 * `invalid_grant`). What else it means depends on why the grant was being
 * spent, so the caller is told:
 *
 * - A redemption that loses is the second redemption of its code, a replay:
 *   once the losing transaction has rolled back, {@link rejectCodeReplay}
 *   revokes what the winner issued and answers `invalid_grant`.
 * - A refusal that burns the grant (a disabled user, the agent-mode cap) finds
 *   it burned already and gives its own answer, `invalid_grant` or
 *   `invalid_scope`.
 *
 * Any other failure propagates unchanged.
 *
 * @param spend - the compare-and-set
 * @returns `true` when this request spent the grant, `false` when it had been
 *   spent already
 */
async function spendGrant(spend: () => Promise<unknown>): Promise<boolean> {
  try {
    await spend();
    return true;
  } catch (error) {
    if (error instanceof NotFoundError) return false;
    throw error;
  }
}

/**
 * Deny a second redemption of an authorization code and revoke what the first
 * one issued (OAuth 2.1 §4.1.3 "SHOULD revoke (when possible) all access
 * tokens and refresh tokens previously issued based on that authorization
 * code"; ADR-017 Decision 10): the refresh family it started, rotations
 * included, and every access token issued from the code or in that family
 * that has not expired.
 *
 * Reached two ways: the code was already spent when read, or a concurrent
 * redemption spent it between the read and this request's compare-and-set.
 * Both are the same event. A code a logout or a consent revocation spent
 * issued nothing, so nothing is revoked for it.
 *
 * The family's revocation, the `token.request_failed` event and, when it
 * revoked refresh tokens, the `token.family_revoked` event commit in one
 * transaction (ADR-019 Decision 8). The access tokens go on the denylist, in
 * Redis, after that commit.
 */
async function rejectCodeReplay(
  ctx: HandlerContext<TokenExchangeAuthCodeBody>,
  authCode: { id: string; userId: string }
): Promise<never> {
  const { fastify } = ctx;
  const family = await fastify.db.transaction(async (tx) => {
    const revoked =
      await fastify.repositories.refreshTokens.revokeFamilyByAuthorizationCode(
        authCode.id,
        'code_replay',
        tx
      );
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'code_replay',
      authCode.userId,
      {
        tx,
        revocation: {
          ...(revoked.familyId === null
            ? {}
            : { refreshFamilyId: revoked.familyId }),
          revokedRefreshCount: revoked.revokedCount,
        },
      }
    );
    await emitFamilyRevoked(ctx, 'code_replay', authCode.userId, revoked, tx);
    return revoked.familyId;
  });
  await revokeGrantAccessTokens(
    fastify,
    { authorizationCodeId: authCode.id, refreshFamilyId: family },
    { realmId: ctx.realmId, clientId: ctx.client.clientId }
  );
  throw new InvalidGrantError(UNUSABLE_CODE);
}

/**
 * Refuse a `client_credentials` token whose `aud` is the client's own id where
 * that id is also a registered resource in force the client's `audience` does
 * not list: `invalid_target` (RFC 8707 §2). A client with no audience gets
 * tokens for itself, and one named like a resource server would get them for
 * that server.
 */
async function assertNotNamedLikeAResource(
  ctx: HandlerContext<{ grant_type: string }>,
  aud: string | readonly string[]
): Promise<void> {
  const { clientId, audience } = ctx.client;
  if (![aud].flat().includes(clientId) || audience?.includes(clientId) === true)
    return;
  const registered = await registeredResourcesOf(ctx.fastify, ctx.realmId, {
    resources: [clientId],
    scopes: [],
  });
  if (
    !registered.some((entry) => entry.resource === clientId && isInForce(entry))
  )
    return;
  await emitRequestFailed(ctx, 'invalid_target', RESOURCE_NOT_LISTED_REASON);
  throw new InvalidTargetError(RESOURCE_NOT_LISTED_DESCRIPTION);
}

/**
 * Refuse to mint `aud` when it holds a QAuth API audience (`urn:qauth:aud:`)
 * the client does not list (#509, ADR-019 Decision 7): RFC 8707 §2
 * `invalid_target`, the server being unwilling to issue a token for that
 * resource. A family accepts any token with its audience, whichever client it
 * was issued to, so the operator decides which clients get one. Called by
 * every grant once the audience is known and before it issues a token or
 * spends its grant: a code, a refresh token or a subject token is left as it
 * was. The ID-JAG consume path is the exception: the assertion's single-use
 * `jti` was spent when the assertion was validated (GATE 2), as it is for
 * every refusal after that gate.
 */
async function assertReservedAudiencesListed(
  ctx: HandlerContext<{ grant_type: string }>,
  aud: string | readonly string[],
  userId: string | null = null
): Promise<void> {
  const unlisted = unlistedReservedAudiences(ctx.client, aud);
  if (unlisted.length === 0) return;
  // The client lists the admin API's audience, but no client that does not
  // authenticate with `private_key_jwt` may hold it (#522): the refusal says
  // the method is what to change.
  if (
    unlisted.includes(API_FAMILY_AUDIENCES.admin) &&
    listsAdminAudienceWithoutPrivateKey(ctx.client)
  ) {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      'admin_audience_requires_private_key_jwt',
      userId
    );
    throw new InvalidTargetError(
      'the admin API audience is issued only to a client that authenticates with private_key_jwt'
    );
  }
  await emitRequestFailed(
    ctx,
    'invalid_target',
    'reserved_audience_not_listed',
    userId
  );
  throw new InvalidTargetError(
    'a QAuth API audience is issued only to a client that lists it'
  );
}

/**
 * How the access token for `aud` is signed (#1177,
 * `helpers/access-token-algorithm.ts`): `undefined` for the realm's own
 * algorithm, as every access token was signed before, or the algorithm a
 * registered resource among the audiences asked for. Called by every grant
 * once the audience is known, beside {@link assertReservedAudiencesListed}
 * and before it spends its grant, so a refusal leaves the code, the refresh
 * token or the subject token as it was (the ID-JAG's `jti` is spent already,
 * as for every refusal after its GATE 2).
 *
 * - Audiences that take different algorithms are refused, RFC 8707 §2
 *   `invalid_target`: a token is one credential for every audience it
 *   names, and QAuth does not pick one algorithm for both.
 * - A token for a resource that asked for RS256 while the realm holds no
 *   active RS256 `token_signing` key is refused with `server_error`, and
 *   the route's catch records `token.request_failed` with the reason
 *   {@link ACCESS_TOKEN_KEY_MISSING_REASON}: no token of the realm's own
 *   algorithm is issued in its place, which the resource would refuse.
 *
 * - A resource that asked for an algorithm of its own is issued only to a
 *   client whose operator-set list names it (`unlistedAlgorithmResources`):
 *   any other client is refused, RFC 8707 §2 `invalid_target`, with the
 *   reason `client_credentials` gives a resource outside the client's
 *   audience, before the key is looked for.
 * - A registered resource the realm keeps tokens from (#605: one an admin
 *   disabled, or one out of force that an operator registered or an admin
 *   approved before) is the audience of no token: a grant whose audience names one
 *   is refused, RFC 8707 §2 `invalid_target`, whichever grant and client it
 *   is ({@link withheldResources}). Checked first, so a token is never
 *   issued for it, nor a grant spent on it.
 *
 * @param registered - The registered resources `aud` names, when the grant
 *   read them already. Read here otherwise, unless every audience is a QAuth API
 *   audience, which always takes the realm's own algorithm.
 * @param listed - The client's operator-set list of resources: its
 *   `audience`, unless the grant has one of its own (the JWT bearer grant's
 *   ID-JAG targets).
 */
async function accessTokenSigningFor(
  ctx: HandlerContext<{ grant_type: string }>,
  aud: string | readonly string[],
  userId: string | null = null,
  registered?: RegisteredResources,
  listed: readonly string[] | null = ctx.client.audience
): Promise<AccessTokenSigningOptions | undefined> {
  const resources =
    registered ??
    (needsRegisteredResources(aud)
      ? await registeredResourcesOf(ctx.fastify, ctx.realmId, {
          resources: [aud].flat(),
          scopes: [],
        })
      : []);
  if (withheldResources(aud, resources).length > 0) {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      RESOURCE_NOT_APPROVED_REASON,
      userId
    );
    throw new InvalidTargetError(RESOURCE_NOT_APPROVED_DESCRIPTION);
  }
  const choice = accessTokenAlgorithmOf(aud, resources);
  if (choice.kind === 'conflict') {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      AUDIENCE_ALGORITHM_CONFLICT_REASON,
      userId
    );
    throw new InvalidTargetError(AUDIENCE_ALGORITHM_CONFLICT_DESCRIPTION);
  }
  if (choice.kind === 'realm') return undefined;
  if (unlistedAlgorithmResources(listed, aud, resources).length > 0) {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      RESOURCE_NOT_LISTED_REASON,
      userId
    );
    throw new InvalidTargetError(RESOURCE_NOT_LISTED_DESCRIPTION);
  }
  if (
    !(await realmHoldsActiveTokenKey(
      ctx.fastify,
      ctx.realmId,
      choice.algorithm
    ))
  ) {
    throw withEventReason(
      new Error(
        `The realm holds no active ${choice.algorithm} ${isMlDsaAlgorithm(choice.algorithm) ? 'ml_dsa_token_signing' : 'token_signing'} key, which a registered resource asked its access tokens be signed with`
      ),
      ACCESS_TOKEN_KEY_MISSING_REASON
    );
  }
  return { algorithm: choice.algorithm };
}

/**
 * Every audience a user grant's token may name (`resolveUserGrantAudience`):
 * the resources of the grant, or the client's own audience and its id; and
 * what the root of an Authority Tree has beside them (`spawnAudienceOf`).
 */
function userGrantAudiences(
  client: OAuthClientLike,
  resources: readonly string[],
  spawnAudience: readonly string[] = []
): string[] {
  return [
    ...(resources.length > 0
      ? resources
      : [...userGrantDefaultAudience(client), client.clientId]),
    ...spawnAudience,
  ];
}

/**
 * Apply the admin issuance rule (#510, `helpers/admin-issuance.ts`) to the
 * token a grant is about to issue, and return the scopes to issue.
 *
 * - A `qauth:` scope is withheld unless it is an admin scope, the client lists
 *   the admin API's audience, and the account holds a live admin grant with a
 *   permission of its class; or it is a scope of the account or developer API
 *   (#933), the client lists that family's audience, and the token names a
 *   user (`namesUser`). The token is issued without it (RFC 6749 §3.3).
 *   When that leaves no scope of the ones asked for, the request is refused,
 *   `invalid_scope`: a response with no `scope` would read as the scope asked
 *   for.
 * - The admin audience is refused, RFC 8707 §2 `invalid_target`, for a token
 *   whose account holds no live admin grant, or that names no account.
 * - A person's admin token comes only from a sign-in with a passkey (#623):
 *   its `authentication`, the `amr` its code or refresh family records, must
 *   hold `pop`. Without it, an admin scope the grants allow is withheld, and
 *   the request is refused, `invalid_scope` or `invalid_target`, when it
 *   names the admin audience or when nothing else it asked for is left; an
 *   account that holds no passkey is told where it gets one.
 * - An admin token is bound to the key of the request's DPoP proof (#520).
 *   Without a proof, an admin scope the grants allow is withheld too, and the
 *   request is refused, `invalid_dpop_proof`, when it names the admin
 *   audience or when nothing else it asked for is left.
 *
 * Every grant calls it after {@link assertReservedAudiencesListed}, before it
 * issues anything or spends its grant: a refused code, refresh token or
 * subject token is left as it was, as that gate leaves it. Grants are read now,
 * so a revoked grant stops reaching tokens at the next issuance.
 */
async function issuableScopes(
  ctx: HandlerContext<{ grant_type: string }>,
  issuance: {
    userId: string | null;
    scopes: readonly string[];
    aud: string | readonly string[];
    /** Whether the token names a user, for the family scopes (#933); see `adminIssuance`. */
    namesUser?: boolean;
    /**
     * How the account proved itself, for the passkey rule (#623); see
     * `adminIssuance`. Absent for an account, a sign-in with no passkey.
     */
    authentication?: AdminIssuanceRequest['authentication'];
  },
  /** The user a refusal's event names; the grant's user even when it is decided for none. */
  eventUserId: string | null = issuance.userId,
  /**
   * Whether the token issued is bound to a DPoP key (#520); by default,
   * whether the request carried a proof.
   */
  dpopBound: boolean = ctx.dpopThumbprint !== undefined
): Promise<string[]> {
  const decision = await adminIssuance(ctx.fastify, {
    client: ctx.client,
    realmId: ctx.realmId,
    ...issuance,
    dpopBound,
  });
  if (decision.audienceRefused) {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      'admin_audience_without_grant',
      eventUserId
    );
    throw new InvalidTargetError(
      'the admin API audience is issued only to an account that holds an admin grant'
    );
  }
  // An admin token is bound to a DPoP key (#520): without a proof, the admin
  // audience is refused, and so is a request left with nothing but the admin
  // scopes it may not have; otherwise those scopes are only withheld. The
  // refusal is `invalid_dpop_proof` where a proof would lift it: on a server
  // that reads proofs, for a request that carried none. Where none could,
  // with DPoP off or for a refresh family bound to no key, it names the
  // audience or the scope.
  const namesAdmin = [issuance.aud].flat().includes(API_FAMILY_AUDIENCES.admin);
  // A person's admin token comes only from a sign-in with a passkey (#623):
  // without one, the admin audience is refused, and so is a request left
  // with nothing but the admin scopes it signed in for without one. Decided
  // before the proof: a proof does not lift it.
  if (decision.passkeyMissing && (namesAdmin || decision.scopes.length === 0)) {
    await emitRequestFailed(
      ctx,
      namesAdmin ? 'invalid_target' : 'invalid_scope',
      decision.passkeyEnrolled === false
        ? 'admin_account_without_passkey'
        : 'admin_without_passkey',
      eventUserId
    );
    const description = adminPasskeyRefusal(
      namesAdmin,
      decision.passkeyEnrolled !== false
    );
    throw namesAdmin
      ? new InvalidTargetError(description)
      : new InvalidScopeError(description);
  }
  if (decision.proofMissing && (namesAdmin || decision.scopes.length === 0)) {
    if (ctx.fastify.dpop && ctx.dpopThumbprint === undefined) {
      await emitRequestFailed(
        ctx,
        'invalid_dpop_proof',
        'admin_token_without_dpop',
        eventUserId
      );
      throw new InvalidDpopProofError(
        'a token for the admin API, or with an admin scope, is issued only with a DPoP proof'
      );
    }
    await emitRequestFailed(
      ctx,
      namesAdmin ? 'invalid_target' : 'invalid_scope',
      'admin_token_without_dpop',
      eventUserId
    );
    throw namesAdmin
      ? new InvalidTargetError(
          'the admin API audience is issued only in a DPoP-bound token'
        )
      : new InvalidScopeError(
          'admin scopes are issued only in a DPoP-bound token'
        );
  }
  if (decision.scopes.length === 0 && decision.withheld.length > 0) {
    // Named for what was withheld: an admin scope the grants do not give, or
    // only other `qauth:` scopes, such as a family scope for a client that
    // does not list the family's audience (#933).
    const reason = decision.withheld.some((scope) => isAdminScope(scope))
      ? 'admin_scope_without_grant'
      : 'reserved_scope_not_issued';
    await emitRequestFailed(ctx, 'invalid_scope', reason, eventUserId);
    throw new InvalidScopeError(
      `${decision.withheld.join(' ')} not issued to this account`
    );
  }
  return decision.scopes;
}

/**
 * What a request refused an admin token for want of a passkey sign-in is
 * told (#623): to sign in again with the account's passkey, or, for an
 * account that holds none, where an admin account gets one: its one-time
 * admin enrolment, which the host's break-glass command `enrol-admin`
 * creates (ADR-019 Decision 7).
 */
function adminPasskeyRefusal(namesAdmin: boolean, enrolled: boolean): string {
  const what = namesAdmin ? 'the admin API audience is' : 'admin scopes are';
  return enrolled
    ? `${what} issued only to a sign-in with a passkey that verified the user: sign in again with the account's passkey`
    : `${what} issued only to a sign-in with a passkey, and this account has none: an admin account registers one at its one-time admin enrolment (the break-glass command enrol-admin)`;
}

/**
 * Handle the authorization_code grant (legacy flow from Phase 1).
 * Now also issues `aud` + `scope` claims on the access token.
 */
async function handleAuthorizationCode(
  ctx: HandlerContext<TokenExchangeAuthCodeBody>
): Promise<TokenExchangeResponse> {
  const { fastify, request, client, body, policy } = ctx;

  if (!client.grantTypes.includes('authorization_code')) {
    await emitRequestFailed(
      ctx,
      'unauthorized_client',
      'grant_type_not_allowed'
    );
    // RFC 6749 5.2: client authenticated, but not authorized for this grant.
    throw new UnauthorizedClientError();
  }

  // Authorization code lookup, in the request's realm (#489): a code issued
  // by another realm is not found, and answers as an unknown code does, its
  // replay included. A spent code is read too, so that a second redemption
  // is recognised as the replay it is (below) instead of looking like a code
  // that never existed. An unspent code past its expiry is as good as
  // unknown.
  const authCode =
    await fastify.repositories.authorizationCodes.findByCodeIncludingUsed(
      ctx.realmId,
      body.code
    );
  if (!authCode || (!authCode.used && authCode.expiresAt <= Date.now())) {
    await emitRequestFailed(ctx, 'invalid_grant', 'code_invalid');
    throw new InvalidGrantError('Invalid or expired authorization code');
  }

  if (authCode.oauthClientId !== client.id) {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'client_mismatch',
      authCode.userId
    );
    throw new InvalidGrantError('Invalid or expired authorization code');
  }

  // The redirect URI, by where the code was issued (ADR-017 Decision 10).
  // A missing or empty value where one is needed is a mismatch,
  // `invalid_grant` (RFC 6749 §5.2), not a malformed request.
  const redirectRefusal = redirectUriRefusal(authCode, body.redirect_uri);
  if (redirectRefusal !== null) {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      redirectRefusal,
      authCode.userId
    );
    throw new InvalidGrantError(
      redirectRefusal === 'redirect_uri_missing'
        ? REDIRECT_URI_REQUIRED
        : UNUSABLE_CODE
    );
  }

  // PKCE enforcement (RFC 7636, OAuth 2.1 §4.1.3) under the environment policy
  // (ADR-008 §5, #197). The strict baseline — `production`/`staging`, and the
  // OAuth 2.1 default — REQUIRES a bound S256 challenge; `development` only
  // RECOMMENDS it. Two distinct cases:
  //
  //   1. No challenge bound to the code. `mintAuthorizationCode` refuses to
  //      mint a code without an S256 challenge in every environment (ADR-017
  //      Decision 10), but for one exception, below; any other such code is a
  //      row written some other way, and this stays as defence in depth: when
  //      `policy.pkceRequired` it is rejected; in `development` it is allowed
  //      (with a warning) since PKCE is merely recommended there.
  //   2. PKCE DOWNGRADE (RFC 9700 §2.1.1 / §4.5): a `code_verifier` presented
  //      against a code that carries NO challenge must NEVER be silently
  //      accepted — that is the downgrade attack. This is a HARD FLOOR enforced
  //      in EVERY environment (including `development`): a verifier with no
  //      bound challenge is always `invalid_grant`.
  //   3. The exception (ADR-017 Decisions 2 and 10, #664): a code of the
  //      authorization challenge endpoint minted without PKCE, for a client
  //      whose operator set `pkce_required: false`. It never passed through a
  //      browser and is bound to the authenticated client alone, checked
  //      above, in every environment. It is redeemed only while the client's
  //      policy still waives PKCE: an operator who switches PKCE back on
  //      within the code's 60 seconds gets no token for it.
  const verifier = body.code_verifier;
  const boundChallenge =
    authCode.codeChallenge !== null && authCode.codeChallenge.length > 0
      ? authCode.codeChallenge
      : null;
  if (boundChallenge === null) {
    // Downgrade defence first — a verifier with no bound challenge is rejected
    // regardless of environment (the resolver can never relax this floor).
    if (verifier !== undefined && verifier.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_grant',
        'pkce_downgrade',
        authCode.userId
      );
      throw new InvalidGrantError('Invalid or expired authorization code');
    }
    if (isPkceLessChallengeCode(authCode)) {
      const fields = firstPartyFieldsOf(client);
      if (fields === null || !waivesPkce(fields)) {
        await emitRequestFailed(
          ctx,
          'invalid_grant',
          'pkce_required',
          authCode.userId
        );
        throw new InvalidGrantError('Invalid or expired authorization code');
      }
    } else if (policy.pkceRequired) {
      await emitRequestFailed(
        ctx,
        'invalid_grant',
        'pkce_required',
        authCode.userId
      );
      throw new InvalidGrantError('Invalid or expired authorization code');
    } else {
      fastify.log.warn(
        { clientId: client.clientId, environment: policy.environment },
        'authorization_code exchanged without PKCE (recommended in development, required otherwise)'
      );
    }
  }

  // A bound challenge with no verifier: only `tokenRequestBody` lets a
  // request without one through, and only for a code with no challenge, so
  // this is refused as a wrong verifier would be.
  const pkceValid =
    boundChallenge === null ||
    (verifier !== undefined &&
      fastify.pkceUtils.verifyCodeChallenge(verifier, boundChallenge));
  if (!pkceValid) {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'pkce_mismatch',
      authCode.userId
    );
    throw new InvalidGrantError('Invalid or expired authorization code');
  }

  // RFC 9449 §10 (#480): a code the authorization request bound to a DPoP key
  // (`dpop_jkt`) is redeemed only with a proof under that key. It is not
  // burned on a refusal: whoever lacks the key cannot spend the code the
  // client is about to redeem. A spent code is `invalid_grant` whatever the
  // proof (RFC 6749 §5.2), as it was before spent codes were read at all.
  const codeBinding = dpopBindingRefusal(ctx, authCode.dpopJkt);
  if (codeBinding) {
    const error = authCode.used ? 'invalid_grant' : codeBinding.error;
    await emitRequestFailed(ctx, error, codeBinding.reason, authCode.userId);
    throw error === 'invalid_grant'
      ? new InvalidGrantError('Invalid or expired authorization code')
      : new InvalidDpopProofError();
  }

  // RFC 8707 §2.2: if the token request also includes `resource`, it MUST
  // be a subset of the one bound to the auth code. Empty request resource
  // carries forward the code's resource unchanged. A spent code is
  // `invalid_grant` here too.
  const codeResource = authCode.resource ?? [];
  const requestedResource = body.resource ?? [];
  if (requestedResource.length > 0) {
    const extra = requestedResource.filter((r) => !codeResource.includes(r));
    if (extra.length > 0) {
      if (authCode.used) {
        await emitRequestFailed(
          ctx,
          'invalid_grant',
          'resource_outside_binding',
          authCode.userId
        );
        throw new InvalidGrantError('Invalid or expired authorization code');
      }
      await emitRequestFailed(
        ctx,
        'invalid_target',
        'resource_outside_binding',
        authCode.userId
      );
      throw new InvalidTargetError(
        'requested resource is outside the authorization-code binding'
      );
    }
  }
  const effectiveResource =
    requestedResource.length > 0 ? requestedResource : codeResource;

  // A spent code, presented by its own client with its redirect URI, its PKCE
  // verifier, its DPoP key and a resource inside its binding: a second valid
  // redemption (OAuth 2.1 §4.1.3). Only now, after every check of the request,
  // does it revoke anything, so whoever saw the code but holds neither the
  // client's credentials nor the verifier cannot end the client's tokens with
  // it (OAuth 2.1 §7.5.3). It comes before the checks below, which spend an
  // unspent code.
  if (authCode.used) return rejectCodeReplay(ctx, authCode);

  // When the grant is issued: the start of the refresh family it may begin,
  // taken before the account is read (#748). A disablement that commits after
  // the read is not seen by it, so a start stamped later could fall past that
  // disablement's time and outlive the account being enabled again. An
  // earlier start only shortens the family under `sso_max_lifespan`.
  const issuedAt = Date.now();
  const user = await fastify.repositories.users.findById(
    ctx.realmId,
    authCode.userId
  );
  if (!user) {
    // The code names no user any more, so the event has none. Answered as the
    // disabled user below is (RFC 6749 §5.2 `invalid_grant`), so the answer
    // does not tell a deleted account from a disabled one (#513).
    await emitRequestFailed(ctx, 'invalid_grant', 'user_not_found');
    throw new InvalidGrantError('Invalid or expired authorization code');
  }
  // A code outlives the session that produced it by up to its TTL, and a user
  // disabled in between must not receive tokens for it — the same gate the
  // refresh, token-exchange and jwt-bearer grants apply (RFC 9700 §4.14) —
  // even when the account was enabled again before the code is redeemed
  // (#748). The earlier of the code and the sign-in behind it: a code the
  // previous release minted from a session older than the disablement is no
  // newer a grant than that session. The code is burned all the same, so it
  // cannot be retried; a code a concurrent request spent first is burned
  // already, and the answer is the same.
  const accountRefusal = accountCredentialRefusal(
    user,
    Math.min(authCode.createdAt, authCode.authTime ?? authCode.createdAt)
  );
  if (accountRefusal !== null) {
    await spendGrant(() =>
      fastify.repositories.authorizationCodes.markUsed(authCode.id)
    );
    await emitRequestFailed(ctx, 'invalid_grant', accountRefusal, user.id);
    throw new InvalidGrantError(UNUSABLE_CODE);
  }
  // A code issued to the client before it was last suspended is refused the
  // same way, also once the suspension is lifted (#1111): whoever held it
  // then gets no tokens for it. The code's own creation decides, not the
  // sign-in behind it, which is the account's. The suspension spent the codes
  // it saw (#893); this refuses one it did not, a suspension by hand's or one
  // minted while its transaction was open.
  const clientRefusal = clientCredentialRefusal(client, authCode.createdAt);
  if (clientRefusal !== null) {
    await spendGrant(() =>
      fastify.repositories.authorizationCodes.markUsed(authCode.id)
    );
    await emitRequestFailed(ctx, 'invalid_grant', clientRefusal, user.id);
    throw new InvalidGrantError(UNUSABLE_CODE);
  }

  // Clamp to the agent's CURRENT server-side `max_agent_mode` (ADR-007 §2,
  // #184), exactly as the refresh, client_credentials, jwt-bearer and token-
  // exchange grants do. The code carries the scopes approved under the cap as
  // it stood at consent time; if the operator has since lowered it (or the
  // client is no longer an agent), redeeming the code must not mint the old
  // mode. Fail-closed via `toAgentScopeContext`. The code is burned all the
  // same: a client cannot narrow a code, so it goes back through
  // /oauth/authorize. A code a concurrent request spent first is burned
  // already, and the answer stays `invalid_scope`.
  try {
    enforceAgentScopeCap(authCode.scopes, toAgentScopeContext(client));
  } catch (err) {
    await spendGrant(() =>
      fastify.repositories.authorizationCodes.markUsed(authCode.id)
    );
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_exceeds_agent_mode',
      user.id
    );
    throw err;
  }

  // Whether this grant starts an Authority Tree (ADR-014 §1, #1679), and the
  // agent types its root may be exchanged by, in the token's `aud` beside the
  // resources (§11, #1687).
  const startsTree = env.AUTHORITY_TREE_ENABLED && codeStartsTree(authCode);
  // Only those the consent step showed: a type listed since waits for the next
  // consent.
  const shownAgents = authCode.spawnAudience ?? [];
  const spawnAudience =
    startsTree && shownAgents.length > 0
      ? (await spawnAudienceOf(fastify, ctx.realmId, client)).filter((value) =>
          shownAgents.includes(value)
        )
      : [];

  // The agent the person roots the tree in (ADR-014 §13, #1696). They may have
  // deactivated it, or lowered what it may ask for, its rights included (#1705),
  // since they allowed the code: it then starts no tree, and it is spent, like one
  // for an account that was disabled. Asked again under the agent's lock once the
  // tokens are signed. A refresh asks none of it: a live tree keeps what it has.
  const agentId = startsTree ? (authCode.agentId ?? null) : null;
  const agentUse = {
    realmId: ctx.realmId,
    userId: user.id,
    scopes: authCode.scopes,
    details: grantedAgentTask(authCode),
    client,
  };
  const refuseAgent = async ({
    error,
    reason,
    problem,
    outsideRights,
  }: RootAgentRefusal) => {
    await emitRequestFailed(
      ctx,
      error === 'invalid_request' ? 'invalid_grant' : error,
      reason,
      user.id,
      { outsideRights }
    );
    switch (error) {
      case 'invalid_scope':
        return new InvalidScopeError(problem);
      case 'invalid_authorization_details':
        return new InvalidAuthorizationDetailsError(problem);
      case 'invalid_request':
        return new InvalidGrantError(UNUSABLE_CODE);
    }
  };
  if (agentId !== null) {
    const { refused } = await findRootAgent(request, agentId, agentUse);
    if (refused !== undefined) {
      await spendGrant(() =>
        fastify.repositories.authorizationCodes.markUsed(authCode.id)
      );
      throw await refuseAgent(refused);
    }
  }

  // A registered protected resource's scope (#1087) only at that resource,
  // and only while it is open to the client: a `resource` that narrows the
  // code's binding drops the scopes of the resources it leaves out, so the
  // token's `aud` and its resource scopes agree, and a resource closed to the
  // client since the consent drops its own. A scope the realm's scope catalog
  // has closed to the client since (#702) is dropped too. Every other scope
  // is the code's.
  const registered = await registeredResourcesOf(fastify, ctx.realmId, {
    resources: userGrantAudiences(client, effectiveResource, spawnAudience),
    scopes: authCode.scopes,
  });
  const catalog = await scopeCatalogOf(fastify, ctx.realmId);
  const codeScopes = scopesTheCatalogOpens(
    withoutUngrantedResourceScopes(
      authCode.scopes,
      client,
      effectiveResource,
      registered
    ),
    client.clientId,
    catalog
  );
  // And the client's CURRENT `scopes` list, the refresh grant's rule: a scope
  // taken off the client since the consent is refused, and the code burned.
  try {
    validateScopes(
      codeScopes.join(' '),
      scopeCeilingAt(
        withCatalogCeiling(client, catalog),
        effectiveResource,
        registered
      ),
      toAgentScopeContext(client)
    );
  } catch (err) {
    await spendGrant(() =>
      fastify.repositories.authorizationCodes.markUsed(authCode.id)
    );
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_not_allowed_for_client',
      user.id
    );
    throw err;
  }

  // A refresh token is standing access, and the active consent row is the
  // user's only handle on it: the account API lists those rows, and consent
  // revocation reaches the refresh tokens through one. So a refresh token is
  // minted only under a stored consent that covers its scopes and resources:
  // the code's scopes at every RFC 8707 resource the family is bound to
  // (`consentCovers`, the consent skip's rule), since a consent stored for one
  // resource server says nothing about another. Without a resource the scopes
  // alone decide. An approval given with "Remember this decision" unticked,
  // a consent revoked since the code was issued, and a code of the legacy
  // Bearer authorize path (retired by #524; it stored no consent) yield the
  // access token (and ID token) alone; the client returns through
  // /oauth/authorize when it expires.
  //
  // And only for a client whose `grant_types` list `refresh_token` (#1078):
  // the refresh grant refuses any other client with `unauthorized_client`,
  // so a refresh token minted for it is a credential it cannot use, a family
  // that waits in the database until it expires or the consent is withdrawn.
  // Whether `offline_access` must be requested as well is not decided here:
  // a covering consent and the grant are the whole rule.
  //
  // For an AI agent client a third condition (#916): the code was approved
  // as remembered (`authorization_codes.remembered`). An agent sees the
  // consent screen on every request (ADR-015 Decision 11), so a consent
  // stored on an earlier visit would otherwise outlive an approval given
  // with "Remember this decision" unticked; with it, that approval yields
  // the access token alone. The client is an agent when the code says it
  // was one at the approval (`agent_client`) or it is one now (fail-closed
  // `isAgentClient`): a Client ID Metadata Document can drop `is_agent`
  // between the approval and this exchange, and that does not lift the
  // rule. A code the previous release minted reads false in both columns.
  // Every other client is left to the stored consent: a covering one skips
  // its screen, and the screen it does see cannot stand in for the row the
  // user revokes.
  //
  // A code the administrative consent let through (ADR-017 Decision 9,
  // `authorization_codes.consent_basis`, #958) is held to that consent's own
  // rule instead, and never to a stored one: it starts a family while the
  // administrative consent still stands for it (`administrativeFamilyStarts`).
  // The account API lists no row for such a family, so the family is bound to
  // what the user does hold, the session behind the code, and to the
  // operator's profile: the refresh grant refuses it once either has gone
  // (`administrativeFamilyLapse`), and the session's end caps it whatever the
  // realm's `sso_max_lifespan`. That session is a browser's, or, for a code
  // of the authorization challenge endpoint, the logout-only session its
  // mint wrote: an app's sign-in (#665), a registration or a reset (#1144).
  const agentCode = authCode.agentClient || isAgentClient(client);
  let familyBasis: ConsentBasis | null = null;
  if (client.grantTypes.includes('refresh_token')) {
    if (authCode.consentBasis === 'administrative') {
      if (
        await administrativeFamilyStarts(ctx, authCode, agentCode, issuedAt)
      ) {
        familyBasis = 'administrative';
      }
    } else if (authCode.remembered || !agentCode) {
      const consent = await fastify.repositories.oauthConsents.findActive(
        ctx.realmId,
        user.id,
        client.id
      );
      if (consent && consentCovers(consent, codeScopes, effectiveResource))
        familyBasis = 'user';
    }
  }
  const familyCreatedAt = issuedAt;
  const refresh =
    familyBasis !== null
      ? {
          ...fastify.jwtUtils.generateRefreshToken(),
          // The realm's `sso_max_lifespan` caps the family from its start,
          // and never past the session that backed the code (ADR-019
          // Decision 3, #552); that session's end caps an administrative
          // family whatever the realm sets (#958).
          expiresAt: refreshTokenExpiresAt(
            familyCreatedAt,
            ctx.tokenLifetimes.refreshTokenLifespanSeconds,
            refreshFamilyEnd(
              familyCreatedAt,
              ctx.ssoMaxLifespan,
              authCode.sessionExpiresAt ?? null,
              familyBasis
            )
          ),
          // What authorized the family; every rotation copies it (#958).
          consentBasis: familyBasis,
          // Start a fresh refresh-token family. Every rotation (see
          // `handleRefreshToken`) inherits this `familyId` so replay of a
          // revoked token can be traced to — and revoke — the entire family,
          // and this start time, so the family's age counts from here.
          familyId: randomUUID(),
          familyCreatedAt,
          // The session's end as of the code's mint; every rotation copies it.
          familySessionExpiresAt: authCode.sessionExpiresAt ?? null,
        }
      : undefined;
  // The sign-in behind the code (#662): its time and methods, and the
  // upstream provider it went through (#1176), on the ID token and on every
  // access token of the family this code starts, unchanged across refreshes
  // (RFC 9068 §2.2.1). None for a registration or a reset.
  const signIn = recordedSignIn(authCode);
  // The Authority Tree this grant starts (ADR-014 §1, #1679), also without a
  // refresh token. A redemption that loses the compare-and-set below throws
  // it away with its tokens. Never on the ID token.
  const treeId = startsTree ? treeIdFor() : undefined;
  // What the person approved the agent for (ADR-014 §5, #1695), on this access
  // token and every later one of the family. Only in a tree.
  const authorizationDetails =
    treeId === undefined ? undefined : grantedAgentTask(authCode);

  // A QAuth API audience only when a `resource` named it (#509).
  const aud = resolveUserGrantAudience(
    client,
    effectiveResource,
    spawnAudience
  );
  // Not burned on a refusal, like a `resource` outside the binding: the client
  // may redeem the code again with a `resource` that names no such audience.
  await assertReservedAudiencesListed(ctx, aud, user.id);
  // The algorithm the resources ask for (#1177), not burned on a refusal
  // either: the client may redeem the code for one of them.
  const accessTokenSigning = await accessTokenSigningFor(
    ctx,
    aud,
    user.id,
    registered
  );
  // The client's ID-token algorithm (#1241), checked here for the same
  // reason: a realm that lost its key refuses before the code is spent.
  const idTokenSigning = codeScopes.includes('openid')
    ? await idTokenSigningOf(fastify, ctx.realmId, client)
    : undefined;
  // The code's scopes, without the admin scopes the account holds no grant
  // for (#510). The refresh token keeps the code's scopes: every refresh
  // applies the rule again.
  const issuedScopes = await issuableScopes(ctx, {
    userId: user.id,
    scopes: codeScopes,
    aud,
    // The sign-in behind the code (#623): an admin token needs a passkey's.
    authentication: { amr: authCode.amr },
  });

  const scopeString =
    issuedScopes.length > 0 ? issuedScopes.join(' ') : undefined;

  // BREAKING (#229, ADR-002): ONE trust-ordered resolution shared by the
  // access token AND the ID token, so the two can never disagree about the
  // email within a single issuance. Both claims are omitted entirely when no
  // verified email attribute exists.
  //
  // BREAKING (#259, then ANT-2026-2O0T72HY): released only under the `email`
  // scope, in BOTH tokens. The access token is a JWT the client reads in the
  // same response as the ID token, so gating only the ID token gated nothing.
  const emailClaims = await resolveEmailClaimsForScopes(
    fastify,
    user,
    issuedScopes
  );
  // BREAKING (#755): `name` is released only under the `profile` scope, in the
  // ID token alone, through the same helper userinfo uses, so the two cannot
  // drift.
  const profileClaims = await resolveProfileClaimsForScopes(
    fastify,
    requestRealm(request),
    user,
    codeScopes
  );
  // The realm's token mappers (#703): the client's, and those of each
  // granted scope of the catalog, resolved once for both tokens, so the two
  // can never disagree about what a mapper said. A registered resource an
  // audience mapper names joins the access token's `aud`, after every
  // decision above was taken on the token's own.
  const mapped = await resolveMappedClaims(fastify, {
    realmId: ctx.realmId,
    userId: user.id,
    client,
    scopes: issuedScopes,
  });
  const tokenAud = withMappedAudiences(aud, client.clientId, mapped, {
    signing: accessTokenSigning,
    resources: effectiveResource,
  });
  // Access-token lifespan under the environment policy (ADR-008 §5, #197):
  // `short` (staging/production baseline) vs `long` (development convenience),
  // mapped to concrete seconds in one place, at most the admin ceiling for the
  // admin API's audience, and at most what a tree and its resources allow. Passed
  // both as the signed `exp` override and the response `expires_in` so they always
  // agree.
  const accessTokenExpiresIn = accessTokenLifespanFor(
    ctx.tokenLifetimes,
    policy,
    tokenAud,
    treeId
  );

  // Signed before the transaction below, so that no database connection or
  // row lock is held while a hybrid token waits on the SLH-DSA signing pool
  // (#1248): a full pool refuses with a `503` before the redemption starts.
  // A signing failure leaves the code unspent and records nothing. A
  // redemption that then loses the compare-and-set discards its tokens: none
  // was recorded, returned or announced, and the stored post-quantum
  // signature of the discarded access token is keyed by a digest no one holds.
  // The access token and the ID token are signed at once: a hybrid access
  // token of a set with an SLH-DSA key waits on the pool, and the ID token
  // need not wait behind it.
  const signingAccessToken = issueAccessTokenWithSignature(
    fastify,
    requestRealm(request),
    {
      sub: user.id,
      ...emailClaims,
      clientId: client.clientId,
      ...clientNameClaim(client),
      scope: scopeString,
      aud: tokenAud,
      ...dpopConfirmation(ctx),
      ...signIn,
      ...accountSessionClaim(aud, authCode.sessionId),
      ...(treeId === undefined
        ? {}
        : { treeId, act: requestingActor(request, client) }),
      ...(authorizationDetails === undefined ? {} : { authorizationDetails }),
      additionalClaims: mapped.accessToken,
      expiresInOverride: accessTokenExpiresIn,
    },
    accessTokenSigning
  );
  // OIDC Core §3.1.3.3: when the granted scope includes `openid`, the token
  // response also carries an ID token asserting the end-user's authentication
  // to this client. `aud` is the client_id (NOT the resource audience used for
  // the access token), and the authorization request's `nonce` is echoed when
  // present (OIDC Core §3.1.3.6). Signed through the signer with the realm's
  // keys (RS256 when the realm has an RS256 key, #309), so the realm's JWKS
  // verifies both; in the client's own algorithm when it registered one
  // (#1241). Hybrid while hybrid signing is on (ADR-022 §5, #1235), its
  // detached signatures kept until its `exp` and handed out beside it.
  const signingIdToken = codeScopes.includes('openid')
    ? issueIdTokenWithSignature(
        fastify,
        requestRealm(request),
        {
          sub: user.id,
          audience: client.clientId,
          // BREAKING (#259, data minimization): email claims are released only
          // under the `email` scope, matching userinfo's gating (OIDC Core
          // §5.4). `emailClaims` is already empty without it, and the shared
          // resolution keeps the access token and ID token consistent.
          ...emailClaims,
          ...profileClaims,
          nonce: authCode.nonce ?? undefined,
          // OIDC Core §2 `auth_time`: the real end-user authentication time
          // (session establishment), captured on the auth code at mint time. In
          // epoch MS here; signIdToken floors to seconds. Nullable on in-flight
          // codes minted before the column existed → omit the claim. And its
          // `amr` (#662), absent for a session that stored no method, and the
          // upstream provider as `qauth_upstream` (#1176), absent for every
          // sign-in through none. Written out, not spread, so
          // `id-token-sid.test.ts` reads every member.
          authTime: signIn.authTime,
          amr: signIn.amr,
          upstream: signIn.upstream,
          // OIDC Core §2 `acr` (#237, ADR-004/ADR-010): the eIDAS Level of
          // Assurance of the authentication this code represents, rendered into
          // the deployment's `acr` vocabulary here rather than at mint time. A
          // NULL column — every password login, and every wallet login whose
          // issuer the realm assures nothing about — spreads to NOTHING, so the
          // claim is absent rather than present-and-low.
          ...resolveAcrClaims(authCode.assuranceLevel),
          // ADR-019 Decisions 3 and 4 (#549): the browser session behind the
          // code, as back-channel logout will name it. The only place an ID
          // token gets `sid` (`id-token-sid.test.ts`). A code from the legacy
          // Bearer path (retired by #524) has none, and neither does one
          // minted before migration 0042: the claim is then absent. Never on the access
          // token, the introspection response or the refresh row.
          sid: authCode.sessionId ?? undefined,
          // The claims the realm's token mappers give the ID token (#703).
          additionalClaims: mapped.idToken,
          // The realm's access token lifetime (#527), the `short` tier's
          // whatever the client's environment: an ID token is read once, at
          // sign-in, and the development tier is for access tokens alone.
          expiresInOverride: ctx.tokenLifetimes.accessTokenLifespanSeconds,
        },
        idTokenSigning
      )
    : undefined;
  // Both settled before anything is recorded: a failure of either redeems
  // nothing, and no grant names a token that was never issued.
  const [accessToken, idToken] = await Promise.all([
    signingAccessToken,
    signingIdToken,
  ]);

  // Spend the code and store the refresh token it buys in ONE transaction, so
  // the grant is never observable in between: code already used, refresh
  // token not yet there. Logout and consent revocation invalidate the user's
  // unredeemed codes before they sweep the refresh tokens; their UPDATE on
  // this code row either lands first, and the compare-and-set in `markUsed`
  // matches nothing, or waits on the row lock taken here until the refresh
  // token is committed, where the sweep that follows sees it. The
  // `token.issued` event commits with the redemption, or neither does.
  //
  // A redemption that loses the compare-and-set to a concurrent one is the
  // second redemption of the code: the transaction writes nothing and the
  // family the winner started is revoked once it has rolled back.
  //
  // The agent the tree roots in is locked before the code (#1696), and a change of
  // it that committed meanwhile leaves the code spent and no tree.
  const redemption = fastify.db.transaction(async (tx) => {
    const agentRefusal =
      agentId === null
        ? undefined
        : await lockRootAgent(fastify, agentId, agentUse, tx);
    const spent = await spendGrant(() =>
      fastify.repositories.authorizationCodes.markUsed(authCode.id, tx)
    );
    if (!spent) return 'replayed';
    if (agentRefusal !== undefined) return { agentRefusal };
    // An agent's code from before its person ended every agent session gives nothing
    // (ADR-015 Decision 1, #1727), and stays spent. Asked under the person's token
    // lock, whether or not the grant starts a tree: an agent's access token in none
    // could start one later.
    if (
      env.AUTHORITY_TREE_ENABLED &&
      agentCode &&
      (await agentSessionsEndedSince(
        fastify,
        {
          realmId: ctx.realmId,
          userId: user.id,
          issuedAt: authCode.createdAt,
        },
        tx
      ))
    ) {
      return 'agents_ended';
    }
    if (refresh) {
      await fastify.repositories.refreshTokens.create(
        {
          userId: user.id,
          oauthClientId: client.id,
          tokenHash: refresh.tokenHash,
          familyId: refresh.familyId,
          // The code that started the family, so a second redemption of it
          // finds the family and revokes it (ADR-017 Decision 10).
          // A logout-only session behind the code (#1144) is linked to the
          // family by the repository, in this transaction, through this
          // code: the refresh row names no session (#549).
          authorizationCodeId: authCode.id,
          familyCreatedAt: refresh.familyCreatedAt,
          familySessionExpiresAt: refresh.familySessionExpiresAt,
          // An administrative family is linked to the code's session here,
          // by the repository, in this transaction (#958).
          consentBasis: refresh.consentBasis,
          // The sign-in behind the code, which every rotation copies (#662,
          // #1176).
          authTime: authCode.authTime ?? null,
          amr: signIn.amr === undefined ? null : [...signIn.amr],
          upstream: signIn.upstream ?? null,
          silentSignIn: authCode.silentSignIn ?? null,
          expiresAt: refresh.expiresAt,
          scopes: codeScopes,
          // RFC 8707: carry the resource set onto the refresh token so subsequent
          // refreshes produce access tokens with the same `aud`.
          resource: effectiveResource,
          // RFC 9449 §5 (#480): a public client's refresh token is bound to
          // the proof key; a confidential client's is not, unless it comes
          // with an admin token (#520).
          cnfJkt: refreshTokenBinding(ctx, { scopes: issuedScopes, aud }),
          // The tree and the audience this grant issued, the token mappers'
          // included: no refresh issues another (ADR-015 Decision 2).
          treeId: treeId ?? null,
          grantedAud: treeId === undefined ? null : audToArray(tokenAud),
          authorizationDetails: authorizationDetails ?? null,
          agentId,
        },
        tx
      );
    }
    // The first row of the tree (ADR-014 §2, #1686). No row, no token: a write
    // that fails leaves the code unspent.
    if (treeId !== undefined) {
      await recordTreeToken(
        fastify,
        {
          token: accessToken.token,
          realmId: ctx.realmId,
          userId: user.id,
          treeId,
          proofKey: ctx.dpopThumbprint,
          mint: {
            kind: 'root',
            sessionRef: authCode.sessionRef ?? undefined,
            agentId: agentId ?? undefined,
          },
        },
        tx
      );
    }
    // Recorded against the code and the family it starts, before the commit,
    // so a second redemption of the code can revoke it (ADR-017 Decision 10).
    await recordGrantAccessToken(fastify, accessToken.token, {
      authorizationCodeId: authCode.id,
      refreshFamilyId: refresh?.familyId ?? null,
    });

    await emitUserEvent(
      request,
      TOKEN_ISSUED,
      {
        grantType: body.grant_type,
        scopes: issuedScopes,
        audience: audToArray(tokenAud),
        ...(effectiveResource.length > 0
          ? { resources: effectiveResource }
          : {}),
        expiresIn: accessTokenExpiresIn,
        ...(refresh ? { refreshFamilyId: refresh.familyId } : {}),
      },
      {
        tx,
        realmId: ctx.realmId,
        userId: user.id,
        clientId: client.clientId,
        actor: 'client',
      }
    );
    return 'issued';
  });
  const redeemed = await redemption.catch(async (error: unknown) => {
    // The client was deleted, suspended or lowered since this request read it
    // (#1725), so it starts no tree, and the code stays unspent.
    if (!(error instanceof TreeEndedError)) throw error;
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'authority_tree_refused',
      user.id
    );
    throw new InvalidGrantError(UNUSABLE_CODE);
  });
  if (redeemed === 'replayed') return rejectCodeReplay(ctx, authCode);
  if (redeemed === 'agents_ended') {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'issued_before_agent_sessions_ended',
      user.id
    );
    throw new InvalidGrantError(UNUSABLE_CODE);
  }
  if (redeemed !== 'issued') throw await refuseAgent(redeemed.agentRefusal);

  // Token issuance metrics (#126).
  fastify.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'authorization_code',
  });
  if (refresh) {
    fastify.metrics.tokensIssued.inc({
      type: 'refresh',
      grant_type: 'authorization_code',
    });
  }

  return {
    ...tokenMembers('access_token', accessToken),
    ...(refresh ? { refresh_token: refresh.token } : {}),
    expires_in: accessTokenExpiresIn,
    token_type: tokenTypeFor(ctx),
    ...(scopeString ? { scope: scopeString } : {}),
    // The relying party verifies the ID token, so its body carries the
    // hash-based signature too (ADR-022, the 2026-12-05 amendment).
    ...(idToken ? tokenMembers('id_token', idToken, { hashBased: true }) : {}),
    // rfc9396@rfc9396 §7 (#1695): what the person approved the agent for.
    ...(authorizationDetails === undefined
      ? {}
      : { authorization_details: authorizationDetails }),
  };
}

/** What a caller is told about a device code it cannot redeem. */
const UNUSABLE_DEVICE_CODE = 'Invalid or expired device code';

/**
 * Refuse a device code redeemed before: as a replay when its redemption
 * issued tokens ({@link rejectDeviceCodeReplay}), and as spent, with nothing
 * to revoke, when a refusal spent it or issuing failed.
 */
async function refuseRedeemedDeviceCode(
  ctx: HandlerContext<TokenExchangeDeviceCodeBody>,
  found: FoundDeviceAuthorization,
  redemption: DeviceAuthorizationRedemption,
  userId: string | null
): Promise<never> {
  if (!redemption.spent) return rejectDeviceCodeReplay(ctx, found, userId);
  await emitRequestFailed(ctx, 'invalid_grant', 'device_code_spent', userId);
  throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
}

/**
 * Deny a second redemption of a device code and revoke what the first one
 * issued (#659), as a second redemption of an authorization code is denied
 * ({@link rejectCodeReplay}): the refresh family the redemption started,
 * rotations included, and every access token issued from the device code or
 * in that family that has not expired.
 *
 * The redemption is recorded in Redis before its tokens are committed, so a
 * replay may come while the first redemption is still issuing. The replay
 * leaves a mark first ({@link markDeviceReplay}); the first redemption reads
 * it once it has committed and comes here itself, so whichever of the two
 * looks last finds the family and revokes it.
 *
 * The revocation and its events commit in one transaction (ADR-019 Decision
 * 8); the access tokens go on the denylist, in Redis, after that commit.
 *
 * @param userId - the user the approval named, when there was one
 */
async function rejectDeviceCodeReplay(
  ctx: HandlerContext<TokenExchangeDeviceCodeBody>,
  found: FoundDeviceAuthorization,
  userId: string | null
): Promise<never> {
  const { fastify } = ctx;
  await markDeviceReplay(fastify.redis, found);
  const familyId =
    (await readDeviceRedemption(fastify.redis, found))?.refreshFamilyId ?? null;
  await fastify.db.transaction(async (tx) => {
    const revokedCount =
      familyId === null
        ? 0
        : await fastify.repositories.refreshTokens.revokeFamily(
            familyId,
            'device_code_replay',
            tx
          );
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'device_code_replay',
      userId,
      {
        tx,
        revocation: {
          ...(familyId === null ? {} : { refreshFamilyId: familyId }),
          revokedRefreshCount: revokedCount,
        },
      }
    );
    if (userId !== null) {
      await emitFamilyRevoked(
        ctx,
        'device_code_replay',
        userId,
        { familyId, revokedCount },
        tx
      );
    }
  });
  await revokeGrantAccessTokens(
    fastify,
    { deviceAuthorizationId: found.record.id, refreshFamilyId: familyId },
    { realmId: ctx.realmId, clientId: ctx.client.clientId }
  );
  throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
}

/**
 * Handle the RFC 8628 device authorization grant (§3.4, §3.5; #659).
 *
 * The device polls with its `device_code` until the person decides on the
 * second device (#660): `authorization_pending` while nobody has, and
 * `slow_down`, which lengthens the interval by 5 seconds, for a poll that
 * comes before the interval has passed; `access_denied` once the person
 * denied it, `expired_token` once the codes expired. An approval is redeemed
 * once, as an authorization code is, and issues the same tokens: an access
 * token, an ID token under `openid`, and a refresh token only under a stored
 * consent that covers the grant, for a client that holds the refresh grant.
 * A second redemption revokes them ({@link rejectDeviceCodeReplay}).
 */
async function handleDeviceCode(
  ctx: HandlerContext<TokenExchangeDeviceCodeBody>
): Promise<TokenExchangeResponse> {
  const { fastify, client, body } = ctx;

  if (!client.grantTypes.includes(DEVICE_CODE_GRANT_TYPE)) {
    await emitRequestFailed(
      ctx,
      'unauthorized_client',
      'grant_type_not_allowed'
    );
    throw new UnauthorizedClientError();
  }

  // Only in the request's realm, and only by its hash: an unknown code, one
  // of another realm and one whose keys have gone answer alike.
  const found = await findDeviceAuthorization(
    fastify.redis,
    ctx.realmId,
    body.device_code
  );
  if (found === undefined) {
    await emitRequestFailed(ctx, 'invalid_grant', 'device_code_invalid');
    throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
  }
  const { record } = found;
  if (record.clientRowId !== client.id) {
    await emitRequestFailed(ctx, 'invalid_grant', 'client_mismatch');
    throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
  }

  const decision = await readDeviceDecision(
    fastify.redis,
    ctx.realmId,
    found.codeHash
  );
  const approval =
    decision?.kind === 'approved' ? decision.approval : undefined;

  // Redeemed before: a replay, which revokes what the redemption issued, or
  // a code a refusal spent, which issued nothing.
  const redemption = await readDeviceRedemption(fastify.redis, found);
  if (redemption !== undefined) {
    return refuseRedeemedDeviceCode(
      ctx,
      found,
      redemption,
      approval?.userId ?? null
    );
  }

  // RFC 8628 §3.5 `expired_token`: the device starts again. An approval the
  // device did not collect in time expires with the codes.
  if (record.expiresAt <= Date.now()) {
    await emitRequestFailed(
      ctx,
      'expired_token',
      'device_code_expired',
      approval?.userId ?? null
    );
    throw new DeviceGrantError('expired_token');
  }

  if (decision === undefined) {
    const poll = await pollDeviceAuthorization(fastify.redis, found);
    if (poll.kind === 'slow_down') {
      await emitRequestFailed(ctx, 'slow_down', 'polling_too_fast');
      throw new DeviceGrantError('slow_down');
    }
    // Waiting is the flow, not a refusal: no event for it.
    throw new DeviceGrantError('authorization_pending');
  }
  if (decision.kind === 'denied') {
    await emitRequestFailed(ctx, 'access_denied', 'user_denied');
    throw new DeviceGrantError('access_denied');
  }

  return issueDeviceCodeTokens(
    ctx,
    found,
    decision.decidedAt,
    decision.approval
  );
}

/** The person's access ended after they approved the device: the approval's row is spent. */
class DeviceApprovalEndedError extends Error {
  constructor() {
    super('the approval of a device authorization has ended');
    this.name = 'DeviceApprovalEndedError';
  }
}

/**
 * Issue the tokens of an approved device authorization (#659): the checks
 * and the issuance of {@link handleAuthorizationCode}, for the approval in
 * place of a code. A refusal that a later request could not lift (a disabled
 * account or client, the agent-mode cap) burns the device code: it records a
 * redemption with no family, so the code issues nothing after it.
 */
async function issueDeviceCodeTokens(
  ctx: HandlerContext<TokenExchangeDeviceCodeBody>,
  found: FoundDeviceAuthorization,
  decidedAt: number,
  approval: DeviceAuthorizationApproval
): Promise<TokenExchangeResponse> {
  const { fastify, request, client, body, policy } = ctx;
  const { record } = found;
  const burn = () => spendDeviceAuthorization(fastify.redis, found);

  // RFC 8707 §2: a `resource` in the token request narrows the resources the
  // device authorization request named, never widens them.
  const requestedResource = body.resource ?? [];
  if (
    requestedResource.some((resource) => !record.resources.includes(resource))
  ) {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      'resource_outside_binding',
      approval.userId
    );
    throw new InvalidTargetError(
      'requested resource is outside the device authorization binding'
    );
  }
  const effectiveResource =
    requestedResource.length > 0 ? requestedResource : record.resources;

  // When the grant is issued, taken before the account is read (#748).
  const issuedAt = Date.now();
  const user = await fastify.repositories.users.findById(
    ctx.realmId,
    approval.userId
  );
  if (!user) {
    await burn();
    await emitRequestFailed(ctx, 'invalid_grant', 'user_not_found');
    throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
  }
  // An account disabled after the approval, or after the sign-in behind it,
  // gets no tokens for it, also once it is enabled again (#748).
  const accountRefusal = accountCredentialRefusal(
    user,
    Math.min(decidedAt, approval.authTime ?? decidedAt)
  );
  if (accountRefusal !== null) {
    await burn();
    await emitRequestFailed(ctx, 'invalid_grant', accountRefusal, user.id);
    throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
  }
  // A device code issued to the client before it was last suspended (#1111).
  const clientRefusal = clientCredentialRefusal(client, record.createdAt);
  if (clientRefusal !== null) {
    await burn();
    await emitRequestFailed(ctx, 'invalid_grant', clientRefusal, user.id);
    throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
  }
  // A device approved in a sign-in that a realm-wide sign-out ended since
  // (#1510), asked here too for a session the sign-out has not reached yet.
  const signedOut = (tx?: EventTransaction) =>
    signedOutSinceApproval(
      fastify,
      ctx.realmId,
      {
        signedInAt: Math.min(decidedAt, approval.authTime ?? decidedAt),
        usedAt: decidedAt,
      },
      tx
    );
  if (await signedOut()) {
    await burn();
    await emitRequestFailed(ctx, 'invalid_grant', 'realm_signed_out', user.id);
    throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
  }
  // The agent's mode as it stands now (ADR-007 §2, #184).
  try {
    enforceAgentScopeCap(record.scopes, toAgentScopeContext(client));
  } catch (err) {
    await burn();
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_exceeds_agent_mode',
      user.id
    );
    throw err;
  }

  // A registered protected resource's scope only at that resource (#1087),
  // and none the realm's scope catalog has closed to the client since (#702).
  const registered = await registeredResourcesOf(fastify, ctx.realmId, {
    resources: userGrantAudiences(client, effectiveResource),
    scopes: record.scopes,
  });
  const catalog = await scopeCatalogOf(fastify, ctx.realmId);
  const grantScopes = scopesTheCatalogOpens(
    withoutUngrantedResourceScopes(
      record.scopes,
      client,
      effectiveResource,
      registered
    ),
    client.clientId,
    catalog
  );
  // And the client's current `scopes` list, as for a code.
  try {
    validateScopes(
      grantScopes.join(' '),
      scopeCeilingAt(
        withCatalogCeiling(client, catalog),
        effectiveResource,
        registered
      ),
      toAgentScopeContext(client)
    );
  } catch (err) {
    await burn();
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_not_allowed_for_client',
      user.id
    );
    throw err;
  }

  // A refresh token only under a stored consent that covers the grant, for a
  // client that holds the refresh grant, and for an agent only when the
  // approval was remembered: the rule of the authorization code grant
  // (#1078, #916). The consent screen is always shown for this grant
  // (ADR-020 §3), so the basis is always the user's own consent.
  const agentGrant = approval.agentClient || isAgentClient(client);
  let familyBasis: ConsentBasis | null = null;
  if (
    client.grantTypes.includes('refresh_token') &&
    (approval.remembered || !agentGrant)
  ) {
    const consent = await fastify.repositories.oauthConsents.findActive(
      ctx.realmId,
      user.id,
      client.id
    );
    if (consent && consentCovers(consent, grantScopes, effectiveResource))
      familyBasis = 'user';
  }
  const familyCreatedAt = issuedAt;
  const refresh =
    familyBasis !== null
      ? {
          ...fastify.jwtUtils.generateRefreshToken(),
          expiresAt: refreshTokenExpiresAt(
            familyCreatedAt,
            ctx.tokenLifetimes.refreshTokenLifespanSeconds,
            refreshFamilyEnd(
              familyCreatedAt,
              ctx.ssoMaxLifespan,
              approval.sessionExpiresAt,
              familyBasis
            )
          ),
          consentBasis: familyBasis,
          familyId: randomUUID(),
          familyCreatedAt,
          familySessionExpiresAt: approval.sessionExpiresAt,
        }
      : undefined;
  const signIn = recordedSignIn(approval);

  const aud = resolveUserGrantAudience(client, effectiveResource);
  const accessTokenExpiresIn = accessTokenLifespanFor(
    ctx.tokenLifetimes,
    policy,
    aud
  );
  await assertReservedAudiencesListed(ctx, aud, user.id);
  const accessTokenSigning = await accessTokenSigningFor(
    ctx,
    aud,
    user.id,
    registered
  );
  const idTokenSigning = grantScopes.includes('openid')
    ? await idTokenSigningOf(fastify, ctx.realmId, client)
    : undefined;
  const issuedScopes = await issuableScopes(ctx, {
    userId: user.id,
    scopes: grantScopes,
    aud,
    authentication: { amr: approval.amr },
  });
  const scopeString =
    issuedScopes.length > 0 ? issuedScopes.join(' ') : undefined;
  const emailClaims = await resolveEmailClaimsForScopes(
    fastify,
    user,
    issuedScopes
  );
  const profileClaims = await resolveProfileClaimsForScopes(
    fastify,
    requestRealm(request),
    user,
    grantScopes
  );
  // The realm's token mappers (#703): the client's, and those of each
  // granted scope of the catalog, resolved once for both tokens, so the two
  // can never disagree about what a mapper said. A registered resource an
  // audience mapper names joins the access token's `aud`, after every
  // decision above was taken on the token's own.
  const mapped = await resolveMappedClaims(fastify, {
    realmId: ctx.realmId,
    userId: user.id,
    client,
    scopes: issuedScopes,
  });
  const tokenAud = withMappedAudiences(aud, client.clientId, mapped, {
    signing: accessTokenSigning,
    resources: effectiveResource,
  });

  // Signed before the redemption, as for a code (#1248). The browser session
  // that approved is on the other device: neither token names it (`sid`).
  const signingAccessToken = issueAccessTokenWithSignature(
    fastify,
    requestRealm(request),
    {
      sub: user.id,
      ...emailClaims,
      clientId: client.clientId,
      ...clientNameClaim(client),
      scope: scopeString,
      aud: tokenAud,
      ...dpopConfirmation(ctx),
      ...signIn,
      additionalClaims: mapped.accessToken,
      expiresInOverride: accessTokenExpiresIn,
    },
    accessTokenSigning
  );
  const signingIdToken = grantScopes.includes('openid')
    ? issueIdTokenWithSignature(
        fastify,
        requestRealm(request),
        {
          sub: user.id,
          audience: client.clientId,
          ...emailClaims,
          ...profileClaims,
          authTime: signIn.authTime,
          amr: signIn.amr,
          upstream: signIn.upstream,
          ...resolveAcrClaims(approval.assuranceLevel),
          additionalClaims: mapped.idToken,
          expiresInOverride: ctx.tokenLifetimes.accessTokenLifespanSeconds,
        },
        idTokenSigning
      )
    : undefined;
  const [accessToken, idToken] = await Promise.all([
    signingAccessToken,
    signingIdToken,
  ]);

  // Redeemed once (RFC 8628 §3.5): the redemption is recorded before the
  // tokens are, so of two requests only one issues them. A failure after it
  // leaves the device code spent: the device starts again, and nothing was
  // issued.
  if (
    !(await redeemDeviceAuthorization(
      fastify.redis,
      found,
      refresh?.familyId ?? null
    ))
  ) {
    const redemption = await readDeviceRedemption(fastify.redis, found);
    if (redemption !== undefined) {
      return refuseRedeemedDeviceCode(ctx, found, redemption, user.id);
    }
    return rejectDeviceCodeReplay(ctx, found, user.id);
  }
  // Issuing that fails leaves the code spent, not redeemed: nothing was
  // issued, so the code presented again is no replay.
  const issuing = fastify.db.transaction(async (tx) => {
    // The approval's own row is spent first, as a code is: what ended the
    // person's access since they approved has spent it already, and what ends
    // it from here on waits for this transaction, then revokes the family.
    if (
      !(await spendGrant(() =>
        fastify.repositories.authorizationCodes.markUsed(approval.grantId, tx)
      ))
    ) {
      throw new DeviceApprovalEndedError();
    }
    // As for a code: an agent approved before its person ended every agent session
    // gets nothing (#1727).
    if (
      env.AUTHORITY_TREE_ENABLED &&
      agentGrant &&
      (await agentSessionsEndedSince(
        fastify,
        { realmId: ctx.realmId, userId: user.id, issuedAt: decidedAt },
        tx
      ))
    ) {
      throw new DeviceApprovalEndedError();
    }
    if (refresh) {
      await fastify.repositories.refreshTokens.create(
        {
          userId: user.id,
          oauthClientId: client.id,
          tokenHash: refresh.tokenHash,
          familyId: refresh.familyId,
          familyCreatedAt: refresh.familyCreatedAt,
          familySessionExpiresAt: refresh.familySessionExpiresAt,
          consentBasis: refresh.consentBasis,
          authTime: approval.authTime,
          amr: signIn.amr === undefined ? null : [...signIn.amr],
          upstream: signIn.upstream ?? null,
          silentSignIn: approval.silentSignIn ?? null,
          expiresAt: refresh.expiresAt,
          scopes: grantScopes,
          resource: effectiveResource,
          cnfJkt: refreshTokenBinding(ctx, { scopes: issuedScopes, aud }),
          treeId: null,
          grantedAud: null,
          authorizationDetails: null,
          agentId: null,
        },
        tx
      );
      // Read again under the realm's token lock, which the new family holds: a
      // sign-out that committed since the check above is seen here, and one
      // that starts now waits for this family and revokes it.
      if (await signedOut(tx))
        throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
    }
    // Recorded against the device authorization and the family, before the
    // commit, so a second redemption can revoke it.
    await recordGrantAccessToken(fastify, accessToken.token, {
      deviceAuthorizationId: record.id,
      refreshFamilyId: refresh?.familyId ?? null,
    });
    await emitUserEvent(
      request,
      TOKEN_ISSUED,
      {
        grantType: body.grant_type,
        scopes: issuedScopes,
        audience: audToArray(tokenAud),
        ...(effectiveResource.length > 0
          ? { resources: effectiveResource }
          : {}),
        expiresIn: accessTokenExpiresIn,
        ...(refresh ? { refreshFamilyId: refresh.familyId } : {}),
      },
      {
        tx,
        realmId: ctx.realmId,
        userId: user.id,
        clientId: client.clientId,
        actor: 'client',
      }
    );
  });
  try {
    await issuing;
  } catch (err) {
    await markDeviceRedemptionSpent(fastify.redis, found).catch(
      (markError: unknown) => {
        request.log.error(
          { err: markError },
          'device redemption not marked spent'
        );
      }
    );
    if (err instanceof DeviceApprovalEndedError) {
      await emitRequestFailed(
        ctx,
        'invalid_grant',
        'device_approval_ended',
        user.id
      );
      throw new InvalidGrantError(UNUSABLE_DEVICE_CODE);
    }
    throw err;
  }
  // A replay that came while these tokens were being issued may have looked
  // for them before they were there: they are revoked here instead.
  if (await deviceReplayMarked(fastify.redis, found)) {
    return rejectDeviceCodeReplay(ctx, found, user.id);
  }

  fastify.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'device_code',
  });
  if (refresh)
    fastify.metrics.tokensIssued.inc({
      type: 'refresh',
      grant_type: 'device_code',
    });

  return {
    ...tokenMembers('access_token', accessToken),
    ...(refresh ? { refresh_token: refresh.token } : {}),
    expires_in: accessTokenExpiresIn,
    token_type: tokenTypeFor(ctx),
    ...(scopeString ? { scope: scopeString } : {}),
    ...(idToken ? tokenMembers('id_token', idToken, { hashBased: true }) : {}),
  };
}

/**
 * The account a `client_credentials` token names (#522): the user id of the
 * client's service account, or `null` for any other client, whose token names
 * none and whose `sub` is its `client_id`.
 *
 * A service account that may not act now gets no token at all, whatever it
 * asks for: one that is disabled, whose account is disabled or not marked a
 * service account's, whose realm is no longer the operator realm, or whose
 * client no longer authenticates with `private_key_jwt`
 * (`serviceAccountRefusal`). It is refused as a disabled
 * client is, `invalid_client` with no description (RFC 6749 §5.2), and the
 * event records why. Its client is enabled and not suspended: client
 * authentication refused it otherwise.
 */
async function serviceAccountSubject(
  ctx: HandlerContext<TokenExchangeClientCredsBody>
): Promise<string | null> {
  const { fastify, client } = ctx;
  const serviceAccount =
    await fastify.repositories.serviceAccounts.findByClient(
      ctx.realmId,
      client.id
    );
  if (serviceAccount === undefined) return null;
  const refused = serviceAccountRefusal(
    requestRealm(ctx.request),
    serviceAccount,
    client
  );
  const user =
    refused === null
      ? await fastify.repositories.users.findById(
          ctx.realmId,
          serviceAccount.userId
        )
      : undefined;
  // The token's `iat` is in whole seconds: the account must be usable from
  // that second on, or the admin API would refuse the token it got (#748).
  const issuedAtMs = Math.floor(Date.now() / 1000) * 1000;
  const reason =
    refused ??
    (user === undefined || accountCredentialRefusal(user, issuedAtMs) !== null
      ? 'account_inactive'
      : // A row that binds an account not marked a service account's was
        // written some other way than the repository: its token would act as
        // that account, a person's perhaps.
        user.isServiceAccount !== true
        ? 'account_not_marked'
        : null);
  if (reason !== null) {
    await emitRequestFailed(
      ctx,
      'invalid_client',
      `service_account_${reason}`,
      serviceAccount.userId
    );
    throw new InvalidClientError();
  }
  return serviceAccount.userId;
}

/**
 * Handle the client_credentials grant (RFC 6749 4.4).
 *
 * - `sub` = clientId (no end-user), except for a service account's client
 *   (#522): its token names the service account's user id, the account its
 *   admin grants attach to, and is issued for the admin API's audience alone,
 *   bound to the request's DPoP key, with the realm's admin token lifetime.
 * - No refresh token issued (RFC 6749 4.4.3).
 * - Scopes must be a subset of client's configured `scopes` column, and of
 *   its `client_credentials_scopes` when the operator set one (#891). A CIMD
 *   client gets none without that list (#956).
 * - `aud` resolves from client.audience (default: clientId).
 * - The roles the client's service account holds reach the token through the
 *   role mappers of the client and of its granted scopes (#1511).
 */
async function handleClientCredentials(
  ctx: HandlerContext<TokenExchangeClientCredsBody>
): Promise<TokenExchangeResponse> {
  const { fastify, request, client, body, policy } = ctx;

  if (!client.grantTypes.includes('client_credentials')) {
    await emitRequestFailed(
      ctx,
      'unauthorized_client',
      'grant_type_not_allowed'
    );
    // RFC 6749 5.2: client authenticated, but not authorized for this grant.
    throw new UnauthorizedClientError();
  }

  // #522: the service account this client is, whose account the token names.
  const serviceAccountUserId = await serviceAccountSubject(ctx);

  // Validate requested scopes against client.scopes allowlist, additionally
  // clamping any reserved agent-mode scope (`agent:readonly|admin|exec`) to the
  // agent client's server-side `max_agent_mode` (ADR-007 §2, #184 — wired now
  // that #182/#183/#184 are merged). Deny-by-default + fail-closed via
  // `toAgentScopeContext`: a non-agent client (incl. one that omitted
  // `is_agent`) or one over its cap can never mint a machine token carrying an
  // agent-mode scope, even if that scope also sits in its raw allowlist.
  //
  // The realm's scope catalog (#702) narrows the allowlist: a scope of the
  // catalog not open to this client is refused, whatever its list holds.
  const ceiling = withCatalogCeiling(
    client,
    await scopeCatalogOf(fastify, ctx.realmId)
  );
  let grantedScopes: string[];
  try {
    grantedScopes = validateScopes(
      body.scope,
      ceiling.scopes,
      toAgentScopeContext(client)
    );
  } catch (err) {
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_not_allowed_for_client'
    );
    throw err;
  }

  // #891: the token names no user, so a scope the operator kept for tokens
  // a user granted (`notes:read` on a relying party that receives SSF events
  // as itself, say) is refused here, even though the client holds it.
  const grantAllowlist = clientCredentialsScopeAllowlist(client);
  if (grantAllowlist !== null) {
    const outside = grantedScopes.filter((scope) => !grantAllowlist.has(scope));
    if (outside.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_scope',
        'scope_not_allowed_for_grant'
      );
      throw new InvalidScopeError(
        `${outside.join(' ')} not permitted for this client with the client_credentials grant`
      );
    }
  }

  // A scopeless machine token has no authorisation surface — almost always a
  // misconfiguration. Require at least one granted scope per RFC 9700 best
  // practice for client_credentials tokens.
  if (grantedScopes.length === 0) {
    await emitRequestFailed(ctx, 'invalid_scope', 'scope_required');
    throw new InvalidScopeError(
      'client_credentials grant requires at least one scope'
    );
  }

  // RFC 8707 §2.2: machine clients MAY include `resource` to scope the
  // minted token to a specific resource server, but only WITHIN the
  // client's pre-configured audience allowlist. Without this check, a
  // compromised machine-client credential could mint tokens for arbitrary
  // resource URIs — including resource servers it was never configured
  // to reach. Falls back to `[client.clientId]` when the client has no
  // explicit audience, matching resolveAudience's light-mode default.
  const requestedResource = body.resource ?? [];
  if (requestedResource.length > 0) {
    const allowedAudience =
      client.audience && client.audience.length > 0
        ? client.audience
        : [client.clientId];
    const extra = requestedResource.filter((r) => !allowedAudience.includes(r));
    if (extra.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_target',
        'resource_outside_client_audience'
      );
      throw new InvalidTargetError(
        'requested resource is outside the client audience allowlist'
      );
    }
  }

  const aud = resolveAudience(client, requestedResource);
  await assertNotNamedLikeAResource(ctx, aud);
  // Access-token lifespan under the environment policy (ADR-008 §5, #197);
  // for the admin API's audience, the realm's admin token lifetime.
  const accessTokenExpiresIn = accessTokenLifespanFor(
    ctx.tokenLifetimes,
    policy,
    aud
  );
  await assertReservedAudiencesListed(ctx, aud, serviceAccountUserId);
  // The algorithm the resources ask for (#1177).
  const accessTokenSigning = await accessTokenSigningFor(
    ctx,
    aud,
    serviceAccountUserId
  );
  // A service account's token is an admin token and nothing else (#522): it
  // names the account, which other resource servers would read as a person.
  if (
    serviceAccountUserId !== null &&
    !(
      audToArray(aud).length === 1 &&
      audToArray(aud)[0] === API_FAMILY_AUDIENCES.admin
    )
  ) {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      'service_account_admin_audience_only',
      serviceAccountUserId
    );
    throw new InvalidTargetError(
      "a service account's token is issued for the admin API's audience alone"
    );
  }
  // Any other client's token names no account, and admin grants belong to
  // accounts (#510): no admin scope, and no admin audience. A service
  // account's names its account, whose live admin grants decide its admin
  // scopes; it is no user of the account or developer API (#933).
  const issuedScopes = await issuableScopes(ctx, {
    userId: serviceAccountUserId,
    scopes: grantedScopes,
    aud,
    namesUser: false,
    // A service account has no passkey (#522, #623); `null` names no account.
    authentication: 'service_account',
  });
  const scopeString = issuedScopes.join(' ');
  // The roles the client holds as itself, through the realm's role mappers
  // (#1511). None for a service account of the admin API, whose token is an
  // admin token.
  const mapped =
    serviceAccountUserId === null
      ? await resolveClientRoleClaims(fastify, {
          realmId: ctx.realmId,
          client,
          scopes: issuedScopes,
        })
      : undefined;
  const accessToken = await issueAccessTokenWithSignature(
    fastify,
    requestRealm(request),
    {
      sub: serviceAccountUserId ?? client.clientId,
      clientId: client.clientId,
      ...clientNameClaim(client),
      scope: scopeString,
      aud,
      ...dpopConfirmation(ctx),
      additionalClaims: mapped?.accessToken,
      expiresInOverride: accessTokenExpiresIn,
    },
    accessTokenSigning
  );

  // Per-agent action audit (ADR-007 §2, #186). client_credentials has no
  // subject user and no on-behalf-of `act` chain — the client acts as itself,
  // so the event has no subject and its actor is the client. Only an agent
  // client (fail-closed `isAgentClient`) has its effective scope mode
  // recorded; an ordinary machine client records none.
  const scopeMode = isAgentClient(client)
    ? highestAgentModeInScopes(issuedScopes)
    : null;
  await emitUserEvent(
    request,
    TOKEN_ISSUED,
    {
      grantType: body.grant_type,
      scopes: issuedScopes,
      audience: audToArray(aud),
      ...(requestedResource.length > 0 ? { resources: requestedResource } : {}),
      expiresIn: accessTokenExpiresIn,
      ...(scopeMode === null ? {} : { scopeMode }),
    },
    {
      realmId: ctx.realmId,
      // A service account's token names its account (#522).
      ...(serviceAccountUserId === null
        ? {}
        : { userId: serviceAccountUserId }),
      clientId: client.clientId,
      actor: 'client',
    }
  );

  // Token issuance metrics (#126). No refresh token on client_credentials.
  fastify.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'client_credentials',
  });

  return {
    ...tokenMembers('access_token', accessToken),
    expires_in: accessTokenExpiresIn,
    token_type: tokenTypeFor(ctx),
    ...(scopeString ? { scope: scopeString } : {}),
  };
}

/**
 * The scopes the `client_credentials` grant may issue to a client, beside its
 * `scopes` (#891): `oauth_clients.client_credentials_scopes`, which only the
 * seed manifest writes. A client that also signs users in lists there only
 * the scopes it needs as itself, `ssf:stream` for an SSF receiver, so the
 * scopes its users grant it never reach a token that names no user.
 *
 * null when the column is NULL (or absent): the grant may issue any scope of
 * `scopes`, as before the column existed. Not for a CIMD client (#956): its
 * grant types are its metadata document's, so whoever hosts the document,
 * not the operator, gave it `client_credentials`, and its `scopes` are what
 * the operator granted it for its users. Without the operator's list in its
 * `cimd_clients` entry the grant issues it nothing. The stored shape is
 * re-checked here, beside the DB CHECK: anything but an array of non-empty
 * strings allows nothing, so a malformed value refuses every scope rather
 * than lifting the narrowing.
 */
function clientCredentialsScopeAllowlist(
  client: OAuthClientLike
): ReadonlySet<string> | null {
  const list: unknown = client.clientCredentialsScopes;
  if (list === null || list === undefined) {
    return isCimdClient({ metadata: client.metadata ?? null })
      ? new Set<string>()
      : null;
  }
  return Array.isArray(list) &&
    list.every((scope) => typeof scope === 'string' && scope.length > 0)
    ? new Set<string>(list)
    : new Set<string>();
}

/**
 * Revoke a refresh-token family on replay and answer `invalid_grant`.
 *
 * RFC 9700 §2.2.2 / OAuth 2.1 §4.3.1: presenting a refresh token that is no
 * longer live means either the client or an attacker holds a copy, so every
 * token descended from the same grant is revoked: the family's refresh tokens
 * and every access token issued in it that has not expired. Reached two ways —
 * the token was already revoked when read, or a concurrent request rotated it
 * between the read and this request's compare-and-set — and both are the same
 * event. Either may be the repeat of a refresh in an Authority Tree instead,
 * which {@link refreshOnceMore} tells from it (#1729).
 *
 * The family's revocation, the `token.request_failed` event and, when it
 * revoked refresh tokens, the `token.family_revoked` event commit in one
 * transaction (ADR-019 Decision 8). The access tokens go on the denylist, in
 * Redis, after that commit.
 */
async function rejectRefreshTokenReplay(
  ctx: HandlerContext<TokenExchangeRefreshBody>,
  storedToken: { userId: string; familyId: string }
): Promise<never> {
  const { fastify } = ctx;
  await fastify.db.transaction(async (tx) => {
    const revokedRefreshCount =
      await fastify.repositories.refreshTokens.revokeFamily(
        storedToken.familyId,
        'replay_detected',
        tx
      );
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'refresh_replay',
      storedToken.userId,
      {
        tx,
        revocation: {
          refreshFamilyId: storedToken.familyId,
          revokedRefreshCount,
        },
      }
    );
    await emitFamilyRevoked(
      ctx,
      'refresh_replay',
      storedToken.userId,
      { familyId: storedToken.familyId, revokedCount: revokedRefreshCount },
      tx
    );
  });
  await revokeGrantAccessTokens(
    fastify,
    { refreshFamilyId: storedToken.familyId },
    { realmId: ctx.realmId, clientId: ctx.client.clientId }
  );
  throw new InvalidGrantError(UNUSABLE_REFRESH_TOKEN);
}

/**
 * Whether an administrative consent still stands behind a refresh family of
 * the token endpoint's client over `scopes` (`administrativeConsentStands`,
 * #958), reading the client through {@link firstPartyFieldsOf}.
 */
function administrativeConsentStandsFor(
  client: OAuthClientLike,
  scopes: readonly string[]
): boolean {
  const fields = firstPartyFieldsOf(client);
  return fields !== null && administrativeConsentStands(fields, scopes);
}

/** Whether a session, as its row stands, is live at `now`: not ended, and before its absolute end. */
function sessionLiveAt(
  session:
    | { readonly revokedAt: number | null; readonly expiresAt: number }
    | undefined,
  now: number
): boolean {
  return (
    session !== undefined &&
    session.revokedAt === null &&
    session.expiresAt > now
  );
}

/**
 * Whether a code the administrative consent let through starts a refresh
 * family (#958, ADR-017 Decision 9). Asked only for a client whose
 * `grant_types` list `refresh_token`; a stored consent is not read.
 *
 * It does while the administrative consent still stands for the code's
 * scopes (`administrativeConsentStands`: the client's first-party profile
 * resolves now, no scope is dangerous, the client is no agent, now or when
 * the code was approved), and while the session behind the code is live: a
 * browser's, or the logout-only session the authorization challenge
 * endpoint's mint wrote for an app's sign-in (#665), a registration or a
 * reset (#1144). The family is bound to that session, so a code that names
 * none, or whose session has ended, starts none. The session's revocation
 * also spends its codes; a code redeemed while it ends starts a family that
 * its first refresh refuses ({@link administrativeFamilyLapse}).
 */
async function administrativeFamilyStarts(
  ctx: HandlerContext<TokenExchangeAuthCodeBody>,
  authCode: {
    readonly scopes: readonly string[];
    readonly sessionId?: string | null;
    readonly sessionExpiresAt?: number | null;
  },
  agentCode: boolean,
  now: number
): Promise<boolean> {
  if (agentCode || !administrativeConsentStandsFor(ctx.client, authCode.scopes))
    return false;
  const sessionId = authCode.sessionId ?? null;
  if (sessionId === null || (authCode.sessionExpiresAt ?? null) === null)
    return false;
  const session = await ctx.fastify.repositories.sessions.findById(
    ctx.realmId,
    sessionId
  );
  return sessionLiveAt(session, now);
}

/**
 * Why a refresh family the administrative consent started may not refresh
 * any more (#958, ADR-017 Decision 9), or `null` while it may: the
 * administrative consent no longer stands for its scopes
 * (`administrativeConsentStands`: the client's first-party profile no longer
 * resolves, it became an agent, or a scope became dangerous), or the session
 * its code was issued under has ended, been purged, or passed its absolute
 * end (`session_refresh_families`, written at the code exchange). The realm's
 * idle timeout and a lowered `sso_max_lifespan` are not computed here: the
 * `session-expiry` job marks a session they end as revoked within its
 * five-minute run, and the next refresh reads that mark.
 *
 * `reason` is the `token.request_failed` event's, `revoked` the family's
 * `revoked_reason`.
 */
async function administrativeFamilyLapse(
  ctx: HandlerContext<TokenExchangeRefreshBody>,
  storedToken: {
    readonly familyId: string;
    readonly scopes: readonly string[];
  },
  now: number
): Promise<{ readonly reason: string; readonly revoked: string } | null> {
  if (!administrativeConsentStandsFor(ctx.client, storedToken.scopes)) {
    return {
      reason: 'administrative_consent_lapsed',
      revoked: 'administrative_consent_lapsed',
    };
  }
  const session =
    await ctx.fastify.repositories.refreshTokens.findFamilySession(
      ctx.realmId,
      storedToken.familyId
    );
  if (!sessionLiveAt(session, now)) {
    return { reason: 'refresh_family_session_ended', revoked: 'session_ended' };
  }
  return null;
}

/**
 * Handle the refresh_token grant (RFC 6749 §6, OAuth 2.1 §4.3.1).
 *
 * Security invariants enforced here:
 * - The client (confidential or public) must be enabled and allowed the
 *   `refresh_token` grant type (RFC 6749 §5.2 `unauthorized_client`).
 * - Presented refresh token must hash to a row that is either active OR
 *   revoked-but-known. Unknown/expired → `invalid_grant`.
 * - Ownership: `refreshToken.oauthClientId === client.id` (OAuth 2.1
 *   §4.3.1). Cross-client presentation → `invalid_grant`.
 * - Replay detection (RFC 9700 §2.2.2): if a revoked token is presented,
 *   revoke the entire family (every rotation sharing `family_id`) so any
 *   still-active descendant cannot be exchanged.
 * - Family lifetime (ADR-019 Decision 3, #552): when the realm sets
 *   `sso_max_lifespan`, a family ends that long after its start. Past it the
 *   family is revoked and the answer is `invalid_grant`; before it, the
 *   rotated token expires no later than the family's end.
 * - No sliding for a browser-based client (RFC 10017 §6.3.2.3, ADR-019
 *   Decision 3, #928): a public client with a web redirect URI gets a rotated
 *   token that expires no later than the one it replaces, so its family ends
 *   with its first token, whatever the realm sets.
 * - Rotation: the presented token is marked `revoked='rotated'` BEFORE
 *   the new refresh token is persisted, by a compare-and-set that only one
 *   concurrent request can win — never issue two concurrently live tokens
 *   for the same link in the family chain. The loser is a replay.
 * - Repeat (ADR-015 Decision 2, #1729): in an Authority Tree, a token rotated at
 *   most a minute ago is no replay when the request proves the same key and
 *   nobody used the answer of the rotation ({@link refreshOnceMore}).
 * - Down-scoping: a `scope` param may request a subset of the original
 *   scopes; any scope not present in the original set → `invalid_scope`.
 *   Omitting the parameter reuses the original scopes verbatim.
 * - Authority Tree (ADR-014 §1, ADR-015 Decision 2, #1679): a family of a tree
 *   keeps its `tree_id` and never issues an audience its code grant did not;
 *   a family of none gains none. With the tree off, one of a tree ends. A tree
 *   whose first row in the ledger is revoked or gone issues nothing (ADR-014
 *   §6, #1686): `invalid_grant`, and the presented token is not rotated. The
 *   new token carries the `authorization_details` of the family (ADR-014 §5,
 *   #1695), which no refresh changes.
 */
async function handleRefreshToken(
  ctx: HandlerContext<TokenExchangeRefreshBody>
): Promise<TokenExchangeResponse> {
  const { fastify, client, body, policy } = ctx;
  const receivedAt = Date.now();

  // ADR-008 §5 (#197) refresh-token rotation. The profile knob
  // `policy.refreshRotationRequired` is true for staging/production and false
  // for development. QAuth ALWAYS rotates on every refresh — revoke-then-issue
  // in a single transaction, with family-wide replay detection (see the
  // rotation block below) — so the requirement is trivially SATISFIED in every
  // environment, and `development` does NOT relax it below the implemented
  // behaviour (rotation stays on; the dev knob would only permit a non-rotating
  // implementation, which QAuth deliberately does not offer). The access-token
  // LIFESPAN is the only refresh-path knob the environment actually moves
  // (`policy.accessTokenLifespanTier`, applied below).
  void policy.refreshRotationRequired;

  if (!client.grantTypes.includes('refresh_token')) {
    await emitRequestFailed(
      ctx,
      'unauthorized_client',
      'grant_type_not_allowed'
    );
    throw new UnauthorizedClientError();
  }

  const presentedHash = fastify.jwtUtils.hashRefreshToken(body.refresh_token);

  // Fetch the row without any active-state filter so replay of a
  // revoked token is detectable; downstream checks enforce liveness. Only a
  // token of the request's realm is found (#489): another realm's token is
  // unknown here, and never reaches the replay logic that revokes a family.
  const storedToken =
    await fastify.repositories.refreshTokens.findByTokenHashIncludingRevoked(
      ctx.realmId,
      presentedHash
    );

  if (!storedToken) {
    await emitRequestFailed(ctx, 'invalid_grant', 'refresh_token_unknown');
    throw new InvalidGrantError('Invalid or expired refresh token');
  }

  // Ownership check — before any replay logic, before any revocation.
  // Cross-client replay must never be able to fan out family revocation
  // on another client's tokens.
  if (storedToken.oauthClientId !== client.id) {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'client_mismatch',
      storedToken.userId
    );
    throw new InvalidGrantError('Invalid or expired refresh token');
  }

  // While the Authority Tree is off no tree goes on (ADR-014 "Decision",
  // #1679): a family of one ends at its next use, and turning the tree on
  // again does not bring it back. Before the check of the key: a server that
  // turned DPoP off with the tree would refuse the token there and keep the
  // family. A token revoked already is a replay, below.
  if (
    !env.AUTHORITY_TREE_ENABLED &&
    storedToken.treeId &&
    !storedToken.revoked
  ) {
    await fastify.repositories.refreshTokens.revokeFamily(
      storedToken.familyId,
      'authority_tree_off'
    );
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'authority_tree_off',
      storedToken.userId
    );
    throw new InvalidGrantError(UNUSABLE_REFRESH_TOKEN);
  }

  // RFC 9449 §5 (#480): a refresh token bound to a DPoP key is used only with
  // a proof under that key. Checked before replay detection, so a party that
  // holds a rotated copy but not the key cannot revoke the client's family.
  const refreshBinding = dpopBindingRefusal(ctx, storedToken.cnfJkt);
  if (refreshBinding) {
    await emitRequestFailed(
      ctx,
      refreshBinding.error,
      refreshBinding.reason,
      storedToken.userId
    );
    throw refreshBinding.error === 'invalid_grant'
      ? new InvalidGrantError('Invalid or expired refresh token')
      : new InvalidDpopProofError();
  }

  const attempt: RefreshAttempt = {
    realmId: ctx.realmId,
    presented: storedToken,
    proofKey: ctx.dpopThumbprint,
    receivedAt,
  };
  // Replay detection — a revoked token in the correct family MUST trigger
  // family-wide revocation per RFC 9700 §2.2.2 / OAuth 2.1 §4.3.1.
  return storedToken.revoked
    ? refreshOnceMore(ctx, attempt)
    : refreshFrom(ctx, attempt, storedToken);
}

/**
 * Answer the second use of a refresh token: one that was rotated already, when it
 * was read or by a request that got to it first. The repeat of a refresh whose
 * answer was lost (`findRefreshRepeat`, #1729) is a refresh of the live token that
 * answer held. Everything else is a replay.
 *
 * The request's proof and client assertion were checked at dispatch and are spent,
 * so nothing here asks for them again.
 */
async function refreshOnceMore(
  ctx: HandlerContext<TokenExchangeRefreshBody>,
  attempt: RefreshAttempt
): Promise<TokenExchangeResponse> {
  const repeat = await findRefreshRepeat(ctx.fastify, attempt);
  return repeat === undefined
    ? rejectRefreshTokenReplay(ctx, attempt.presented)
    : refreshFrom(ctx, attempt, repeat.live);
}

/**
 * Revoke the refresh token that a refresh takes the place of, in the transaction
 * that stores the new one. For an ordinary refresh it is the presented token. For a
 * repeat it is the live one, judged once more now that the family's rows are locked
 * to the end: another repeat may have replaced `storedToken` meanwhile.
 *
 * @returns what the request repeats, if it does, or `undefined` when nothing was
 *   revoked: another request came first, and what this one was checked and its
 *   token signed for no longer stands.
 */
async function spendRefreshToken(
  { fastify }: HandlerContext<TokenExchangeRefreshBody>,
  attempt: RefreshAttempt,
  storedToken: StoredRefreshToken,
  tx: EventTransaction
): Promise<{ readonly repeat?: RefreshRepeat } | undefined> {
  let repeat: RefreshRepeat | undefined;
  if (storedToken.id !== attempt.presented.id) {
    repeat = await findRefreshRepeat(fastify, attempt, tx);
    if (repeat === undefined || !grantsTheSame(repeat.live, storedToken))
      return undefined;
  }
  const revoked = await fastify.repositories.refreshTokens.revokeIfActive(
    repeat?.live.id ?? storedToken.id,
    'rotated',
    tx
  );
  return revoked && { repeat };
}

/**
 * Refresh from `storedToken`, a live refresh token: the presented one, or for a
 * repeat the one of the lost answer (#1729). Every check of a refresh is made of
 * this token, and the new one replaces it. What it stores as the token replaced is
 * the presented one in both cases, so that the next repeat finds it.
 *
 * When another request gets there first, {@link refreshOnceMore} judges this one,
 * which ends: a repeat holds the family's rows, so it starts over only after one
 * that narrowed the grant.
 */
async function refreshFrom(
  ctx: HandlerContext<TokenExchangeRefreshBody>,
  attempt: RefreshAttempt,
  storedToken: StoredRefreshToken
): Promise<TokenExchangeResponse> {
  const { fastify, request, client, body, policy } = ctx;

  // The family's end under the realm's CURRENT `sso_max_lifespan` (ADR-019
  // Decision 3, #552), counted from the family's start and never past the
  // browser session that started it. Checked before the token's own expiry,
  // which the end also caps: past it the whole family is revoked, not only
  // this token. A realm that lowered the limit since the token was issued ends
  // the family here, at its next use.
  // An administrative family's session ends it whatever the realm sets (#958).
  const now = Date.now();
  const familyEnd = refreshFamilyEnd(
    storedToken.familyCreatedAt,
    ctx.ssoMaxLifespan,
    storedToken.familySessionExpiresAt ?? null,
    storedToken.consentBasis
  );
  if (refreshFamilyEnded(familyEnd, now)) {
    await fastify.repositories.refreshTokens.revokeFamily(
      storedToken.familyId,
      'family_expired'
    );
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'refresh_family_expired',
      storedToken.userId
    );
    throw new InvalidGrantError('Invalid or expired refresh token');
  }

  if (storedToken.expiresAt <= now) {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'refresh_token_expired',
      storedToken.userId
    );
    throw new InvalidGrantError('Invalid or expired refresh token');
  }

  // Load the subject user; reject if missing or disabled (RFC 9700 §4.14),
  // or if the token's family began before the account was last disabled
  // (#748): a token nobody used while the account was disabled does not come
  // back when it is enabled again. The family's start, not this token's: a
  // rotation the previous release made after the account was enabled again,
  // or one that read the account as enabled while the disabling transaction
  // was still open, is no newer a grant than the token it replaced.
  const user = await fastify.repositories.users.findById(
    ctx.realmId,
    storedToken.userId
  );
  if (!user) {
    await emitRequestFailed(ctx, 'invalid_grant', 'user_not_found');
    throw new InvalidGrantError('Invalid or expired refresh token');
  }
  const accountRefusal = accountCredentialRefusal(
    user,
    Math.min(storedToken.familyCreatedAt, storedToken.createdAt)
  );
  if (accountRefusal !== null) {
    // Burned all the same; a token a concurrent request revoked first is
    // burned already, and the answer is the same.
    await spendGrant(() =>
      fastify.repositories.refreshTokens.revoke(storedToken.id, accountRefusal)
    );
    await emitRequestFailed(ctx, 'invalid_grant', accountRefusal, user.id);
    throw new InvalidGrantError(UNUSABLE_REFRESH_TOKEN);
  }
  // So is a token whose family began before the client was last suspended
  // (#1111), also once the suspension is lifted: a suspension by hand
  // revoked nothing, and a lift by hand brings nothing back.
  const clientRefusal = clientCredentialRefusal(
    client,
    Math.min(storedToken.familyCreatedAt, storedToken.createdAt)
  );
  if (clientRefusal !== null) {
    await spendGrant(() =>
      fastify.repositories.refreshTokens.revoke(storedToken.id, clientRefusal)
    );
    await emitRequestFailed(ctx, 'invalid_grant', clientRefusal, user.id);
    throw new InvalidGrantError(UNUSABLE_REFRESH_TOKEN);
  }
  // A family the administrative consent started (#958, ADR-017 Decision 9)
  // refreshes only while that consent still stands and the browser session
  // behind its code is live: no consent row stands for it, so the profile
  // and the session are what end it. Past either, the whole family is
  // revoked, as at its end above, and it does not come back with a profile
  // set again.
  if (storedToken.consentBasis === 'administrative') {
    const lapse = await administrativeFamilyLapse(ctx, storedToken, now);
    if (lapse !== null) {
      await fastify.repositories.refreshTokens.revokeFamily(
        storedToken.familyId,
        lapse.revoked
      );
      await emitRequestFailed(ctx, 'invalid_grant', lapse.reason, user.id);
      throw new InvalidGrantError(UNUSABLE_REFRESH_TOKEN);
    }
  }

  // RFC 8707 §2.2: refresh requests MAY include `resource` to narrow the
  // audience of the minted access token, but MUST NOT request a resource
  // outside the set bound to the refresh token (which itself descends
  // from the auth code). Empty request resource carries the stored set
  // forward unchanged.
  const storedResource = storedToken.resource ?? [];
  const requestedResource = body.resource ?? [];
  if (requestedResource.length > 0) {
    const extra = requestedResource.filter((r) => !storedResource.includes(r));
    if (extra.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_target',
        'resource_outside_binding',
        user.id
      );
      throw new InvalidTargetError(
        'requested resource is outside the refresh-token binding'
      );
    }
  }
  // Read before the scope ceiling below, which depends on it (#1087).
  const effectiveResource =
    requestedResource.length > 0 ? requestedResource : storedResource;

  // Down-scoping: request narrower scope or keep original set.
  // Upscoping (any scope not in the original set) → invalid_scope.
  let grantedScopes: string[];
  if (body.scope !== undefined) {
    // De-duplicated, as token exchange does: the result is stored on the
    // rotated token, so a repeated name would grow the stored list on every
    // refresh. Membership goes through a Set, so the check is linear however
    // long the stored list already is.
    const requested = [
      ...new Set(body.scope.split(/\s+/).filter((s) => s.length > 0)),
    ];
    const original = new Set(storedToken.scopes);
    const extraneous = requested.filter((s) => !original.has(s));
    if (extraneous.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_scope',
        'scope_exceeds_refresh_token',
        user.id
      );
      throw new InvalidScopeError(
        `${extraneous.join(' ')} not in original refresh token scope`
      );
    }
    grantedScopes = requested;
  } else {
    // De-duplicated too, so a list stored with repeats before the refresh
    // `scope` was de-duplicated shrinks on its next rotation.
    grantedScopes = [...new Set(storedToken.scopes)];
  }

  // The family's Authority Tree (ADR-014 §1, #1679). A family with no tree gets
  // none here, whatever the client says it is now, and one with a tree keeps
  // it, also when the client is no agent any more: what ends the tree has to
  // reach its tokens.
  const treeId = storedToken.treeId ?? undefined;
  // The agent types its root may be exchanged by, as they are now (§11,
  // #1687): one added since the consent is held back below, with every other
  // audience the code grant did not issue, and one taken away is gone.
  const spawnAudience =
    treeId === undefined
      ? []
      : await spawnAudienceOf(fastify, ctx.realmId, client);

  // Clamp to the agent's CURRENT server-side `max_agent_mode` (ADR-007 §2,
  // #184), exactly as client_credentials, jwt-bearer and token exchange do. A
  // refresh token carries the scopes of the grant it came from; if the
  // operator has since lowered the cap (or the client is no longer an agent),
  // refreshing must not keep minting the old mode. The client may narrow with
  // `scope` to continue within the new cap. Fail-closed via
  // `toAgentScopeContext`.
  //
  // The same holds for the client's CURRENT `scopes` allowlist, the ceiling
  // `/oauth/authorize`, client_credentials and jwt-bearer apply: a scope taken
  // off the client after the grant must not keep being minted from the refresh
  // token. `validateScopes` runs both checks.
  //
  // A registered protected resource's scope (#1087) has the resource as its
  // ceiling instead: it is kept only at a resource the refresh still names
  // and that is still open to the client, and dropped otherwise, as the code
  // grant drops it, so a narrowed `aud` never carries another resource's
  // scopes. The rotated refresh token keeps what is left.
  //
  // The realm's scope catalog (#702) narrows the client's list as it does at
  // `/oauth/authorize`: a scope it has closed to the client since is refused,
  // as one taken off the client's list is.
  const registered = await registeredResourcesOf(fastify, ctx.realmId, {
    resources: userGrantAudiences(client, effectiveResource, spawnAudience),
    scopes: grantedScopes,
  });
  const ceiling = withCatalogCeiling(
    client,
    await scopeCatalogOf(fastify, ctx.realmId)
  );
  grantedScopes = withoutUngrantedResourceScopes(
    grantedScopes,
    client,
    effectiveResource,
    registered
  );
  try {
    validateScopes(
      grantedScopes.join(' '),
      scopeCeilingAt(ceiling, effectiveResource, registered),
      toAgentScopeContext(client)
    );
  } catch (err) {
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_not_allowed_for_client',
      user.id
    );
    throw err;
  }

  // Rotate atomically: revoke the presented token and insert the new one
  // inside a single transaction so a crash/failure between the two steps
  // can never leave the user with a revoked token and no replacement.
  //
  // The revoke is a compare-and-set on `revoked = false`
  // (`revokeIfActive`). The liveness check above read a snapshot, and two
  // concurrent presentations of the same token can both pass it; the second
  // UPDATE then waits on the first's row lock, re-evaluates the predicate,
  // and matches nothing. That request writes nothing, and the lost race is
  // handled as the second use it is ({@link refreshOnceMore}) — never as a
  // second child in the same family. The unique index on `token_hash`
  // protects against the degenerate collision case.
  //
  // The `token.issued` event records the rotation, so it commits with it, or
  // neither does. A lost race writes no event here; the replay records its own.
  const { token: newRefreshToken, tokenHash: newRefreshTokenHash } =
    fastify.jwtUtils.generateRefreshToken();
  // Never past the family's end (#552); the refresh lifespan from now
  // otherwise. A browser-based client's token never outlives the one it
  // replaces (RFC 10017 §6.3.2.3, #928), so its family ends with its first.
  const newRefreshTokenExpiresAt = rotatedRefreshTokenExpiresAt(
    now,
    ctx.tokenLifetimes.refreshTokenLifespanSeconds,
    familyEnd,
    storedToken.expiresAt,
    isBrowserBasedClient(client)
  );

  // What the person approved the agent for (#1695), whatever this refresh
  // narrows: the whole of it goes on.
  const authorizationDetails = grantedAgentTask(storedToken);
  // A tree only shrinks after the consent (ADR-015 Decision 2, #1679).
  const withinGrant = (audience: string | string[]) =>
    treeId === undefined
      ? audience
      : withinGrantedAudience(audience, storedToken.grantedAud ?? []);

  // A QAuth API audience only when a `resource` named it (#509). Held to the
  // grant first here, since the checks below are made on it.
  const aud = withinGrant(
    resolveUserGrantAudience(client, effectiveResource, spawnAudience)
  );
  if (aud.length === 0) {
    // Nothing is revoked: the token works again once an operator gives the
    // client back an audience it was granted for.
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'audience_not_granted',
      user.id
    );
    throw new InvalidGrantError(
      'the client may use no audience this refresh token was granted for'
    );
  }
  await assertReservedAudiencesListed(ctx, aud, user.id);
  // The algorithm the resources ask for (#1177), read again on every
  // refresh: a resource that changed its algorithm since gets the new one,
  // and the presented refresh token stays live when it is refused.
  const accessTokenSigning = await accessTokenSigningFor(
    ctx,
    aud,
    user.id,
    registered
  );
  // An admin token comes only from a family bound to a DPoP key since its
  // start (#520): a family issued unbound, before admin tokens needed a
  // proof, never turns into one under whatever key the request proves now.
  // The admin audience is refused, as a key change is (a new sign-in), and
  // the admin scopes are withheld. A bound family passed its key check above.
  const familyBound =
    storedToken.cnfJkt !== null && storedToken.cnfJkt !== undefined;
  if (!familyBound && [aud].flat().includes(API_FAMILY_AUDIENCES.admin)) {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'admin_refresh_token_unbound',
      user.id
    );
    throw new InvalidGrantError(
      'a refresh token bound to no DPoP key refreshes no admin token: sign in again'
    );
  }
  // Without the admin scopes the account holds no live grant for now (#510).
  // A bound family's rotated refresh token keeps `grantedScopes`, so a grant
  // given again reaches the next refresh.
  const issuedScopes = await issuableScopes(
    ctx,
    // The sign-in that started the family (#623): a refresh asks for no new
    // passkey, and the family ends with the session behind it.
    {
      userId: user.id,
      scopes: grantedScopes,
      aud,
      authentication: { amr: storedToken.amr },
    },
    user.id,
    familyBound
  );
  // An unbound family carries no admin scope forward: it never refreshes an
  // admin token, and a public client's rotated token is bound below to the
  // key this request proves, so a kept admin scope would be issued from the
  // next rotation on, against the rule above. A scope of the account or
  // developer API (#933) needs no binding, so it is carried forward like any
  // other; every other `qauth:` scope, never issued, is dropped.
  const familyScopes = familyBound
    ? grantedScopes
    : grantedScopes.filter(
        (scope) =>
          !isReservedQauthScope(scope) || familyScopeOf(scope) !== undefined
      );

  const scopeString =
    issuedScopes.length > 0 ? issuedScopes.join(' ') : undefined;

  // BREAKING (#229): trust-ordered resolution; omitted when unverified. Only
  // under the refreshed grant's `email` scope (ANT-2026-2O0T72HY).
  const emailClaims = await resolveEmailClaimsForScopes(
    fastify,
    user,
    issuedScopes
  );
  // The realm's token mappers (#703), read again on every refresh, so a
  // changed role, group or attribute reaches the next access token.
  const mapped = await resolveMappedClaims(fastify, {
    realmId: ctx.realmId,
    userId: user.id,
    client,
    scopes: issuedScopes,
  });
  // Held to the grant again: a mapper may have been added since.
  const tokenAud = withinGrant(
    withMappedAudiences(aud, client.clientId, mapped, {
      signing: accessTokenSigning,
      resources: effectiveResource,
    })
  );
  // Access-token lifespan under the environment policy (ADR-008 §5, #197), and at
  // most what the family's tree and the token's resources allow (ADR-014 §6).
  const accessTokenExpiresIn = accessTokenLifespanFor(
    ctx.tokenLifetimes,
    policy,
    tokenAud,
    treeId
  );

  // Signed before the transaction below, so that no database connection or
  // row lock is held while a hybrid token waits on the SLH-DSA signing pool
  // (#1248): a full pool refuses with a `503` before the rotation starts. A
  // signing failure leaves the presented token live and records nothing; a
  // rotation that then loses the compare-and-set discards the token, which
  // was never recorded, returned or announced.
  const signed = await issueAccessTokenWithSignature(
    fastify,
    requestRealm(request),
    {
      sub: user.id,
      ...emailClaims,
      clientId: client.clientId,
      ...clientNameClaim(client),
      scope: scopeString,
      aud: tokenAud,
      ...dpopConfirmation(ctx),
      // The family's sign-in, as the code exchange put it on the first
      // access token (#662), its upstream provider included (#1176).
      ...recordedSignIn(storedToken),
      // The tree's alone decides: what the client says it is now does not.
      ...(treeId === undefined
        ? {}
        : { treeId, act: requestingActor(request, client) }),
      ...(authorizationDetails === undefined ? {} : { authorizationDetails }),
      additionalClaims: mapped.accessToken,
      expiresInOverride: accessTokenExpiresIn,
    },
    accessTokenSigning
  );

  const rotation = fastify.db.transaction(async (tx) => {
    const spent = await spendRefreshToken(ctx, attempt, storedToken, tx);
    if (spent === undefined) return undefined;
    const { repeat } = spent;
    await fastify.repositories.refreshTokens.create(
      {
        userId: user.id,
        oauthClientId: client.id,
        tokenHash: newRefreshTokenHash,
        familyId: storedToken.familyId,
        // The family's start and its session's end, unchanged: a rotation
        // never restarts its clock or lifts the session's cap.
        familyCreatedAt: storedToken.familyCreatedAt,
        familySessionExpiresAt: storedToken.familySessionExpiresAt ?? null,
        // What authorized the family, unchanged: a rotation never lifts an
        // administrative family's bounds (#958).
        consentBasis: storedToken.consentBasis,
        // The sign-in behind the family, unchanged (RFC 9068 §2.2.1, #662):
        // a refresh never makes it look fresher, nor drops or changes the
        // provider it went through (#1176).
        authTime: storedToken.authTime ?? null,
        amr: storedToken.amr ?? null,
        upstream: storedToken.upstream ?? null,
        silentSignIn: storedToken.silentSignIn ?? null,
        previousTokenHash: attempt.presented.tokenHash,
        expiresAt: newRefreshTokenExpiresAt,
        scopes: familyScopes,
        // RFC 8707: the rotated refresh token carries the (possibly
        // narrowed) resource binding — NOT the request's — so we never
        // widen the binding across a rotation.
        resource: effectiveResource,
        // RFC 9449 §5 (#480): every rotation keeps the family's DPoP key; a
        // public client's unbound token is bound to the key it proves now,
        // and so is one that now comes with an admin token (#520). Bound
        // here, it holds no admin scope (`familyScopes`).
        cnfJkt:
          storedToken.cnfJkt ??
          refreshTokenBinding(ctx, { scopes: issuedScopes, aud }),
        // The family's Authority Tree and the audience its code grant issued,
        // unchanged (ADR-014 §1, ADR-015 Decision 2).
        treeId: storedToken.treeId ?? null,
        grantedAud: storedToken.grantedAud ?? null,
        authorizationDetails: authorizationDetails ?? null,
        // And the agent the tree roots in (#1696).
        agentId: storedToken.agentId ?? null,
        // What a repeat of this request asks the ledger about (#1729).
        accessTokenJti:
          treeId === undefined
            ? null
            : (fastify.jwtUtils.decodeTokenUnsafe(signed.token).jti ?? null),
      },
      tx
    );
    // The token's row in the tree (ADR-014 §2, #1686). No row, no token: a
    // write that fails, and a tree that has ended, leave the rotation undone.
    if (treeId !== undefined) {
      await recordTreeToken(
        fastify,
        {
          token: signed.token,
          realmId: ctx.realmId,
          userId: user.id,
          treeId,
          proofKey: ctx.dpopThumbprint,
          mint: { kind: 'refresh', replaces: repeat?.unusedJti },
        },
        tx
      );
    }
    // Recorded against the family before the commit, so a replay of its code
    // or of one of its refresh tokens can revoke it (ADR-017 Decision 10).
    await recordGrantAccessToken(fastify, signed.token, {
      refreshFamilyId: storedToken.familyId,
    });
    await emitUserEvent(
      request,
      TOKEN_ISSUED,
      {
        grantType: body.grant_type,
        scopes: issuedScopes,
        audience: audToArray(tokenAud),
        ...(effectiveResource.length > 0
          ? { resources: effectiveResource }
          : {}),
        expiresIn: accessTokenExpiresIn,
        refreshFamilyId: storedToken.familyId,
      },
      {
        tx,
        realmId: ctx.realmId,
        userId: user.id,
        clientId: client.clientId,
        actor: 'client',
      }
    );
    if (repeat !== undefined) {
      await emitUserEvent(
        request,
        TOKEN_REFRESH_REPEATED,
        {
          refreshFamilyId: storedToken.familyId,
          secondsSinceRotation: repeat.secondsSinceRotation,
        },
        {
          tx,
          realmId: ctx.realmId,
          userId: user.id,
          clientId: client.clientId,
          actor: 'client',
        }
      );
    }
    return { accessToken: signed, repeated: repeat !== undefined };
  });
  const rotated = await rotation.catch(async (error: unknown) => {
    // A token was made from the one this repeat would replace, a moment ago.
    if (error instanceof RefreshUsedError) return undefined;
    if (!(error instanceof TreeEndedError)) throw error;
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      'authority_tree_ended',
      user.id
    );
    throw new InvalidGrantError(UNUSABLE_REFRESH_TOKEN);
  });

  if (rotated === undefined) return refreshOnceMore(ctx, attempt);
  if (rotated.repeated && treeId !== undefined)
    await denylistReplaced(fastify, { realmId: ctx.realmId, treeId });

  // Token issuance metrics (#126). Refresh-token rotation mints both.
  fastify.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'refresh_token',
  });
  fastify.metrics.tokensIssued.inc({
    type: 'refresh',
    grant_type: 'refresh_token',
  });

  return {
    ...tokenMembers('access_token', rotated.accessToken),
    refresh_token: newRefreshToken,
    expires_in: accessTokenExpiresIn,
    token_type: tokenTypeFor(ctx),
    ...(scopeString ? { scope: scopeString } : {}),
    // rfc9396@rfc9396 §7 (#1695).
    ...(authorizationDetails === undefined
      ? {}
      : { authorization_details: authorizationDetails }),
  };
}

/** The claims of a subject token that verified. */
type SubjectTokenPayload = Awaited<
  ReturnType<FastifyInstance['jwtUtils']['verifyOwnAccessToken']>
>;

/**
 * Normalise a JWT `aud` claim (string | string[] | undefined) to a string[].
 */
function audToArray(aud: string | string[] | undefined): string[] {
  if (aud === undefined) return [];
  return Array.isArray(aud) ? aud : [aud];
}

/**
 * Collapse a string[] back to the JWT `aud` shape (single → string).
 */
function arrayToAud(values: string[]): string | string[] {
  const [only] = values;
  return only !== undefined && values.length === 1 ? only : values;
}

/**
 * Run `check`, a step of GATE 3d (ADR-014 §4, #1694) or the record of a token in
 * its tree, and answer its refusal. Every one is `invalid_request`, as for any
 * subject token that is not acceptable (RFC 8693 §2.2.2), and is recorded with its
 * own reason. A store that does not answer is no refusal: `503`, recorded too.
 *
 * @param emitFailure - records the refusal, with its OAuth `error` and its reason
 */
async function refusedByTree<Result>(
  check: () => Promise<Result>,
  emitFailure: (error: string, reason: string) => Promise<void>
): Promise<Result> {
  try {
    return await check();
  } catch (error) {
    if (error instanceof TreeEndedError) {
      await emitFailure(
        'invalid_request',
        'subject_token_authority_tree_ended'
      );
      throw new InvalidRequestError(
        'subject_token belongs to an Authority Tree that has ended'
      );
    }
    if (
      error instanceof SpawnRefusedError ||
      error instanceof SpawnAssertionRefusedError
    ) {
      await emitFailure('invalid_request', error.reason);
      throw new InvalidRequestError(error.message);
    }
    if (error instanceof TemporarilyUnavailableError) {
      const reason = error.details?.['reason'];
      if (typeof reason === 'string')
        await emitFailure(oauthErrorCode(error), reason);
    }
    throw error;
  }
}

/**
 * Record what an exchange minted in an Authority Tree (ADR-014 §2, §6, #1686):
 * the row of the token and the `token.issued` event commit together, or neither
 * does and the token is not handed out. A subject token whose tree has ended, or
 * that the ledger does not know, is refused as a revoked one is (RFC 8693
 * §2.2.2), and so is a node the tree does not take.
 *
 * @param recordIssued - writes the event in the transaction it is given
 * @param emitFailure - records the refusal, with its OAuth `error` and its reason
 * @param steps.admit - refuses the exchange in that transaction, before anything is
 *   written
 * @param steps.spend - uses up what the exchange may use once, after both are written
 */
function recordTreeExchange(
  fastify: FastifyInstance,
  token: TreeToken,
  recordIssued: (tx: EventTransaction) => Promise<unknown>,
  emitFailure: (error: string, reason: string) => Promise<void>,
  {
    admit,
    spend,
  }: {
    readonly admit?: (tx: EventTransaction) => Promise<void>;
    readonly spend?: () => Promise<void>;
  } = {}
): Promise<void> {
  return refusedByTree(
    () =>
      fastify.db.transaction(async (tx) => {
        await admit?.(tx);
        await recordTreeToken(fastify, token, tx);
        await recordIssued(tx);
        await spend?.();
      }),
    emitFailure
  );
}

/**
 * The client of this request as an actor (ADR-014 §3, #1700): the only one of the
 * token of a tree's root, and the one an exchange adds. Only while
 * `AUTHORITY_TREE_ENABLED` is on.
 */
function requestingActor(
  request: FastifyRequest,
  client: Pick<OAuthClientLike, 'clientId'>
): ActClaim {
  return agentActor(realmIssuer(requestRealm(request)), client.clientId);
}

/**
 * Whether an exchange narrows the client's own token of a tree under the key that
 * token is bound to, and so stays with the agent that holds it ({@link isNarrow}).
 * One of a token in no tree starts a tree, whoever asks.
 */
function narrowsOwnToken(
  { client, dpopThumbprint }: HandlerContext<unknown>,
  subject: SubjectTokenPayload
): boolean {
  return (
    subject.treeId !== undefined &&
    isNarrow(
      { clientId: subject.clientId, instanceJkt: subject.cnf?.jkt },
      client.clientId,
      dpopThumbprint
    )
  );
}

/**
 * Whether an exchange gives a leaf that is bound to no key, answered
 * `token_type: Bearer` and without `cnf` (ADR-014 §3, #1691): an agent type
 * narrows its own token, under the token's key, to exactly one resource, which
 * the operator listed in `AGENT_BEARER_LEAF_RESOURCES` because it takes no other
 * scheme. RFC 9449 §5 leaves that choice to the server.
 *
 * A copy of such a token works until it expires, so every other token of an
 * agent type stays bound: one with a second audience, one for a resource that is
 * not listed, one made from another client's token, and the first of a new tree.
 * So does one for an identifier that QAuth itself answers to, listed or not: a
 * client's `client_id`, since a token for a client can be exchanged again
 * (GATE 3c), and a URL of the realm, such as its userinfo endpoint.
 */
async function isBearerLeaf(
  ctx: HandlerContext<unknown>,
  subject: SubjectTokenPayload,
  audience: readonly string[]
): Promise<boolean> {
  const { client, fastify, realmId, request } = ctx;
  const [resource, ...others] = audience;
  if (
    !isTreeAgentType(client) ||
    !narrowsOwnToken(ctx, subject) ||
    resource === undefined ||
    others.length > 0 ||
    !env.AGENT_BEARER_LEAF_RESOURCES.includes(resource) ||
    isRealmUrl(requestRealm(request).issuer, resource)
  ) {
    return false;
  }
  const named = await fastify.repositories.oauthClients.findByClientId(
    realmId,
    resource
  );
  return named === undefined;
}

/**
 * The `authorization_details` of the token an exchange gives (ADR-014 §5, #1710),
 * with the rights half of GATE 4d (§4(d)): what was named for it, once the subject
 * token holds it and the agent's type is registered for it. An exchange that names
 * none gives none: nothing says which of the subject token's rights belong to the
 * new audience, so its caller does.
 *
 * A child's are in the assertion of its parent (`spawn`), and a narrower token's in
 * the request (`sent`), which {@link checkSpawnAssertion} refuses beside one.
 *
 * What the subject token holds is read from its row in the ledger. Nothing changes
 * that member of a row, so it says the same once the row is locked for the record
 * of the new token.
 */
async function exchangedAgentTask(
  ctx: HandlerContext<TokenExchangeTokenExchangeBody>,
  { spawn, sent }: { spawn?: VerifiedSpawnAssertion; sent: unknown },
  { treeId, jti }: SubjectTokenPayload,
  userId: string
): Promise<AgentTaskDetail[] | undefined> {
  const asserted = spawn !== undefined;
  // The claim is JSON already, and goes the way of the parameter as text.
  const asked = asserted
    ? JSON.stringify(spawn.claims.authorization_details)
    : sent;
  if (asked === undefined) return undefined;
  const { client, dpopThumbprint: proofKey, fastify, realmId } = ctx;
  const parent =
    treeId === undefined || jti === undefined
      ? undefined
      : await fastify.repositories.agentTokenLedger.findByJti(realmId, jti);
  const narrow =
    parent !== undefined && isNarrow(parent, client.clientId, proofKey);
  const read = readAgentTaskPart(asked, client, {
    parent,
    narrow,
    asserted,
  });
  if ('details' in read) return read.details;
  await emitRequestFailed(
    ctx,
    'invalid_authorization_details',
    read.refused.reason,
    userId
  );
  throw new InvalidAuthorizationDetailsError(read.refused.problem);
}

/**
 * Bound the delegation: each actor an exchange adds nests another `act`, growing
 * the JWT unboundedly. Refused once the chain of the new token would exceed
 * `MAX_DELEGATION_DEPTH`. How deep its tree goes is another count, the ledger's.
 */
async function refuseTooDeepDelegation(
  ctx: HandlerContext<TokenExchangeTokenExchangeBody>,
  depth: number,
  userId?: string
): Promise<void> {
  if (depth <= MAX_DELEGATION_DEPTH) return;
  await emitRequestFailed(
    ctx,
    'invalid_request',
    'delegation_too_deep',
    userId
  );
  throw new InvalidRequestError('delegation chain exceeds the maximum depth');
}

/**
 * Handle the OAuth 2.0 Token Exchange grant (RFC 8693) — QAuth's agent
 * on-behalf-of delegation (ADR-007 §2). An **agent** client presents a user's
 * `subject_token` and receives a delegated access token whose `sub` is the
 * user and whose `act` (actor) claim identifies the agent (nested for chained
 * delegation). This is an MCP auth *extension* (ext-auth), not core MCP.
 *
 * Security invariants (epic #181 default-deny: `is_agent` is self-asserted and
 * NEVER sufficient on its own):
 *  - GATE 1 — agent classification: `isAgentClient(client)` must hold AND the
 *    client must be allowed the token-exchange grant. Non-agent clients are
 *    rejected with `unauthorized_client` (RFC 6749 §5.2). The client is
 *    already authenticated + enabled at this point (client-auth path).
 *  - GATE 2 — token-type support: only `urn:...:token-type:access_token` is
 *    accepted for `subject_token_type` / `actor_token_type` /
 *    `requested_token_type`. Anything else → `invalid_request` (RFC 8693
 *    §2.2.2). An ID-JAG may be asked for while `ID_JAG_ENABLED` is on, never by
 *    an agent type of the Authority Tree (#1673).
 *  - GATE 3 — subject-token validity: the subject token is cryptographically
 *    verified (EdDSA signature + `exp`, and with hybrid signing on its
 *    ML-DSA-65 half, #1187) via `jwtUtils.verifyOwnAccessToken`. Since
 *    QAuth's own signing key is the only key that verifies, a valid signature
 *    establishes provenance (the issuer is pinned by
 *    `verifyOwnAccessToken`). An unverifiable / expired token →
 *    `invalid_request` (the presented token is unacceptable, RFC 8693 §2.2.2).
 *    The subject user must still exist and be enabled (RFC 9700 §4.14), and not have
 *    ended every agent session since a token in no Authority Tree was issued (#1727).
 *  - GATE 4 — no privilege escalation: scope and audience are PRESERVED or
 *    NARROWED relative to the subject token, never widened (RFC 8707 §2.2 /
 *    RFC 8693). Up-scoping → `invalid_scope`; out-of-set audience →
 *    `invalid_target`. Delegation depth is bounded by `MAX_DELEGATION_DEPTH`.
 *
 * No refresh token is issued — a delegated token is intentionally short-lived
 * and the agent re-exchanges as needed.
 *
 * The token is bound to the key of the request's proof, when it has one, with the
 * one exception of {@link isBearerLeaf}. A bound subject token is exchanged under
 * its own key alone (ADR-015 Decision 5), or under another by GATE 3d.
 *
 * GATE 3d — spawn (ADR-014 §4, #1694), while `AUTHORITY_TREE_ENABLED` is on: a
 * bound subject token moves to another key only with a spawn assertion, signed with
 * the key it is bound to, that names this client, that key and the most it may have
 * ({@link checkSpawnAssertion}); the operator lets the one agent type start the
 * other ({@link mayStart}, `actor_unauthorized` otherwise); and the tree of the
 * subject token goes on and takes the node, with an assertion or without
 * ({@link assertTreeTakes}). The `aud` of what an agent type gets for another's
 * token names no type that its own list leaves out ({@link typesOutsideItsList}).
 *
 * GATE 4c — agent scope-mode cap (ADR-007 §2, #184, wired now that #182/#183/
 * #184 are merged): on top of the generic preserve/narrow logic, any reserved
 * agent-mode scope (`agent:readonly|admin|exec`) that survives narrowing is
 * additionally clamped to the requesting agent's server-side `max_agent_mode`.
 * Fail-closed via `toAgentScopeContext`: a capped agent cannot launder a
 * higher-mode scope through delegation even when the subject token carried it.
 *
 * GATE 4d — the agent's registered `scopes` ({@link enforceRegisteredScopes};
 * ADR-014 §4(d), ADR-011 §3): whatever the subject token carries, the agent
 * gets no scope it is not registered for, as on every other grant it can use.
 * The ID-JAG mint branch always runs it, since an assertion leaves QAuth's
 * trust domain and cannot be revoked. The delegation branch runs it while
 * `AUTHORITY_TREE_ENABLED` is on; with the switch off, only the two narrower
 * rules before the issuance apply there. Its rights half holds the
 * `authorization_details` of the new token to the `registered_rights` of its type
 * ({@link exchangedAgentTask}).
 */
/** Whether a verification error refused the token, rather than failing to check it. */
function isTokenRefusal(error: unknown): boolean {
  return error instanceof JWTInvalidError || error instanceof JWTExpiredError;
}

async function handleTokenExchange(
  ctx: HandlerContext<TokenExchangeTokenExchangeBody>
): Promise<TokenEndpointResponse> {
  const { fastify, request, client, body, policy } = ctx;

  // GATE 1 — agent classification + grant authorisation (default-deny).
  // `isAgentClient` is fail-closed; a client that omitted `is_agent` reads as
  // a non-agent and is rejected here.
  if (!isAgentClient(client)) {
    await emitRequestFailed(ctx, 'unauthorized_client', 'client_not_agent');
    throw new UnauthorizedClientError();
  }
  if (!client.grantTypes.includes(TOKEN_EXCHANGE_GRANT_TYPE)) {
    await emitRequestFailed(
      ctx,
      'unauthorized_client',
      'grant_type_not_allowed'
    );
    throw new UnauthorizedClientError();
  }

  // GATE 2 — token-type support.
  //
  // ADR-011 relaxes this by EXACTLY ONE URN and no more: a
  // `requested_token_type` of `...:token-type:id-jag` asks QAuth to MINT an
  // Identity Assertion Authorization Grant instead of a delegated access token,
  // and is honoured only while `ID_JAG_ENABLED`. Every other value stays
  // rejected, and with the flag off `mintingIdJag` is always false, so this
  // gate's behaviour is byte-identical to the pre-ADR-011 build.
  //
  // `subject_token_type` is NOT relaxed. MCP EMA §4 describes an OIDC ID token
  // (or a refresh token) as the subject token, but QAuth's JWT plugin exposes no
  // ID-token verifier — `verifyOwnAccessToken` pins `typ: at+jwt` and
  // `token_use: 'access'` on purpose — and inventing an ad-hoc one in the route
  // layer is exactly the kind of parallel verification path that produces
  // token-confusion bugs. QAuth's OWN access token is a strictly stronger
  // subject proof here: it is cryptographically verified, carries the same
  // authenticated end-user, and GATE 3c already asserts it was minted FOR this
  // client, which is the binding draft §4.3.3 step 1 requires. Accepting
  // `...:token-type:id_token` is a follow-up that belongs in the JWT plugin.
  //
  // An agent type of the Authority Tree gets none (ADR-014 "Explicitly out of
  // scope", ADR-015 question 3, #1673): an assertion leaves the tree, which
  // could neither follow nor end what is made of it.
  //
  // OAuth error codes are the BARE token (RFC 6749 §5.2 / RFC 8693 §2.2.2);
  // human detail goes in `error_description` via InvalidRequestError.
  const mintingIdJag =
    env.ID_JAG_ENABLED &&
    body.requested_token_type === TOKEN_TYPE_ID_JAG &&
    !isTreeAgentType(client);

  if (body.subject_token_type !== TOKEN_TYPE_ACCESS_TOKEN) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'unsupported_subject_token_type'
    );
    throw new InvalidRequestError('unsupported subject_token_type');
  }
  if (
    body.requested_token_type !== undefined &&
    body.requested_token_type !== TOKEN_TYPE_ACCESS_TOKEN &&
    !mintingIdJag
  ) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'unsupported_requested_token_type'
    );
    throw new InvalidRequestError('unsupported requested_token_type');
  }
  // RFC 8693 §2.1: actor_token_type is REQUIRED when actor_token is present.
  if (body.actor_token !== undefined && body.actor_token_type === undefined) {
    await emitRequestFailed(ctx, 'invalid_request', 'actor_token_type_missing');
    throw new InvalidRequestError(
      'actor_token_type is required when actor_token is present'
    );
  }
  if (
    body.actor_token !== undefined &&
    body.actor_token_type !== TOKEN_TYPE_ACCESS_TOKEN
  ) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'unsupported_actor_token_type'
    );
    throw new InvalidRequestError('unsupported actor_token_type');
  }

  // GATE 3 — verify the subject token (EdDSA signature + exp + issuer). It
  // verifies only with the request realm's keys and its issuer is pinned in
  // `verifyOwnAccessToken` (RFC 9700 mix-up defence), so a token minted by a
  // different AS or by another realm (#490, #491) fails verification here.
  // With hybrid signing on, its ML-DSA-65 half must verify too (#1187): a
  // token forged under Ed25519 never becomes a delegated one.
  // Success establishes provenance; an unverifiable / expired / foreign-issuer
  // token is "unacceptable" → invalid_request. Verification reads the realm's
  // keys from the key store and the ML-DSA-65 signature from its store, so
  // any other failure (a store unreachable) is the server's, not the token's:
  // it propagates and fails the exchange closed.
  const verifyingRealm = tokenRealm(requestRealm(request));
  let subjectPayload: SubjectTokenPayload;
  try {
    subjectPayload = await fastify.jwtUtils.verifyOwnAccessToken(
      verifyingRealm,
      body.subject_token
    );
  } catch (error) {
    if (!isTokenRefusal(error)) throw error;
    await emitRequestFailed(ctx, 'invalid_request', 'subject_token_invalid');
    throw new InvalidRequestError('subject_token is not a valid access token');
  }
  if (!subjectPayload.sub) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'subject_token_missing_sub'
    );
    throw inactiveSubjectTokenError();
  }

  // GATE 3b — token-confusion defence. Issuer is now asserted by
  // `verifyOwnAccessToken` above; the remaining check is token PURPOSE. Without
  // it, ANY JWT QAuth signs with the same key (e.g. an ID token) would verify
  // and, if its `sub` resolved to a user, be accepted as a subject token.
  // Require the access-token `token_use` marker. The marker is absent on legacy
  // access tokens minted before it existed, so we accept its absence only when
  // the structural access-token markers (`client_id` + `aud`) are present —
  // never accept a token that positively declares a non-access `token_use`.
  const tokenUse = subjectPayload.token_use;
  const isAccessToken =
    tokenUse === 'access' ||
    (tokenUse === undefined &&
      subjectPayload.clientId !== undefined &&
      subjectPayload.aud !== undefined);
  if (!isAccessToken) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'subject_token_not_access_token'
    );
    throw new InvalidRequestError(
      'subject_token is not a QAuth-issued access token'
    );
  }

  // If an actor_token is supplied, verify it too (issuer pinned). We do not
  // trust the agent's self-declared identity from an unverified token — the
  // actor identity used in the `act` claim is the authenticated agent's own
  // client_id (below).
  let actorPayload:
    | Awaited<ReturnType<typeof fastify.jwtUtils.verifyOwnAccessToken>>
    | undefined;
  if (body.actor_token !== undefined) {
    try {
      actorPayload = await fastify.jwtUtils.verifyOwnAccessToken(
        verifyingRealm,
        body.actor_token
      );
    } catch (error) {
      if (!isTokenRefusal(error)) throw error;
      await emitRequestFailed(ctx, 'invalid_request', 'actor_token_invalid');
      throw new InvalidRequestError('actor_token is not a valid access token');
    }
  }

  // GATE 3a — RFC 7009 revocation. `verifyOwnAccessToken` checks signatures,
  // expiry and issuer only; the jti denylist `/oauth/revoke` writes is applied
  // by `requireJwt` and introspection, not by the bare verifier. Without this
  // check a revoked subject or actor token would still be exchanged for a
  // fresh delegated token with a new, non-revoked jti. A revoked token is
  // "unacceptable" under RFC 8693 §2.2.2 → invalid_request. A denylist store
  // outage throws out of `isJtiRevoked` and fails the exchange closed.
  if (await isJtiRevoked(fastify, subjectPayload.jti)) {
    await emitRequestFailed(ctx, 'invalid_request', 'subject_token_revoked');
    throw new InvalidRequestError('subject_token has been revoked');
  }
  if (actorPayload && (await isJtiRevoked(fastify, actorPayload.jti))) {
    await emitRequestFailed(ctx, 'invalid_request', 'actor_token_revoked');
    throw new InvalidRequestError('actor_token has been revoked');
  }
  // Nor does an actor token bring a chain of its own into the new token (ADR-014
  // §4, #1700). While the tree is off such a chain is passed over, as it was.
  if (env.AUTHORITY_TREE_ENABLED && actorPayload?.act !== undefined) {
    await emitRequestFailed(ctx, 'invalid_request', 'actor_token_delegated');
    throw new InvalidRequestError('actor_token has an act claim of its own');
  }

  // GATE 3c — bind the subject token to the requesting agent (RFC 8693 leaves
  // authorisation to AS policy; epic #181 default-deny). The subject token MUST
  // have been minted for THIS agent: its `aud` must contain the agent's
  // `client_id`. Without this, possession of ANY user's access token plus a
  // known agent client_id would suffice to mint a delegated token. Combined
  // with the confidential-client requirement (the agent proved its secret at
  // the dispatch layer), this closes the unauthorized-delegation gap.
  const subjectAudience = audToArray(subjectPayload.aud);
  if (!subjectAudience.includes(client.clientId)) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'subject_token_audience_mismatch'
    );
    throw new InvalidRequestError(
      'subject_token was not issued for this client'
    );
  }
  // A CIMD client's `client_id` is a URL, and so is a resource: any client may
  // have asked for a token for it (`resource`, RFC 8707). That names a resource
  // server, not an agent that may act for the person. Another client's token is
  // taken only when that client's own audience, which an operator sets, lists
  // this agent.
  if (
    isCimdClient({ metadata: client.metadata ?? null }) &&
    subjectPayload.clientId !== client.clientId
  ) {
    const issuedTo = subjectPayload.clientId
      ? await fastify.repositories.oauthClients.findByClientId(
          ctx.realmId,
          subjectPayload.clientId
        )
      : undefined;
    if (!issuedTo?.audience?.includes(client.clientId)) {
      await emitRequestFailed(
        ctx,
        'invalid_request',
        'subject_token_audience_requested'
      );
      throw new InvalidRequestError(
        'subject_token was not issued for this client'
      );
    }
  }

  // While the Authority Tree is off no tree goes on (ADR-014 "Decision",
  // #1679): what comes of a token of one, a delegated token or an ID-JAG,
  // would leave the tree that has to be able to end it.
  if (!env.AUTHORITY_TREE_ENABLED && subjectPayload.treeId !== undefined) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'subject_token_authority_tree_off'
    );
    throw new InvalidRequestError(
      'subject_token belongs to an Authority Tree, and this server has them turned off'
    );
  }

  // A DPoP-bound subject token (RFC 9449, #480) is exchanged only by the
  // holder of its key: the request must carry a proof under the key its
  // `cnf.jkt` names, whether the exchange mints a delegated token or an
  // ID-JAG. Otherwise the agent's secret and a copied subject token would buy
  // a bearer credential, the downgrade the binding exists to prevent. While DPoP
  // is off the binding cannot be checked, so the token is refused.
  if (subjectPayload.cnf !== undefined) {
    if (!fastify.dpop) {
      await emitRequestFailed(
        ctx,
        'invalid_request',
        'subject_token_dpop_disabled'
      );
      throw new InvalidRequestError('subject_token is bound to a DPoP key');
    }
    if (ctx.dpopThumbprint === undefined) {
      await emitRequestFailed(ctx, 'invalid_dpop_proof', 'dpop_missing_proof');
      throw new InvalidDpopProofError();
    }
  }

  // GATE 3d — what moves a token to another key, and whether its tree goes on
  // (ADR-014 §4, #1694), all of it behind the Authority Tree's switch. A proof
  // under another key than the subject token's takes a spawn assertion: the
  // statement, signed with the key the subject token is bound to, that its holder
  // starts this client under this key. Without one, and always while the tree is
  // off, such a request is refused.
  //
  // Everything in here is `invalid_request`. What the policy of the two types says
  // comes after every other check of that code (ADR-014 §4, "Errors").
  const emitFailure = (error: string, reason: string) =>
    emitRequestFailed(ctx, error, reason);
  // Sent without a value is not sent (RFC 6749 §3.2).
  const whileTreeOn = (parameter: unknown): unknown =>
    env.AUTHORITY_TREE_ENABLED && parameter !== '' ? parameter : undefined;
  const spawnAssertion = whileTreeOn(body.spawn_assertion);
  const sentDetails = whileTreeOn(body.authorization_details);
  const spawn =
    spawnAssertion === undefined
      ? undefined
      : await refusedByTree(
          () =>
            checkSpawnAssertion(fastify, {
              assertion: spawnAssertion,
              hasActorToken: body.actor_token !== undefined,
              hasAuthorizationDetails: sentDetails !== undefined,
              issuer: realmIssuer(requestRealm(request)),
              subject: {
                token: body.subject_token,
                clientId: subjectPayload.clientId,
                cnf: subjectPayload.cnf,
              },
              clientId: client.clientId,
              proofKey: ctx.dpopThumbprint,
            }),
          emitFailure
        );
  if (
    spawn === undefined &&
    subjectPayload.cnf !== undefined &&
    ctx.dpopThumbprint !== subjectPayload.cnf.jkt
  ) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'subject_token_key_mismatch'
    );
    throw new InvalidRequestError('subject_token is bound to another DPoP key');
  }

  // Build the RFC 8693 §4.1 `act` claim. The current actor (the authenticated
  // agent) is the outermost `act`; any pre-existing delegation chain on the
  // subject token is nested beneath it. This reflects the *real* actor — the
  // agent's own client_id — not an unverified self-declaration. While the
  // Authority Tree is on, an agent that is the newest actor already adds none
  // (ADR-014 §4, #1700).
  const act: ActClaim = env.AUTHORITY_TREE_ENABLED
    ? withActor(subjectPayload.act, requestingActor(request, client))
    : {
        sub: client.clientId,
        ...(subjectPayload.act ? { act: subjectPayload.act } : {}),
      };
  const depth = actDepth(act);

  // The subject token's row in the ledger, and the node this exchange would join
  // or start. Asked again under the tree's locks when the token is recorded.
  const parentJti = subjectPayload.jti;
  const spawnReceipt = spawn?.claims;
  if (env.AUTHORITY_TREE_ENABLED) {
    const { treeId } = subjectPayload;
    if (treeId !== undefined) {
      await refusedByTree(
        () =>
          assertTreeTakes(fastify, {
            realmId: ctx.realmId,
            treeId,
            proofKey: ctx.dpopThumbprint,
            clientId: client.clientId,
            mint: {
              kind: mintingIdJag ? 'id-jag' : 'exchange',
              parentJti,
              spawnReceipt,
            },
          }),
        emitFailure
      );
    }
    await refuseTooDeepDelegation(ctx, depth);
  }

  // A `client_credentials` token names no user: its `sub` is its own
  // `client_id` (handleClientCredentials). An agent's own machine token
  // passes GATE 3c, since its `aud` falls back to that `client_id`, but there
  // is no one to act on behalf of. Refused before the user lookup, so a
  // `client_id` is never read as a `users.id` (#754).
  if (subjectPayload.sub === subjectPayload.clientId) {
    await emitRequestFailed(ctx, 'invalid_request', 'subject_not_a_user');
    throw inactiveSubjectTokenError();
  }

  // The subject user must still exist and be enabled (RFC 9700 §4.14), and the
  // subject token must be newer than the account's last disablement (#748).
  // We bind the delegated token's `sub` to the *current* user record, not
  // blindly to the token's `sub` string.
  const user = await fastify.repositories.users.findById(
    ctx.realmId,
    subjectPayload.sub
  );
  if (!user) {
    await emitRequestFailed(ctx, 'invalid_request', 'user_not_found');
    throw inactiveSubjectTokenError();
  }
  const subjectIssuedAt = accessTokenIssuedAt(subjectPayload);
  const accountRefusal = accountCredentialRefusal(user, subjectIssuedAt);
  if (accountRefusal !== null) {
    await emitRequestFailed(ctx, 'invalid_request', accountRefusal, user.id);
    throw inactiveSubjectTokenError();
  }
  // Nor is one in no tree from before its user ended every agent session (ADR-014 §1,
  // ADR-015 question 12, #1727): the ledger has no row of it that could say so. One in
  // a tree ended with the tree.
  if (
    env.AUTHORITY_TREE_ENABLED &&
    subjectPayload.treeId === undefined &&
    issuedBeforeAgentSessionsEnded(user, subjectIssuedAt)
  ) {
    const refusal = new SpawnRefusedError('issued_before_agent_sessions_ended');
    await emitRequestFailed(ctx, 'invalid_request', refusal.reason, user.id);
    throw new InvalidRequestError(refusal.message);
  }
  // Nor is a subject token or an actor token issued to a client before that
  // client was last suspended (#1111), also once the suspension is lifted.
  // The subject token may be another client's, read in this realm, which
  // issued both tokens.
  const subjectClientRefusal = await tokenClientRefusal(
    fastify.repositories.oauthClients,
    ctx.realmId,
    subjectPayload,
    client
  );
  if (subjectClientRefusal !== null) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      subjectClientRefusal,
      user.id
    );
    throw inactiveSubjectTokenError();
  }
  if (actorPayload !== undefined) {
    const actorClientRefusal = await tokenClientRefusal(
      fastify.repositories.oauthClients,
      ctx.realmId,
      actorPayload,
      client
    );
    if (actorClientRefusal !== null) {
      await emitRequestFailed(
        ctx,
        'invalid_request',
        `actor_${actorClientRefusal}`,
        user.id
      );
      throw new InvalidRequestError('actor_token is not a valid access token');
    }
  }

  // GATE 3d, its policy half: the operator says which agent types each type may
  // start, its own among them. First of the refusals that are no `invalid_request`.
  if (
    spawn !== undefined &&
    !(await mayStart(fastify, ctx.realmId, subjectPayload.clientId, client))
  ) {
    await emitRequestFailed(
      ctx,
      'actor_unauthorized',
      'agent_type_not_in_spawn_allowlist',
      user.id
    );
    throw new ActorUnauthorizedError(
      'the agent type of the subject_token may not start this client'
    );
  }

  // GATE 4a — scope narrowing. The delegated token's scope is the subject
  // token's scope, optionally narrowed by the request. Up-scoping is rejected.
  // A spawn assertion is a second bound: the request may not pass it either, and
  // a request that names no scope asks for all of the assertion's.
  const subjectScopes = subjectPayload.scope
    ? subjectPayload.scope.split(/\s+/).filter((s) => s.length > 0)
    : [];
  const namedScopes = (body.scope ?? '')
    .split(/\s+/)
    .filter((s) => s.length > 0);
  const requested = namedScopes.length > 0 ? namedScopes : spawn?.scopes;
  let grantedScopes: string[];
  if (requested !== undefined) {
    const extraneous = requested.filter((s) => !subjectScopes.includes(s));
    if (extraneous.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_scope',
        'scope_exceeds_subject_token',
        user.id
      );
      throw new InvalidScopeError(
        `${extraneous.join(' ')} not in subject_token scope`
      );
    }
    const ungranted =
      spawn === undefined
        ? []
        : requested.filter((s) => !spawn.scopes.includes(s));
    if (ungranted.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_scope',
        'scope_exceeds_spawn_assertion',
        user.id
      );
      throw new InvalidScopeError(
        `${ungranted.join(' ')} not in spawn_assertion scope`
      );
    }
    // Dedupe so a repeated scope cannot bloat the minted claim.
    grantedScopes = [...new Set(requested)];
  } else {
    grantedScopes = subjectScopes;
  }

  // GATE 4c — clamp the (narrowed) scope set to the agent's server-side
  // `max_agent_mode` (ADR-007 §2, #184). A reserved agent-mode scope is
  // permitted ONLY when this client is a verified agent within its cap; a
  // capped agent must not be able to mint a higher-mode delegated token even
  // when the subject token (issued under a broader prior grant) still carries
  // it. Fail-closed via `toAgentScopeContext`. `enforceAgentScopeCap` throws
  // the same `InvalidScopeError` shape as the up-scoping check above.
  try {
    enforceAgentScopeCap(grantedScopes, toAgentScopeContext(client));
  } catch (err) {
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_exceeds_agent_mode',
      user.id
    );
    throw err;
  }

  // ADR-011 MINT BRANCH. Everything above this line — agent classification,
  // grant authorisation, subject-token verification and provenance, the
  // client-binding check, the enabled-user check, scope narrowing and the agent
  // scope-mode cap — applies IDENTICALLY to both outcomes and has already run.
  //
  // What diverges below is the TARGET model, and it diverges because it
  // must: GATE 4b narrows the issued token's `aud` against the SUBJECT TOKEN's
  // audience, which is correct for a delegated access token minted inside
  // QAuth's own trust domain and meaningless for an assertion whose `aud` is a
  // FOREIGN authorization server that could never appear in a QAuth-issued
  // token. Substituting the operator's per-client ID-JAG target list there (see
  // `mintIdJagForExchange`) is a narrowing, not a widening: it is operator-set
  // server state that no self-service path can write, and an empty one denies.
  //
  // Because the target now comes from the agent's registration and not from
  // the subject token, the scope must be bounded by the agent's registration
  // too, or the assertion would pair a target the operator granted with a
  // scope it did not. The mint branch therefore runs GATE 4d, the client's
  // registered `scopes`, whatever `AUTHORITY_TREE_ENABLED` says, exactly as
  // `client_credentials` applies both columns together (ADR-011 §3, amended
  // 2026-10-19).
  if (mintingIdJag) {
    return mintIdJagForExchange({
      fastify,
      request,
      client,
      body,
      user,
      grantedScopes,
      subject: subjectPayload,
      act,
      proofKey: ctx.dpopThumbprint,
      realmId: ctx.realmId,
      emitFailure: (error, reason) =>
        emitRequestFailed(ctx, error, reason, user.id),
    });
  }

  // GATE 4b — audience narrowing (RFC 8707 §2.2 + RFC 8693 `audience`). The
  // delegated token's `aud` is the subject token's `aud`, optionally narrowed
  // by `resource` and/or `audience`. Any value outside the subject token's
  // audience set is rejected (`invalid_target`) — never widen. Deduped to keep
  // the minted claim bounded. A spawn assertion that names any bounds them as it
  // bounds the scopes.
  const namedTargets = [
    ...new Set([...(body.resource ?? []), ...(body.audience ?? [])]),
  ];
  const spawnTargets = spawn?.targets ?? [];
  const requestedTargets =
    namedTargets.length > 0 ? namedTargets : spawnTargets;
  let effectiveAudience: string[];
  if (requestedTargets.length > 0) {
    const extra = requestedTargets.filter((t) => !subjectAudience.includes(t));
    if (extra.length > 0) {
      await emitRequestFailed(
        ctx,
        'invalid_target',
        'audience_outside_subject_token',
        user.id
      );
      throw new InvalidTargetError(
        'requested resource/audience is outside the subject token'
      );
    }
    if (
      spawnTargets.length > 0 &&
      requestedTargets.some((target) => !spawnTargets.includes(target))
    ) {
      await emitRequestFailed(
        ctx,
        'invalid_target',
        'audience_outside_spawn_assertion',
        user.id
      );
      throw new InvalidTargetError(
        'requested resource/audience is outside the spawn_assertion'
      );
    }
    effectiveAudience = [...requestedTargets];
  } else {
    // Preserve the subject token's audience verbatim. The subject `aud` is
    // always present (signing falls back to client_id) and was asserted to
    // contain this agent above — so there is no agent-default fallback here.
    effectiveAudience = subjectAudience;
  }
  // Of the agent types in it, the token of a child names those its own type may
  // start and no other (ADR-014 §4, #1700). One that the request or its assertion
  // names is refused, and one that came with the subject token's is left out. The
  // audience is never empty then: it was the subject token's, which names the child.
  const unlisted = narrowsOwnToken(ctx, subjectPayload)
    ? []
    : await typesOutsideItsList(
        fastify,
        ctx.realmId,
        client,
        effectiveAudience
      );
  if (unlisted.length > 0 && requestedTargets.length > 0) {
    await emitRequestFailed(
      ctx,
      'invalid_target',
      'audience_outside_spawn_allowlist',
      user.id
    );
    throw new InvalidTargetError(
      'requested resource/audience is an agent type this client may not start'
    );
  }
  effectiveAudience = effectiveAudience.filter(
    (target) => !unlisted.includes(target)
  );

  // Asked above already while the Authority Tree is on.
  await refuseTooDeepDelegation(ctx, depth, user.id);

  const aud = arrayToAud(effectiveAudience);
  // The agent itself must list a QAuth API audience (#509). An admin acts as
  // itself, never through an exchanged token (ADR-019 Decision 7, #510): the
  // admin scopes and audience are decided as for a token that names no
  // account, as the jwt-bearer grant decides them, whatever grants the user
  // holds and whatever the subject token carried.
  await assertReservedAudiencesListed(ctx, aud, user.id);
  // The algorithm the narrowed audience asks for (#1177): a delegated token
  // for a resource that asked for RS256 is signed with it.
  const accessTokenSigning = await accessTokenSigningFor(ctx, aud, user.id);
  const catalog = await scopeCatalogOf(ctx.fastify, ctx.realmId);
  // GATE 4d — the agent's registered `scopes`, behind the Authority Tree's
  // switch (ADR-014 §4(d), #753). It needs the narrowed audience: a scope that
  // a registered resource defines (#1087) counts by that resource's rule. The
  // resources asked are the entries of the audience that are registered and in
  // force. The rest, the client ids among them, are no resource, and one entry
  // that is none would make the rule grant nothing. A registration that is not
  // in force is left out too: anyone with an account may ask for one, and it
  // must not take a scope away from another resource's token.
  if (env.AUTHORITY_TREE_ENABLED) {
    const registered = await registeredResourcesOf(fastify, ctx.realmId, {
      resources: effectiveAudience,
      scopes: grantedScopes,
    });
    const inForce = new Set(
      registered.filter(isInForce).map(({ resource }) => resource)
    );
    await enforceRegisteredScopes({
      client,
      scopes: grantedScopes,
      catalog,
      resources: effectiveAudience.filter((target) => inForce.has(target)),
      registered,
      emitFailure: (error, reason) =>
        emitRequestFailed(ctx, error, reason, user.id),
    });
  }
  // GATE 4d, its rights half (ADR-014 §4(d) and §5, #1710).
  const authorizationDetails = await exchangedAgentTask(
    ctx,
    { spawn, sent: sentDetails },
    subjectPayload,
    user.id
  );
  // A family scope the subject token carried still reaches the delegated
  // token (#933): it names the user, and the agent's client must list the
  // family's audience. The account API refuses an act-chain token per
  // operation; the developer API refuses every one.
  //
  // The agent's own registration must also list the scope, as every other
  // grant issues one only to a client whose `scopes` list it
  // (`validateScopes`): the operator who gave the agent the family's audience
  // also says which of its scopes the agent may act with. One it does not list
  // is withheld, and when nothing else is left the exchange is refused.
  //
  // A scope the realm's scope catalog does not open to the agent (#702) is
  // withheld too: the catalog keeps it from every client it is not open to,
  // on every grant, whatever the subject token carried.
  //
  // With `AUTHORITY_TREE_ENABLED` on, both find nothing left to withhold:
  // GATE 4d above has refused such a request.
  const registeredScopes = new Set(client.scopes);
  const unregisteredFamily = (scope: string) =>
    familyScopeOf(scope) !== undefined && !registeredScopes.has(scope);
  const unregistered = grantedScopes.filter(
    (scope) =>
      unregisteredFamily(scope) ||
      !catalogOpens(scope, client.clientId, catalog)
  );
  const delegable = grantedScopes.filter(
    (scope) => !unregistered.includes(scope)
  );
  if (delegable.length === 0 && unregistered.length > 0) {
    // Named for what was withheld: a reserved family scope, or only scopes
    // the catalog keeps from this client, as the refresh grant names them.
    const reason = unregistered.some(unregisteredFamily)
      ? 'reserved_scope_not_issued'
      : 'scope_not_allowed_for_client';
    await emitRequestFailed(ctx, 'invalid_scope', reason, user.id);
    throw new InvalidScopeError(
      `${unregistered.join(' ')} not issued to this agent`
    );
  }
  const issuedScopes = await issuableScopes(
    ctx,
    { userId: null, namesUser: true, scopes: delegable, aud },
    user.id
  );
  const scopeString =
    issuedScopes.length > 0 ? issuedScopes.join(' ') : undefined;

  // The subject token's Authority Tree goes on; a subject token in none, such as
  // an ordinary app's, starts a new one (ADR-014 §1, #1679).
  const treeId = env.AUTHORITY_TREE_ENABLED
    ? treeIdFor(subjectPayload.treeId)
    : undefined;

  // Clamp lifespan so the delegated token NEVER outlives the subject token's
  // authority (and so it cannot be re-exchanged to extend it indefinitely).
  // `exp` is in seconds; verifyOwnAccessToken already rejected an expired token,
  // so remaining is > 0 here, but we guard against the boundary defensively.
  // The configured ceiling is the environment-policy lifespan (ADR-008 §5,
  // #197): a `development` delegated token may match the longer dev TTL, but is
  // still clamped to the subject token's remaining lifetime (a HARD floor — the
  // delegated token can never outlive the authority it was derived from). In a
  // tree the ceiling is ADR-014 §6's, with the windows of its resources (#1703).
  const configuredLifespan = accessTokenLifespanFor(
    ctx.tokenLifetimes,
    policy,
    aud,
    treeId
  );
  const subjectRemaining =
    subjectPayload.exp !== undefined
      ? subjectPayload.exp - Math.floor(Date.now() / 1000)
      : configuredLifespan;
  const accessTokenExpiresIn = Math.max(
    0,
    Math.min(configuredLifespan, subjectRemaining)
  );
  if (accessTokenExpiresIn <= 0) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'subject_token_expired',
      user.id
    );
    throw new InvalidRequestError('subject_token has expired');
  }

  // BREAKING (#229): trust-ordered resolution; omitted when unverified. Only
  // under the delegated (narrowed) scope's `email` (ANT-2026-2O0T72HY): an
  // agent learns the address only when the user's grant included it.
  const emailClaims = await resolveEmailClaimsForScopes(
    fastify,
    user,
    issuedScopes
  );
  // The realm's token mappers (#703): the agent's, and those of each scope it
  // is delegated. Their claims only: the delegated token's audience is the
  // one the exchange narrowed to, and no mapper widens it.
  const mapped = await resolveMappedClaims(fastify, {
    realmId: ctx.realmId,
    userId: user.id,
    client,
    scopes: issuedScopes,
  });

  // RFC 9449 §5 (#480): the delegated token is bound to the agent's proof key,
  // which for a bound subject token is the subject's own key (checked above).
  // All but a bearer leaf of an agent type: the ledger keeps its key.
  const binding = (await isBearerLeaf(ctx, subjectPayload, effectiveAudience))
    ? { dpopThumbprint: undefined }
    : ctx;
  const accessToken = await issueAccessTokenWithSignature(
    fastify,
    requestRealm(request),
    {
      sub: user.id,
      ...emailClaims,
      clientId: client.clientId,
      ...clientNameClaim(client),
      scope: scopeString,
      aud,
      act,
      ...(treeId === undefined ? {} : { treeId }),
      ...(authorizationDetails === undefined ? {} : { authorizationDetails }),
      ...dpopConfirmation(binding),
      additionalClaims: mapped.accessToken,
      expiresInOverride: accessTokenExpiresIn,
      // The clamp above read the clock before the awaits since; the signer reads
      // it again, so the subject's own `exp` caps the delegated one there too.
      ...(subjectPayload.exp !== undefined
        ? { expiresNotAfter: subjectPayload.exp }
        : {}),
    },
    accessTokenSigning
  );

  // Per-agent action audit (ADR-007 §2, #186). The delegated token was minted
  // on behalf of `user` BY this agent: the event's subject is the user, and
  // its actor the agent, with the minted token's `act` chain as its
  // delegation chain (this agent first). Only public identifiers are
  // recorded; no subject/actor token, secret, or minted token.
  const scopeMode = highestAgentModeInScopes(issuedScopes);
  const recordIssued = (tx?: EventTransaction) =>
    emitUserEvent(
      request,
      TOKEN_ISSUED,
      {
        grantType: body.grant_type,
        scopes: issuedScopes,
        audience: effectiveAudience,
        expiresIn: accessTokenExpiresIn,
        issuedTokenType: TOKEN_TYPE_ACCESS_TOKEN,
        delegationDepth: depth,
        ...(scopeMode === null ? {} : { scopeMode }),
      },
      {
        ...(tx === undefined ? {} : { tx }),
        realmId: ctx.realmId,
        userId: user.id,
        clientId: client.clientId,
        actor: 'client',
        act,
      }
    );

  // In a tree, the token's row and its event commit together (#1686). Before
  // the check below, which has to come last: a token it then refuses has both,
  // and nobody holds it. In no tree, the event is all there is to write, and it
  // follows the check.
  if (treeId !== undefined) {
    const { clientId } = subjectPayload;
    await recordTreeExchange(
      fastify,
      {
        token: accessToken.token,
        realmId: ctx.realmId,
        userId: user.id,
        treeId,
        proofKey: ctx.dpopThumbprint,
        mint:
          subjectPayload.treeId !== undefined
            ? { kind: 'exchange', parentJti, spawnReceipt }
            : {
                kind: 'root',
                spawnReceipt,
                ...(parentJti === undefined || clientId === undefined
                  ? {}
                  : { origin: { jti: parentJti, clientId } }),
              },
      },
      recordIssued,
      (error, reason) => emitRequestFailed(ctx, error, reason, user.id),
      {
        // Asked again where a new tree starts, under the person's token lock: an end
        // of every agent session may have come since.
        admit:
          subjectPayload.treeId === undefined
            ? async (tx) => {
                if (
                  await agentSessionsEndedSince(
                    fastify,
                    {
                      realmId: ctx.realmId,
                      userId: user.id,
                      issuedAt: subjectIssuedAt,
                    },
                    tx
                  )
                )
                  throw new SpawnRefusedError(
                    'issued_before_agent_sessions_ended'
                  );
              }
            : undefined,
        // Last, so that a request refused before has spent nothing.
        spend:
          spawn === undefined
            ? undefined
            : () => spendSpawnAssertion(fastify, spawn),
      }
    );
  }

  // The delegated token is its subject token's grant's: a replay of the code or
  // the refresh token revokes it too. One that ran since GATE 3a has revoked
  // the subject token, so that is checked again before this one leaves.
  await recordDelegatedAccessToken(
    fastify,
    accessToken.token,
    subjectPayload.jti
  );
  if (await isJtiRevoked(fastify, subjectPayload.jti)) {
    await emitRequestFailed(
      ctx,
      'invalid_request',
      'subject_token_revoked',
      user.id
    );
    throw new InvalidRequestError('subject_token has been revoked');
  }
  if (treeId === undefined) await recordIssued();

  // Token issuance metrics (#126). Token-exchange mints an access token only.
  fastify.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'token-exchange',
  });

  // RFC 8693 §2.2.1: token-exchange responses MUST include `issued_token_type`.
  return {
    ...tokenMembers('access_token', accessToken),
    issued_token_type: TOKEN_TYPE_ACCESS_TOKEN,
    expires_in: accessTokenExpiresIn,
    token_type: tokenTypeFor(binding),
    ...(scopeString ? { scope: scopeString } : {}),
    // rfc9396@rfc9396 §7: what the exchange named, as the token has it.
    ...(authorizationDetails === undefined
      ? {}
      : { authorization_details: authorizationDetails }),
  };
}

/**
 * What a CI job is told when its workload token is refused (#526), whatever
 * the reason: the event and the log say which. A caller that learnt it would
 * learn which issuers and subjects the realm trusts, which service accounts
 * exist and are enabled, and whether a `jti` was seen.
 */
const WORKLOAD_TOKEN_REFUSED =
  'the subject_token is not accepted for a workload token exchange';

/**
 * Whether a token request is a CI workload exchange (#526, ADR-019 Decision 7):
 * an RFC 8693 token exchange of a JWT subject token
 * (`urn:ietf:params:oauth:token-type:jwt`) at the operator realm, where
 * service accounts live. The agent exchange refuses that subject token type,
 * and every other realm keeps refusing it there.
 */
function isWorkloadTokenExchange(
  body: { grant_type: string; subject_token_type?: unknown },
  realm: Pick<RealmRow, 'isOperator'>
): boolean {
  return (
    body.grant_type === TOKEN_EXCHANGE_GRANT_TYPE &&
    body.subject_token_type === TOKEN_TYPE_JWT &&
    realm.isOperator
  );
}

/**
 * Handle a CI workload token exchange (#526): a CI job's workload OIDC token
 * for a DPoP-bound admin token of the service account the operator realm's
 * policy `admin.workloadIssuers` maps it to. The job holds no stored
 * credential.
 *
 * - No client authenticates: the request carries no client secret, client
 *   assertion or `Authorization` header. A `client_id`, when sent, must be the
 *   service account's client's.
 * - A DPoP proof is required, checked before the workload token, so a request
 *   without one spends nothing.
 * - `resource` is the admin API's audience, alone; no `actor_token`;
 *   `requested_token_type`, when sent, is an access token.
 * - The workload token is validated by `validateWorkloadToken`: a listed
 *   issuer, its key, at most ten minutes since `iat`, the entry's audience
 *   and subject, and its `jti` burned. Every refusal is the same
 *   `invalid_request` (RFC 8693 §2.2.2); the event names the reason.
 * - The service account must be able to act now (`serviceAccountRefusal`):
 *   a disabled one, or one whose account or client is disabled, gets no token.
 * - The token is the service account's, as its `client_credentials` token
 *   is: `sub` its account, `client_id` its client's, the admin audience
 *   alone, `cnf.jkt` the proof's key, the realm's admin token lifetime, and
 *   the admin scopes its live grants allow of the ones asked for. No refresh
 *   token. A service account never approves, so a security operation filed
 *   with it waits for a human admin (API-09).
 */
async function handleWorkloadTokenExchange(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: Pick<FastifyReply, 'header'>,
  realm: RealmRow,
  body: TokenExchangeTokenExchangeBody
): Promise<TokenExchangeResponse> {
  /** Record the refusal, before a client is known or with the service account's. */
  const refuse = async (
    error: string,
    reason: string,
    who: { userId?: string; clientId?: string } = {}
  ): Promise<void> => {
    await emitUserEvent(
      request,
      TOKEN_REQUEST_FAILED,
      { grantType: body.grant_type, error, reason },
      { realmId: realm.id, userId: who.userId ?? null, ...who, actor: 'client' }
    );
  };

  if (
    body.client_secret !== undefined ||
    body.client_assertion !== undefined ||
    body.client_assertion_type !== undefined ||
    request.headers.authorization !== undefined
  ) {
    await refuse('invalid_request', 'workload_client_authentication');
    throw new InvalidRequestError(
      'a workload token exchange takes no client authentication: the subject_token is the credential'
    );
  }

  // RFC 9449 §5: the admin token is bound to the proof's key (#520). Checked
  // first, so a request without a proof neither spends its workload token nor
  // costs a key lookup.
  if (!fastify.dpop) {
    await refuse('invalid_request', 'workload_dpop_disabled');
    throw new InvalidRequestError(
      'a workload token exchange needs DPoP, which is off'
    );
  }
  let dpopThumbprint: string | undefined;
  try {
    dpopThumbprint = await verifyTokenRequestProof(fastify, request, reply, {
      dpopBoundAccessTokens: true,
    });
  } catch (err) {
    if (!(err instanceof DpopProofError)) throw err;
    fastify.log[err.reason === 'replay-store-unavailable' ? 'error' : 'warn'](
      { reqId: request.id, grantType: body.grant_type, reason: err.reason },
      'token endpoint: DPoP proof refused'
    );
    await refuse(err.error, dpopEventReason(err.reason));
    throw dpopRefusalError(err);
  }
  if (dpopThumbprint === undefined) {
    // Unreachable while DPoP is on: a proof is required above.
    await refuse('invalid_dpop_proof', 'dpop_missing_proof');
    throw new InvalidDpopProofError();
  }

  const resource = body.resource ?? [];
  const audience = body.audience ?? [];
  if (
    resource.length !== 1 ||
    resource[0] !== API_FAMILY_AUDIENCES.admin ||
    audience.some((value) => value !== API_FAMILY_AUDIENCES.admin)
  ) {
    await refuse('invalid_target', 'workload_resource_not_admin');
    throw new InvalidTargetError(
      `a workload token exchange issues a token for the admin API alone: send resource=${API_FAMILY_AUDIENCES.admin}`
    );
  }
  if (body.actor_token !== undefined || body.actor_token_type !== undefined) {
    await refuse('invalid_request', 'workload_actor_token');
    throw new InvalidRequestError(
      'a workload token exchange takes no actor_token'
    );
  }
  if (
    body.requested_token_type !== undefined &&
    body.requested_token_type !== TOKEN_TYPE_ACCESS_TOKEN
  ) {
    await refuse('invalid_request', 'workload_requested_token_type');
    throw new InvalidRequestError(
      `a workload token exchange issues an access token (${TOKEN_TYPE_ACCESS_TOKEN})`
    );
  }

  // The trusted issuers, from the operator realm's row (#514): a change to
  // them is a security operation of the realm's admins.
  const entries =
    fastify.policyStore.ofRealm(realm).policies.admin.workloadIssuers;
  let workload;
  try {
    workload = await validateWorkloadToken(fastify, {
      token: body.subject_token,
      entries,
      realm: realm.name,
      dpopThumbprint,
    });
  } catch (err) {
    if (!(err instanceof WorkloadTokenError)) throw err;
    fastify.log[err.reason === 'replay_store_unavailable' ? 'error' : 'warn'](
      { reqId: request.id, reason: err.reason },
      'token endpoint: workload token refused'
    );
    await refuse('invalid_request', `workload_${err.reason}`);
    throw new InvalidRequestError(WORKLOAD_TOKEN_REFUSED);
  }

  // The service account the entry names, and its client, as the
  // `client_credentials` grant reads them (`serviceAccountSubject`).
  const serviceAccount = await fastify.repositories.serviceAccounts.findByName(
    realm.id,
    workload.serviceAccount
  );
  const client =
    serviceAccount === undefined
      ? undefined
      : await fastify.repositories.oauthClients.findById(
          realm.id,
          serviceAccount.clientId
        );
  const refused =
    serviceAccount === undefined
      ? 'unknown'
      : serviceAccountRefusal(realm, serviceAccount, client ?? undefined);
  const user =
    refused === null && serviceAccount !== undefined
      ? await fastify.repositories.users.findById(
          realm.id,
          serviceAccount.userId
        )
      : undefined;
  // The token's `iat` is in whole seconds: the account must be usable from
  // that second on, or the admin API would refuse the token it got (#748).
  const issuedAtMs = Math.floor(Date.now() / 1000) * 1000;
  const reason =
    refused ??
    (user === undefined || accountCredentialRefusal(user, issuedAtMs) !== null
      ? 'account_inactive'
      : user.isServiceAccount !== true
        ? 'account_not_marked'
        : null);
  if (
    reason !== null ||
    serviceAccount === undefined ||
    client === undefined ||
    client === null
  ) {
    fastify.log.warn(
      { reqId: request.id, serviceAccount: workload.serviceAccount, reason },
      'token endpoint: workload token maps to a service account that may not act'
    );
    await refuse(
      'invalid_request',
      `workload_service_account_${reason ?? 'unknown'}`,
      {
        ...(serviceAccount === undefined
          ? {}
          : { userId: serviceAccount.userId }),
        ...(client === undefined || client === null
          ? {}
          : { clientId: client.clientId }),
      }
    );
    throw new InvalidRequestError(WORKLOAD_TOKEN_REFUSED);
  }
  const userId = serviceAccount.userId;

  if (body.client_id !== undefined && body.client_id !== client.clientId) {
    await refuse('invalid_request', 'workload_client_mismatch', {
      userId,
      clientId: client.clientId,
    });
    throw new InvalidRequestError(WORKLOAD_TOKEN_REFUSED);
  }

  // From here the request is the service account's client's, as if it had
  // authenticated: the helpers every grant shares decide the rest.
  const ctx: HandlerContext<TokenExchangeTokenExchangeBody> = {
    fastify,
    request,
    client,
    body,
    policy: resolveEnvironmentPolicy(client, realm),
    realmId: realm.id,
    ssoMaxLifespan: realm.ssoMaxLifespan,
    tokenLifetimes: withClientTokenLifetimes(
      tokenLifetimesOf(fastify, realm),
      client
    ),
    dpopThumbprint,
  };

  // The client's list under the realm's scope catalog (#702).
  const ceiling = withCatalogCeiling(
    client,
    await scopeCatalogOf(fastify, realm.id)
  );
  let grantedScopes: string[];
  try {
    grantedScopes = validateScopes(
      body.scope,
      ceiling.scopes,
      toAgentScopeContext(client)
    );
  } catch (err) {
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_not_allowed_for_client',
      userId
    );
    throw err;
  }
  if (grantedScopes.length === 0) {
    await emitRequestFailed(ctx, 'invalid_scope', 'scope_required', userId);
    throw new InvalidScopeError(
      'a workload token exchange requires at least one scope'
    );
  }

  const aud = API_FAMILY_AUDIENCES.admin;
  await assertReservedAudiencesListed(ctx, aud, userId);
  // The admin API's audience is a QAuth API audience: the realm's own
  // algorithm, whatever a resource asks for (#1177), with no read.
  const accessTokenSigning = await accessTokenSigningFor(ctx, aud, userId);
  const issuedScopes = await issuableScopes(ctx, {
    userId,
    scopes: grantedScopes,
    aud,
    namesUser: false,
    // A service account's exchange (#526): it has no passkey (#522, #623).
    authentication: 'service_account',
  });
  const scopeString = issuedScopes.join(' ');
  // The realm's admin token lifetime (API-08), at most 900 seconds.
  const accessTokenExpiresIn = accessTokenLifespanFor(
    ctx.tokenLifetimes,
    ctx.policy,
    aud
  );
  const accessToken = await issueAccessTokenWithSignature(
    fastify,
    realm,
    {
      sub: userId,
      clientId: client.clientId,
      ...clientNameClaim(client),
      scope: scopeString,
      aud,
      ...dpopConfirmation(ctx),
      expiresInOverride: accessTokenExpiresIn,
    },
    accessTokenSigning
  );

  // Which workload the token went to, for the operator: the event records
  // the service account (its account and client), the log the issuer and
  // subject that matched.
  fastify.log.info(
    {
      reqId: request.id,
      serviceAccount: workload.serviceAccount,
      workloadIssuer: workload.issuer,
      workloadSubject: workload.subject,
    },
    'token endpoint: workload token exchanged'
  );
  await emitUserEvent(
    request,
    TOKEN_ISSUED,
    {
      grantType: body.grant_type,
      scopes: issuedScopes,
      audience: [aud],
      resources: resource,
      expiresIn: accessTokenExpiresIn,
      issuedTokenType: TOKEN_TYPE_ACCESS_TOKEN,
    },
    { realmId: realm.id, userId, clientId: client.clientId, actor: 'client' }
  );
  fastify.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'token-exchange',
  });

  return {
    ...tokenMembers('access_token', accessToken),
    issued_token_type: TOKEN_TYPE_ACCESS_TOKEN,
    expires_in: accessTokenExpiresIn,
    token_type: tokenTypeFor(ctx),
    ...(scopeString ? { scope: scopeString } : {}),
  };
}

/**
 * The operator-configured set of targets a client may name in an ID-JAG request.
 *
 * This is `oauth_clients.id_jag_targets` (#434), and deliberately NOT
 * `oauth_clients.audience`. `audience` bounds the tokens QAuth itself issues
 * (`handleClientCredentials`); sharing it meant that listing a foreign
 * authorization server for ID-JAG also let the client obtain QAuth access tokens
 * naming it. With a column of its own, each list grants exactly one thing: a
 * value only in `audience` reaches no ID-JAG target, and a value only here
 * reaches no `client_credentials` audience. Only the seed manifest writes it.
 *
 * `client_credentials` falls back to `[client.clientId]` when its column is
 * empty, because a token audience-restricted to the client itself is a
 * meaningful (if narrow) default. THAT FALLBACK IS DELIBERATELY ABSENT HERE:
 * both ID-JAG paths name a FOREIGN party — a third-party authorization server,
 * or an MCP server this deployment protects — and "the client's own id" is never
 * a correct answer for either. An unconfigured client therefore reaches no
 * target at all, which is the ADR-011 default-off posture expressed per client.
 *
 * The stored shape is re-checked here, beside the DB CHECK: anything but an
 * array of non-empty strings denies, so a malformed value can never turn the
 * membership test into a substring match.
 */
function idJagTargetAllowlist(client: OAuthClientLike): string[] {
  const targets = client.idJagTargets;
  return Array.isArray(targets) &&
    targets.every((target) => typeof target === 'string' && target.length > 0)
    ? targets
    : [];
}

/**
 * GATE 4d of a token exchange, its scope half (ADR-014 §4(d), ADR-011 §3): the
 * registration ceiling. The subject token says what the USER granted to the
 * app that holds it (GATE 4a); the registration says what the OPERATOR lets
 * THIS agent hold. What the exchange issues must satisfy both.
 *
 * A scope outside the ceiling refuses the request (`invalid_scope`, recorded as
 * `scope_not_allowed_for_client`) and is never trimmed: the agent sends `scope`
 * when it wants less than the subject token holds. An agent registered with no
 * scopes gets no scope of its own list, and may still exchange for a token
 * without one. The refusal is final: no approval lifts it (ADR-014 §14, step 1).
 *
 * The ceiling is the one the refresh grant applies (`scopeCeilingAt`): the
 * client's own list, narrowed by the realm's scope catalog (#702), where a
 * scope that a registered resource defines counts by the rule of that resource
 * at `resources` (#1087). Without `resources` and `registered`, as for an
 * ID-JAG, whose target is a foreign server, the client's list decides alone.
 */
async function enforceRegisteredScopes(args: {
  client: OAuthClientLike;
  /** The scopes to be issued, as GATE 4a narrowed them. */
  scopes: readonly string[];
  /** The realm's scope catalog. */
  catalog: Parameters<typeof withCatalogCeiling>[1];
  /** The registered resources the issued token is for, each one in force. */
  resources?: readonly string[];
  /** The realm's registered resources that decide the request. */
  registered?: RegisteredResources;
  /** Record a refusal (`token.request_failed`), with its OAuth `error` and its reason. */
  emitFailure: (error: string, reason: string) => Promise<void>;
}): Promise<void> {
  const { client, scopes, catalog, resources = [], registered = [] } = args;
  try {
    validateScopes(
      scopes.join(' '),
      scopeCeilingAt(
        withCatalogCeiling(client, catalog),
        resources,
        registered
      ),
      toAgentScopeContext(client)
    );
  } catch (err) {
    await args.emitFailure(oauthErrorCode(err), 'scope_not_allowed_for_client');
    throw err;
  }
}

/**
 * MINT an Identity Assertion Authorization Grant through RFC 8693 token
 * exchange (ADR-011, MCP EMA §4). QAuth acts as the enterprise IdP; the
 * assertion is redeemed at a THIRD-PARTY resource authorization server.
 *
 * Reached only from {@link handleTokenExchange}, after every control that
 * governs a delegated access token has already passed. What remains is the
 * scope ceiling and the target model:
 *
 *  - GATE 4d — every scope the assertion would carry (the subject token's
 *    scope, or the narrower `scope` the request named) must be in the client's
 *    registered `scopes` ({@link enforceRegisteredScopes}). It runs whatever
 *    `AUTHORITY_TREE_ENABLED` says (ADR-011 §3, amended 2026-10-19): the
 *    assertion leaves QAuth's trust domain and cannot be revoked.
 *
 *  - `audience` (EMA §4, MUST) — the issuer identifier of the resource
 *    authorization server, and becomes the assertion's `aud`. Exactly one value:
 *    an assertion naming two authorization servers is redeemable at either of
 *    them, so a multi-valued `audience` is refused rather than silently
 *    truncated to the first entry.
 *  - `resource` (EMA §4, OPTIONAL in the draft) — the MCP server's resource
 *    identifier, and becomes the assertion's `resource`. REQUIRED here: EMA §5.1
 *    obliges the redeeming AS to audience-restrict its access token to this
 *    value, so an assertion without one authorizes an unbounded token. Being
 *    stricter than the draft can only refuse requests, never widen a grant.
 *  - both MUST appear in {@link idJagTargetAllowlist}. This is the
 *    "administrator-defined policy" EMA §4.1 requires the IdP to evaluate, in
 *    the form QAuth already has: operator-set server state, never client input.
 */
async function mintIdJagForExchange(args: {
  fastify: FastifyInstance;
  request: FastifyRequest;
  client: OAuthClientLike;
  body: TokenExchangeTokenExchangeBody;
  user: { id: string };
  grantedScopes: string[];
  /** The subject token: the assertion never outlives its `exp`. */
  subject: {
    readonly exp?: number;
    readonly jti?: string;
    readonly treeId?: string;
  };
  /** The actors the assertion is derived through, this client the newest. */
  act: ActClaim;
  /** The thumbprint of the request's DPoP proof key, when it proved one. */
  proofKey: string | undefined;
  /** The realm the client authenticated in, for the `token.issued` event. */
  realmId: string;
  /** Record a refusal (`token.request_failed`), with its OAuth `error` and its reason. */
  emitFailure: (error: string, reason: string) => Promise<void>;
}): Promise<IdJagTokenResponse> {
  const {
    fastify,
    request,
    client,
    body,
    user,
    grantedScopes,
    subject,
    act,
    realmId,
    emitFailure,
  } = args;

  // GATE 4d. The assertion is QAuth's word to a foreign authorization server
  // that its policy was evaluated, so its scope must be one the agent is
  // registered for, beside the subject token's (GATE 4a). It comes before the
  // target checks: no resource of this realm is the target.
  await enforceRegisteredScopes({
    client,
    scopes: grantedScopes,
    catalog: await scopeCatalogOf(fastify, realmId),
    emitFailure,
  });

  const allowedTargets = idJagTargetAllowlist(client);

  const requestedAudience = body.audience ?? [];
  const [targetAuthorizationServer] = requestedAudience;
  if (
    targetAuthorizationServer === undefined ||
    requestedAudience.length !== 1
  ) {
    await emitFailure('invalid_request', 'id_jag_requires_one_audience');
    throw new InvalidRequestError(
      'audience is required and must name exactly one authorization server when requesting an ID-JAG'
    );
  }

  const requestedResource = body.resource ?? [];
  const [targetResource] = requestedResource;
  if (targetResource === undefined || requestedResource.length !== 1) {
    await emitFailure('invalid_request', 'id_jag_requires_one_resource');
    throw new InvalidRequestError(
      'resource is required and must name exactly one MCP server when requesting an ID-JAG'
    );
  }

  // ADR-011 gate 5, mirrored on the mint side: never mint an assertion for THIS
  // server, even if an operator listed its issuer among the client's targets.
  // The consume side refuses a self-issued assertion too; refusing here keeps the
  // pair from ever forming a loop, and keeps a misconfigured allowlist from
  // handing a client a way around the delegation path's audience narrowing.
  if (
    resolveIssuerIdentifier(targetAuthorizationServer) ===
    realmIssuer(requestRealm(request))
  ) {
    await emitFailure('invalid_target', 'id_jag_audience_is_self');
    throw new InvalidTargetError(
      'an ID-JAG cannot be minted for this authorization server'
    );
  }

  const outsidePolicy = [targetAuthorizationServer, targetResource].filter(
    (target) => !allowedTargets.includes(target)
  );
  if (outsidePolicy.length > 0) {
    await emitFailure('invalid_target', 'id_jag_target_not_allowed');
    throw new InvalidTargetError(
      'requested audience/resource is outside the client policy'
    );
  }

  // Delegation depth stays bounded on this path too. The assertion carries no
  // `act` claim (it is not part of the ID-JAG claim set, and a foreign AS would
  // either ignore or reject it), but the CHAIN still exists — the subject token
  // may already be a delegated token — and an unbounded re-exchange loop must
  // not become reachable just because the issued artefact happens to be smaller.
  const depth = actDepth(act);
  if (depth > MAX_DELEGATION_DEPTH) {
    await emitFailure('invalid_request', 'delegation_too_deep');
    throw new InvalidRequestError('delegation chain exceeds the maximum depth');
  }

  // The assertion must not outlive the subject token it was derived from, as
  // the delegation branch clamps its token: it cannot be withdrawn once it has
  // crossed into the target's trust domain, so revoking the grant behind the
  // subject token ends it no later than that token would have ended.
  const subjectRemaining =
    subject.exp !== undefined
      ? subject.exp - Math.floor(Date.now() / 1000)
      : undefined;
  if (subjectRemaining !== undefined && subjectRemaining <= 0) {
    await emitFailure('invalid_request', 'subject_token_expired');
    throw new InvalidRequestError('subject_token has expired');
  }

  // QAuth's own `qauth:` scopes, the admin API's among them, never go to
  // another authorization server, and the admin API's audience is never the
  // target of an assertion (#510): decided as for no account.
  const issuance = await adminIssuance(fastify, {
    client,
    realmId,
    userId: null,
    scopes: grantedScopes,
    aud: targetAuthorizationServer,
    // An assertion is never bound to a DPoP key; for no account, nothing
    // reaches the proof rule anyway.
    dpopBound: false,
  });
  if (issuance.audienceRefused) {
    await emitFailure('invalid_target', 'admin_audience_without_grant');
    throw new InvalidTargetError(
      'the admin API audience is issued only to an account that holds an admin grant'
    );
  }
  if (issuance.scopes.length === 0 && issuance.withheld.length > 0) {
    // Named for what was withheld, as `issuableScopes` names it (#933).
    const reason = issuance.withheld.some((scope) => isAdminScope(scope))
      ? 'admin_scope_without_grant'
      : 'reserved_scope_not_issued';
    await emitFailure('invalid_scope', reason);
    throw new InvalidScopeError(
      `${issuance.withheld.join(' ')} not issued in an assertion`
    );
  }
  const issuedScopes = issuance.scopes;
  const scopeString =
    issuedScopes.length > 0 ? issuedScopes.join(' ') : undefined;

  const minted = await mintIdJag(fastify, requestRealm(request), {
    subject: user.id,
    audience: targetAuthorizationServer,
    resource: targetResource,
    clientId: client.clientId,
    ...(scopeString !== undefined ? { scope: scopeString } : {}),
    ...(subjectRemaining !== undefined
      ? { maxLifetimeSeconds: subjectRemaining }
      : {}),
  });

  // The actor is this agent with the delegation chain the assertion was
  // derived through, though the assertion itself carries no `act` claim.
  const scopeMode = highestAgentModeInScopes(issuedScopes);
  const recordIssued = (tx?: EventTransaction) =>
    emitUserEvent(
      request,
      TOKEN_ISSUED,
      {
        grantType: body.grant_type,
        scopes: issuedScopes,
        audience: [targetAuthorizationServer],
        resources: [targetResource],
        expiresIn: minted.expiresIn,
        issuedTokenType: TOKEN_TYPE_ID_JAG,
        delegationDepth: depth,
        // Public identifiers only — the assertion itself is never recorded, only
        // the `jti` that identifies it.
        idJagId: minted.jti,
        ...(scopeMode === null ? {} : { scopeMode }),
      },
      {
        ...(tx === undefined ? {} : { tx }),
        realmId,
        userId: user.id,
        clientId: client.clientId,
        actor: 'client',
        act,
      }
    );
  // An assertion carries no `tree_id`, and the ledger knows which token of a
  // tree it was made from (ADR-014 "Explicitly out of scope", #1686). One made
  // from a token in no tree has no row.
  if (subject.treeId === undefined) await recordIssued();
  else {
    await recordTreeExchange(
      fastify,
      {
        token: minted.assertion,
        realmId,
        userId: user.id,
        treeId: subject.treeId,
        proofKey: args.proofKey,
        mint: { kind: 'id-jag', parentJti: subject.jti },
      },
      recordIssued,
      emitFailure
    );
    // It may have waited for the tree's locks since GATE 3a, and an assertion
    // cannot be withdrawn: checked again, as for a delegated token.
    if (await isJtiRevoked(fastify, subject.jti)) {
      await emitFailure('invalid_request', 'subject_token_revoked');
      throw new InvalidRequestError('subject_token has been revoked');
    }
  }

  fastify.metrics.tokensIssued.inc({
    type: 'id_jag',
    grant_type: 'token-exchange',
  });

  // RFC 8693 §2.2.1 / EMA §4.2: `token_type` MUST be `N_A` because the issued
  // artefact is not usable as a bearer access token, and `issued_token_type`
  // names what it actually is. No refresh token — an ID-JAG is a single-use
  // hand-off credential, and a refreshable one would let a client keep
  // redeeming access at the target long after the enterprise policy that
  // authorised this exchange stopped applying.
  return {
    // The assertion, and its detached signature when it is hybrid (ADR-022
    // §3 and §5, #1235), under the member every token exchange answers with.
    ...tokenMembers('access_token', {
      token: minted.assertion,
      ...(minted.pqcSignature === undefined
        ? {}
        : { pqcSignature: minted.pqcSignature }),
    }),
    issued_token_type: TOKEN_TYPE_ID_JAG,
    token_type: 'N_A' as const,
    expires_in: minted.expiresIn,
    ...(scopeString ? { scope: scopeString } : {}),
  };
}

/**
 * Handle the RFC 7523 §2.1 JWT authorization grant — QAuth's CONSUME side of
 * ID-JAG (ADR-011, MCP EMA §5). Here QAuth is the MCP server's Resource
 * Authorization Server: a client presents an assertion minted by a trusted
 * ENTERPRISE IdP and receives an access token for the MCP server that assertion
 * names.
 *
 * Security invariants, all default-deny:
 *
 *  - GATE 0 — `ID_JAG_ENABLED`. Already enforced at dispatch (before client
 *    authentication); re-asserted here so the handler is safe in isolation.
 *  - GATE 1 — the client must be REGISTERED for the jwt-bearer grant
 *    (`unauthorized_client`, RFC 6749 §5.2). The client is already
 *    authenticated as a confidential client by the dispatch layer.
 *  - GATE 2 — the assertion must verify end to end: `typ`, an allowlisted
 *    issuer, a key resolved only from that issuer's own OIDC metadata, an
 *    asymmetric algorithm, `aud` equal to THIS server's issuer identifier, a
 *    bounded lifetime, and a single-use `jti`. See `helpers/id-jag.ts`; every
 *    refusal there lands on one uniform `invalid_grant` here.
 *  - GATE 3 — the assertion's `client_id` claim MUST equal the AUTHENTICATED
 *    client (draft §4.4.1). This is what stops a valid assertion intended for
 *    client A being redeemed by client B.
 *  - GATE 3a — an assertion bound to a DPoP key (`cnf.jkt`, draft §9.8.1.2) is
 *    redeemed only with the request's DPoP proof under exactly that key, and
 *    the access token is bound to it. Like GATE 3, enforced inside GATE 2
 *    before the `jti` is burned, and re-asserted here. For a client that
 *    authenticates with no secret this is the one proof that the caller holds
 *    the key the IdP saw.
 *  - GATE 4 — the assertion's `resource` MUST be inside the operator's
 *    per-client ID-JAG target list (`id_jag_targets`). A trusted IdP is trusted
 *    to say WHICH USER authorized WHICH CLIENT; it is not thereby trusted to
 *    enrol this deployment's clients into resources an operator never granted
 *    them.
 *  - GATE 5 — the granted scope is the assertion's scope, optionally narrowed by
 *    the request, and then still subject to the client's own allowlist and the
 *    agent scope-mode cap. Both ceilings apply; neither can raise the other.
 *  - GATE 6 — the subject must already be LINKED to a QAuth user. There is no
 *    just-in-time provisioning (see below).
 *
 * The issued token is audience-restricted to the assertion's `resource` — the
 * central MUST of EMA §5.1 — and NO refresh token is issued: the enterprise
 * re-evaluates policy every time it mints an assertion, and a refresh token
 * would let the client keep renewing access without that evaluation ever
 * happening again.
 */
async function handleJwtBearer(
  ctx: HandlerContext<TokenExchangeJwtBearerBody>
): Promise<TokenExchangeResponse> {
  const { fastify, request, client, body, policy, realmId } = ctx;

  // GATE 0 — defence in depth. The dispatch rejected this before client
  // authentication; a future caller reaching the handler directly must not be
  // able to skip the flag.
  if (!env.ID_JAG_ENABLED) {
    await emitRequestFailed(ctx, 'unsupported_grant_type', 'id_jag_disabled');
    throw new UnsupportedGrantTypeError();
  }

  // GATE 1 — grant authorisation (RFC 6749 §5.2). The grant is not registrable
  // through DCR, so this reflects an operator's provisioning decision.
  if (!client.grantTypes.includes(JWT_BEARER_GRANT_TYPE)) {
    await emitRequestFailed(
      ctx,
      'unauthorized_client',
      'grant_type_not_allowed'
    );
    throw new UnauthorizedClientError();
  }

  // GATE 2 — the assertion itself, INCLUDING the `client_id` binding to this
  // authenticated client. The binding is passed in rather than checked after the
  // fact so it is evaluated BEFORE the single-use `jti` is burned: otherwise any
  // client holding another client's assertion could destroy it by presenting it
  // once and being refused a step later.
  let assertion: ValidatedIdJag;
  try {
    assertion = await validateIdJagAssertion(fastify, requestRealm(request), {
      assertion: body.assertion,
      expectedClientId: client.clientId,
      // The key of the proof verified at dispatch, or none (RFC 9449 §5).
      ...(ctx.dpopThumbprint === undefined
        ? {}
        : { dpopThumbprint: ctx.dpopThumbprint }),
      realm: requestRealm(request).name,
    });
  } catch (err) {
    // Every distinct refusal reason is recorded for the operator and collapsed
    // to ONE opaque `invalid_grant` on the wire. Telling a caller whether an
    // issuer is allowlisted, whether a `kid` exists, or whether a `jti` was
    // already burned turns this endpoint into an oracle for each of those.
    // The event carries the reason as a code; the validator's message, which
    // may name the unverified issuer, goes to the operator's log.
    const reason =
      err instanceof IdJagValidationError ? err.reason : 'unexpected';
    fastify.log.warn(
      {
        reqId: request.id,
        reason,
        detail: err instanceof Error ? err.message : 'unknown error',
      },
      'token endpoint: identity assertion refused'
    );
    await emitRequestFailed(ctx, 'invalid_grant', reason);
    // One refusal says why, as draft §9.8.1.2.2 shows it: a bound assertion
    // presented without a DPoP proof. It tells no one anything they do not
    // hold: the check runs only once the client authenticated and every
    // other check of the assertion, the `client_id` binding among them,
    // passed, and the binding is in the assertion's own payload. The
    // assertion is still unspent, so the client can send it again with one.
    throw new InvalidGrantError(
      reason === 'dpop_missing_proof'
        ? 'proof of possession is required for this assertion: send a DPoP proof'
        : 'the presented assertion is not acceptable'
    );
  }

  // GATE 3 — belt-and-braces re-assertion of the `client_id` binding GATE 2
  // already enforced. Kept because it is the invariant that stops an assertion
  // captured in transit (or one legitimately issued to a different client) being
  // redeemed by any client that happens to hold credentials at this AS, and a
  // future refactor of the helper must not be able to drop it silently.
  if (assertion.clientId !== client.clientId) {
    await emitRequestFailed(ctx, 'invalid_grant', 'client_mismatch');
    throw new InvalidGrantError('the presented assertion is not acceptable');
  }

  // GATE 3a — the same belt-and-braces for the `cnf.jkt` binding GATE 2
  // already enforced (draft §9.8.1.2). With it, the access token below is
  // bound to the proof's key, which is the assertion's (`dpopConfirmation`).
  if (
    assertion.cnfJkt !== undefined &&
    assertion.cnfJkt !== ctx.dpopThumbprint
  ) {
    await emitRequestFailed(ctx, 'invalid_grant', 'dpop_key_mismatch');
    throw new InvalidGrantError('the presented assertion is not acceptable');
  }

  // GATE 4 — the resource must be one an operator granted this client.
  const allowedTargets = idJagTargetAllowlist(client);
  if (!allowedTargets.includes(assertion.resource)) {
    await emitRequestFailed(ctx, 'invalid_target', 'id_jag_target_not_allowed');
    throw new InvalidTargetError(
      'the assertion resource is outside the client policy'
    );
  }

  // RFC 8707 §2.2: an explicit `resource` parameter may only AGREE with the
  // claim. The claim is authoritative — it is what the enterprise signed — so a
  // parameter naming anything else is a mismatch to reject, never a set to merge
  // with or a value that can broaden the audience.
  const requestedResource = body.resource ?? [];
  const mismatched = requestedResource.filter(
    (value) => value !== assertion.resource
  );
  if (mismatched.length > 0) {
    await emitRequestFailed(ctx, 'invalid_target', 'resource_mismatch');
    throw new InvalidTargetError('requested resource is outside the assertion');
  }

  // GATE 5 — scope. TWO independent ceilings, both of which must hold:
  //   1. the assertion's own `scope` claim — what the enterprise authorized;
  //   2. the client's registered `scopes` (plus the agent scope-mode cap) —
  //      what THIS deployment permits this client to hold at all.
  // The result is the intersection. A trusted IdP cannot grant a client a scope
  // the operator never configured, and the operator's allowlist cannot grant a
  // scope the enterprise did not authorize.
  const assertionScopes = [...assertion.scopes];
  let requestedScopes: string[];
  if (body.scope !== undefined && body.scope.trim().length > 0) {
    const requested = [
      ...new Set(body.scope.split(/\s+/).filter((s) => s.length > 0)),
    ];
    const extraneous = requested.filter((s) => !assertionScopes.includes(s));
    if (extraneous.length > 0) {
      await emitRequestFailed(ctx, 'invalid_scope', 'scope_exceeds_assertion');
      throw new InvalidScopeError(
        `${extraneous.join(' ')} not in assertion scope`
      );
    }
    requestedScopes = requested;
  } else {
    requestedScopes = assertionScopes;
  }

  // The client's list under the realm's scope catalog (#702).
  const ceiling = withCatalogCeiling(
    client,
    await scopeCatalogOf(fastify, ctx.realmId)
  );
  let grantedScopes: string[];
  try {
    grantedScopes = validateScopes(
      requestedScopes.join(' '),
      ceiling.scopes,
      toAgentScopeContext(client)
    );
  } catch (err) {
    await emitRequestFailed(
      ctx,
      oauthErrorCode(err),
      'scope_not_allowed_for_client'
    );
    throw err;
  }

  // GATE 6 — subject resolution. The assertion's `sub` is unique only WITHIN its
  // issuer (draft §6), so the lookup is keyed by BOTH: a `user_credentials` row
  // under provider type `oidc_<issuer>` with that `external_sub`.
  //
  // AN UNKNOWN SUBJECT IS REJECTED. Just-in-time provisioning is deliberately
  // NOT implemented: it would let any allowlisted IdP create QAuth identities by
  // asserting subjects that do not exist, turning a trust decision about
  // AUTHENTICATION into an account-creation primitive, and email-based linking
  // would additionally let a compromised IdP bind itself to an existing local
  // account. Linking an enterprise subject to a QAuth user stays an explicit,
  // out-of-band operator action.
  const credential =
    await fastify.repositories.userCredentials.findByRealmProviderSub(
      realmId,
      idJagCredentialProviderType(assertion.issuer),
      assertion.subject
    );
  if (!credential) {
    await emitRequestFailed(ctx, 'invalid_grant', 'subject_not_linked');
    throw new InvalidGrantError('the presented assertion is not acceptable');
  }

  // An assertion issued before the account was last disabled is refused as a
  // disabled account's is (#748), whatever the account's state now. Its `iat`
  // is the identity provider's clock, which validation lets run up to
  // `ID_JAG_CLOCK_SKEW_LEEWAY` ahead of ours: it counts as issued that much
  // earlier, so an assertion issued before the disablement by a clock ahead
  // within that leeway is refused too.
  const user = await fastify.repositories.users.findById(
    realmId,
    credential.userId
  );
  const accountRefusal = user
    ? accountCredentialRefusal(
        user,
        (assertion.issuedAt - env.ID_JAG_CLOCK_SKEW_LEEWAY) * 1000
      )
    : 'user_not_found';
  if (!user || accountRefusal !== null) {
    await emitRequestFailed(
      ctx,
      'invalid_grant',
      accountRefusal ?? 'user_not_found',
      user?.id ?? null
    );
    throw new InvalidGrantError('the presented assertion is not acceptable');
  }
  // So is one issued to this client before it was last suspended, also once
  // the suspension is lifted (#1111), on the same clock.
  const clientRefusal = clientCredentialRefusal(
    client,
    (assertion.issuedAt - env.ID_JAG_CLOCK_SKEW_LEEWAY) * 1000
  );
  if (clientRefusal !== null) {
    await emitRequestFailed(ctx, 'invalid_grant', clientRefusal, user.id);
    throw new InvalidGrantError('the presented assertion is not acceptable');
  }

  // Access-token lifespan under the environment policy (ADR-008 §5, #197). The
  // token is NOT clamped to the assertion's remaining lifetime: an assertion is
  // a GRANT, like an authorization code, and a grant's short single-use window
  // exists to bound REDEMPTION, not to bound what redemption produces. EMA §5.2
  // shows exactly this (a 300s assertion yielding an 86400s access token).
  //
  // EMA §5.1, the profile's central MUST: the issued access token is
  // audience-restricted to the MCP server the assertion's `resource` claim
  // identifies — never the client's configured default audience, and never the
  // whole allowlist. `resolveAudience` collapses the single value to a string
  // `aud`, so the token names exactly one resource server.
  const aud = resolveAudience(client, [assertion.resource]);
  const accessTokenExpiresIn = accessTokenLifespanFor(
    ctx.tokenLifetimes,
    policy,
    aud
  );
  // The assertion's `jti` is already spent (GATE 2): a refusal here burns it.
  await assertReservedAudiencesListed(ctx, aud, user.id);
  // The algorithm the assertion's resource asks for (#1177). This grant's
  // list of the resources a client may be issued a token for is its ID-JAG
  // targets, which the assertion's resource has passed already.
  const accessTokenSigning = await accessTokenSigningFor(
    ctx,
    aud,
    user.id,
    undefined,
    idJagTargetAllowlist(client)
  );
  // An admin token comes only from a sign-in at QAuth itself (ADR-019
  // Decision 7), never from another identity provider's assertion: no admin
  // scope and no admin audience here, whatever grants the user holds (#510).
  const issuedScopes = await issuableScopes(
    ctx,
    { userId: null, scopes: grantedScopes, aud },
    user.id
  );
  const scopeString =
    issuedScopes.length > 0 ? issuedScopes.join(' ') : undefined;

  // Only under the granted `email` scope (ANT-2026-2O0T72HY), like every other
  // grant: the assertion's scope, narrowed and capped by GATE 5, decides.
  const emailClaims = await resolveEmailClaimsForScopes(
    fastify,
    user,
    issuedScopes
  );
  // The realm's token mappers (#703): their claims only. EMA §5.1 restricts
  // the token to the assertion's one resource, so no mapper adds another.
  const mapped = await resolveMappedClaims(fastify, {
    realmId: ctx.realmId,
    userId: user.id,
    client,
    scopes: issuedScopes,
  });
  const accessToken = await issueAccessTokenWithSignature(
    fastify,
    requestRealm(request),
    {
      sub: user.id,
      ...emailClaims,
      clientId: client.clientId,
      ...clientNameClaim(client),
      scope: scopeString,
      aud,
      ...dpopConfirmation(ctx),
      additionalClaims: mapped.accessToken,
      expiresInOverride: accessTokenExpiresIn,
    },
    accessTokenSigning
  );

  const scopeMode = isAgentClient(client)
    ? highestAgentModeInScopes(issuedScopes)
    : null;
  await emitUserEvent(
    request,
    TOKEN_ISSUED,
    {
      grantType: body.grant_type,
      scopes: issuedScopes,
      audience: audToArray(aud),
      resources: [assertion.resource],
      expiresIn: accessTokenExpiresIn,
      // Public identifiers only. The assertion is never recorded; its `jti` is
      // what ties this issuance to the single-use record that consumed it.
      idJagId: assertion.jti,
      idJagIssuer: assertion.issuer,
      ...(scopeMode === null ? {} : { scopeMode }),
    },
    { realmId, userId: user.id, clientId: client.clientId, actor: 'client' }
  );

  fastify.metrics.tokensIssued.inc({
    type: 'access',
    grant_type: 'jwt-bearer',
  });

  // No refresh token, and no `issued_token_type`: EMA §5.2 is an ordinary
  // RFC 6749 §5.1 access-token response, not an RFC 8693 exchange response.
  return {
    ...tokenMembers('access_token', accessToken),
    expires_in: accessTokenExpiresIn,
    token_type: tokenTypeFor(ctx),
    ...(scopeString ? { scope: scopeString } : {}),
  };
}
