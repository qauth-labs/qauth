import { normalizeIP } from '@fastify/rate-limit';
import { DpopProofError } from '@qauth-labs/fastify-plugin-dpop';
import {
  INTERACTION_TYPES_SUPPORTED_MAX_BYTES,
  readInteractionTypesSupported,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  InvalidDpopProofError,
  InvalidRequestError,
  TemporarilyUnavailableError,
  UnauthorizedClientError,
} from '@qauth-labs/shared-errors';
import type { FirstPartyFlow } from '@qauth-labs/shared-validation';
import type {
  FastifyError,
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import type { JWTPayload } from 'jose';
import { z } from 'zod';

import { env } from '../../../config/env';
import {
  MIN_RESPONSE_TIME_MS,
  OAUTH_OPAQUE_PARAM_MAX_LENGTH,
  OAUTH_SCOPE_PARAM_MAX_LENGTH,
  OAUTH_URI_PARAM_MAX_LENGTH,
} from '../../constants';
import {
  AUTH_SESSION_HANDLE_PATTERN,
  type AuthSessionState,
  markAuthSessionRound,
  takeAuthSession,
} from '../../helpers/auth-session';
import { frozenParametersIn } from '../../helpers/authorization-challenge-request';
import {
  type ChallengeClient,
  CONTINUED_STEP,
  createChallengeRounds,
  INITIAL_STEP,
  PASSWORD_RESET_STEP,
  requestedFlow,
  STORE_RETRY_SECONDS,
} from '../../helpers/authorization-challenge-round';
import { isCimdClientId } from '../../helpers/cimd';
import { readAssertionSubject } from '../../helpers/client-assertion';
import {
  type OAuthClientLike,
  withoutClientAuthenticationReason,
} from '../../helpers/client-auth';
import { authenticateClientRequest } from '../../helpers/client-authentication';
import { isCimdClient } from '../../helpers/client-kind';
import { resolveIssuerIdentifier } from '../../helpers/discovery';
import { dpopRefusalError, verifyTokenRequestProof } from '../../helpers/dpop';
import {
  type EndUserIpRefusal,
  readEndUserIp,
} from '../../helpers/end-user-ip';
import { resolveEnvironmentPolicy } from '../../helpers/environment-policy';
import {
  type FirstPartyGateRefusal,
  firstPartyGateRefusal,
} from '../../helpers/first-party-gate';
import { withFirstPartyBackendPeerCap } from '../../helpers/first-party-peer-rate-limit';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../../helpers/realm-rate-limit';
import { realmIssuer } from '../../helpers/realm-url';
import { type RealmRow, requestRealm } from '../../helpers/request-realm';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import { emitUserEvent, failureData } from '../../helpers/user-events';
import { exactUrl } from '../../schemas/common';
import {
  clientAuthenticationFields,
  codeChallengeParamSchema,
  loginHintParamSchema,
} from '../../schemas/oauth';

export { requestedFlow } from '../../helpers/authorization-challenge-round';
export { firstPartyGateRefusal } from '../../helpers/first-party-gate';

/**
 * POST /oauth/authorize-challenge
 * The authorization challenge endpoint of OAuth 2.0 for First-Party
 * Applications (FiPA -04 §4.1), EXPERIMENTAL (ADR-017, #646).
 *
 * Registered only while `FIRST_PARTY_LOGIN_ENABLED` is on; off, the route
 * does not exist (404) and discovery says nothing of it. The end-to-end suite
 * of ADR-017's first phase (`first-party-login.integration.test.ts`, #666)
 * proves its exit criteria; the boot refused the switch until it did.
 *
 * The backend of a native app calls it server to server for each of its
 * users, never a browser. Every request, in this order:
 *
 * 1. Refused with 400 `invalid_request`, and audited, when it carries
 *    `Origin` or `Sec-Fetch-Site` (a browser sent it, ADR-017 Decision 1), an
 *    `OAuth-Client-Attestation` header (the endpoint cannot bind it yet,
 *    Decision 3), a `DPoP` header while `DPOP_ENABLED` is off (nothing could
 *    be bound to its key) or a body that is not
 *    `application/x-www-form-urlencoded` (FiPA §5.1): all three before the
 *    body is read. Then a repeated parameter, the same way. The body is at
 *    most 16 KiB (413 beyond) and `client_assertion` at most 8192 characters;
 *    a body over the limit, one the form parser cannot read and one the
 *    schema refuses are answered by the error handler, and audited too.
 * 2. A CIMD client, a Client ID Metadata Document URL no stored client holds,
 *    is never first party: refused with 400 `unauthorized_client`, audited,
 *    before it authenticates, so its document is never fetched.
 * 3. Client authentication on every round, as at `/oauth/token`, of a stored
 *    client only, with three stricter rules for an assertion (Decision 2):
 *    `aud` is the issuer as its sole value (as everywhere), `iat` is
 *    required, and `exp - iat` is at most 60 seconds. A failure is 401
 *    `invalid_client`, audited.
 * 4. The first-party gate (Decision 2): the client is usable, flagged
 *    `native_backend` by an operator, granted `authorization_code`, and the
 *    flow the request starts is in its `flows`. A public, secret, dynamic,
 *    agent or `web_redirect` client fails here, with 400
 *    `unauthorized_client`, audited.
 * 5. The end-user address the backend asserts in its client assertion,
 *    `qauth_end_user_ip` (Decision 7): required, canonicalised, and outside
 *    `development` refused when no end user connects from it across the
 *    internet. A failure is 400 `invalid_request`, audited.
 * 6. A later round, one that presents an `auth_session`, may carry no
 *    authorization-request parameter: they are frozen at round 0
 *    (Decision 3). One that does is refused with 400 `invalid_request`,
 *    audited, before its handle is taken, so the transaction stays live.
 *    Then, while `DPOP_ENABLED` is on, the round's DPoP proof (FiPA §9.5.1,
 *    #716): required of a client whose tokens are DPoP-bound, the default of
 *    `native_backend`, and checked whenever one comes. It carries a nonce of
 *    the realm: one without, or with an old one, is 400 `use_dpop_nonce` with
 *    `DPoP-Nonce`, and every answer past a proof that passes carries the next
 *    nonce. Any other refused proof is 400 `invalid_dpop_proof`, and a
 *    failure of the proof store 503. All are audited, and leave the
 *    transaction live.
 * 7. The `auth_session` of a later round (Decision 6, #647): it is taken
 *    once, only by the client it is bound to (`helpers/auth-session.ts`). A handle QAuth does not hold, one bound
 *    to another client (whose transaction lives on), one used already (a
 *    replay while its transaction is live, which ends the transaction) and
 *    one whose transaction ended or spent its rounds are 400
 *    `invalid_session`, audited by reason. A round from another end-user
 *    address than the round before is audited, and goes on. A failure of
 *    the store is 503 `temporarily_unavailable`, audited (Decision 7, fail
 *    closed). A transaction whose round 0 proved a DPoP key is bound to it
 *    (FiPA §9.6.1): a round without a proof, or with one of another key, is
 *    400 `invalid_dpop_proof`, audited, and takes nothing. One started
 *    without a proof is bound to none, so a round that brings one is 400
 *    `invalid_session`: the client starts again with its proof.
 * 8. One round of the sign-in engine (#665,
 *    `helpers/authorization-challenge-round.ts`): round 0 reads and freezes
 *    the authorization request and the client's `interaction_types_supported`
 *    and may carry an eager answer; a later round answers a step the last
 *    403 offered. The answer is the code (200), bound to the DPoP key the
 *    round proved, the next step (403
 *    `insufficient_authorization` with a new `auth_session`), a browser (403
 *    `redirect_to_web`), a throttle (429 with `Retry-After`), a store outage
 *    (503), or a refusal with its own code (ADR-017 Decision 3's status
 *    table).
 *
 * Every answer carries `iss` and `Cache-Control: no-store`, sets no cookie
 * and sends no `error_description` (Decision 3); only a 403
 * `insufficient_authorization` and a 429 may carry an `auth_session`
 * (Decision 6). The route sends no CORS headers, and a preflight to it is
 * answered as an unknown route. A listed first-party backend
 * (`FIRST_PARTY_BACKEND_PEERS`) counts under its own per-minute cap here
 * instead of the route's.
 */

/** The largest body the endpoint reads (ADR-017 Decision 3, #646). */
export const AUTHORIZE_CHALLENGE_BODY_LIMIT = 16 * 1024;

/** The headers that mark a request a browser sent (ADR-017 Decision 1). */
const BROWSER_HEADERS = ['origin', 'sec-fetch-site'] as const;

/**
 * The headers of proofs the endpoint cannot bind yet, the attestation headers
 * until attested clients (ADR-017 phase F4), so no client believes its code is
 * bound when it is not (Decision 3). A `DPoP` header is one of them while
 * `DPOP_ENABLED` is off.
 */
const UNBINDABLE_HEADERS = [
  'oauth-client-attestation',
  'oauth-client-attestation-pop',
];

/** The only media type of a request body (FiPA §5.1). */
const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded';

/** The `Retry-After` of a round refused because the `auth_session` store failed. */
const SESSION_STORE_RETRY_SECONDS = STORE_RETRY_SECONDS;

/**
 * The answers that may carry an `auth_session` (ADR-017 Decision 6): the
 * next step or a rejected answer (403 `insufficient_authorization`), and a
 * throttled round whose transaction may go on (429). Every other answer,
 * the code's 200 above all (FiPA §5.2.1), is sent without one.
 */
function mayCarryAuthSession(statusCode: number, error: unknown): boolean {
  return (
    statusCode === 429 ||
    (statusCode === 403 && error === 'insufficient_authorization')
  );
}

/** The longest value of any other parameter: a step's answer field. */
const PARAMETER_MAX_LENGTH = AUTHORIZE_CHALLENGE_BODY_LIMIT;

/** OIDC Core §3.1.2.1 `max_age`, as a form carries it: a digit string, at most ten years. */
const MAX_AGE_PATTERN = /^\d{1,9}$/;

/**
 * The request body. Client authentication as at the token endpoint, bounded
 * as there (`client_assertion` at most 8192 characters). The authorization
 * request's parameters (round 0 only, ADR-017 Decision 3), each bounded as at
 * `/oauth/authorize` and kept as sent: the round checks them, after its
 * limits. `qauth_interaction_type` and the step's answer fields (any other
 * parameter, as a string) answer a step.
 */
export const authorizeChallengeBodySchema = z
  .object({
    ...clientAuthenticationFields,
    response_type: z.string().max(64).optional().meta({
      description:
        'Round 0: `code`; any other value is answered `unsupported_response_type`.',
    }),
    code_challenge: codeChallengeParamSchema.optional().meta({
      description:
        'Round 0: RFC 7636 §4.2, with `code_challenge_method=S256`. Required unless an operator set `pkce_required: false` for the client.',
    }),
    code_challenge_method: z.string().max(16).optional().meta({
      description: 'Round 0: `S256`, beside `code_challenge`.',
    }),
    scope: z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH).optional().meta({
      description:
        'Round 0: as at /oauth/authorize. A dangerous scope, which the administrative consent never covers, is answered `redirect_to_web`.',
    }),
    resource: exactUrl(OAUTH_URI_PARAM_MAX_LENGTH)
      .refine((value) => !value.includes('#'), {
        message: 'resource must not contain a fragment',
      })
      .optional()
      .meta({
        description:
          'Round 0: an RFC 8707 resource indicator, as at /oauth/authorize.',
      }),
    nonce: z.string().max(OAUTH_OPAQUE_PARAM_MAX_LENGTH).optional().meta({
      description:
        'Round 0: OIDC Core §3.1.2.1, bound to the code for the ID token.',
    }),
    state: z.string().max(OAUTH_OPAQUE_PARAM_MAX_LENGTH).optional().meta({
      description:
        'Round 0: accepted and bound to the code; never echoed, as the endpoint never redirects.',
    }),
    login_hint: loginHintParamSchema.meta({
      description:
        'The identifier: an email address, at most 254 bytes in UTF-8, normalised. On round 0 it is the identifier answer; on a later round, the identifier step’s.',
    }),
    max_age: z
      .string()
      .regex(MAX_AGE_PATTERN)
      .refine((value) => Number(value) <= 315360000, {
        message: 'max_age is out of range',
      })
      .optional()
      .meta({
        description:
          'Round 0: every sign-in here is a fresh one. Rules out registration and reset, which are answered `redirect_to_web`.',
      }),
    acr_values: z.string().max(2048).optional().meta({
      description:
        'Round 0: refused with `unmet_authentication_requirements` (RFC 9470 §5).',
    }),
    redirect_uri: exactUrl().optional().meta({
      description:
        'Round 0: optional; one the client registered, for the browser leg a `redirect_to_web` continues on.',
    }),
    interaction_types_supported: z
      .string()
      .max(INTERACTION_TYPES_SUPPORTED_MAX_BYTES)
      .refine((value) => readInteractionTypesSupported(value) !== null, {
        message:
          'interaction_types_supported lists more than 16 steps or 1024 bytes',
      })
      .optional()
      .meta({
        description:
          'Round 0: the step URNs the client can render, comma-separated, at most 1024 bytes and 16 entries; unknown URNs are ignored. Absent, the request is answered `redirect_to_web`.',
      }),
    prompt: z.string().max(256).optional().meta({
      description:
        'Round 0: `create` starts registration (OpenID Connect Prompt Create 1.0), a flow the client must list; `login` rules out registration and reset; `consent` is answered `redirect_to_web`, `none` `login_required`.',
    }),
    qauth_interaction_type: z
      .string()
      .max(256)
      .optional()
      .meta({
        description: `The step this request answers or selects; required on a later round when the last answer offered several. On round 0 an eager answer to a step the client listed, or \`${PASSWORD_RESET_STEP}\`, which starts the reset flow, a flow the client must list.`,
      }),
    auth_session: z
      .string()
      .regex(AUTH_SESSION_HANDLE_PATTERN)
      .optional()
      .meta({
        description:
          'The handle the previous round answered with (FiPA §5.3.1), exactly 43 base64url characters: good for one round, for the client it was issued to, until its transaction ends.',
      }),
  })
  .catchall(z.string().max(PARAMETER_MAX_LENGTH));

export type AuthorizeChallengeBody = z.infer<
  typeof authorizeChallengeBodySchema
>;

/** Why Fastify refused a request before the handler, through the error handler. */
type EdgeRefusalReason =
  | 'body_too_large'
  | 'malformed_body'
  | 'invalid_parameter';

/**
 * Why a request is refused with `invalid_request`, or with what client
 * authentication threw.
 */
type RequestRefusalReason =
  | 'browser_origin'
  | 'unsupported_header'
  | 'unsupported_media_type'
  | 'repeated_parameter'
  | EdgeRefusalReason
  | 'client_authentication_failed'
  | EndUserIpRefusal
  | 'frozen_parameter'
  | 'unsupported_parameter'
  | 'dpop_missing_proof'
  | 'dpop_proof_refused'
  | 'dpop_key_mismatch'
  | 'dpop_nonce_required'
  | 'session_store_unavailable'
  | 'sign_in_unavailable';

/**
 * Authorization-request parameters the endpoint does not honour: `dpop_jkt`,
 * since the round's `DPoP` proof names the key and proves it (FiPA §9.5.1),
 * and a request object, by value or by reference, which it does not read.
 */
const UNSUPPORTED_PARAMETERS = ['dpop_jkt', 'request', 'request_uri'] as const;

/** Why the first-party gate refuses an authenticated client. */
type ClientRefusalReason = 'cimd_client' | FirstPartyGateRefusal;

/** Whether the request's body is a form, whatever its parameters say of the charset. */
export function isFormRequest(
  request: Pick<FastifyRequest, 'headers'>
): boolean {
  const type = request.headers['content-type'];
  return (
    typeof type === 'string' &&
    type.split(';')[0]?.trim().toLowerCase() === FORM_MEDIA_TYPE
  );
}

/**
 * The `client_id` a request names: its own, or else its client assertion's
 * unverified subject. Read only to tell a CIMD client before authentication.
 */
export function claimedClientId(
  body: Pick<AuthorizeChallengeBody, 'client_id' | 'client_assertion'>
): string | null {
  if (body.client_id !== undefined) return body.client_id;
  return body.client_assertion === undefined
    ? null
    : readAssertionSubject(body.client_assertion);
}

/**
 * The refusal an error Fastify raised before the handler is, or `undefined`
 * when it is none: a body over the limit (`413`), one the form parser could
 * not read (a 4xx of the content-type parser), or one the route's schema
 * refused. The error handler answers each with `invalid_request`. The rate
 * limiter's `429`, a route's own refusal and a server failure are not.
 */
export function edgeRefusalReason(
  error: FastifyError | Error
): EdgeRefusalReason | undefined {
  if ('validation' in error && Boolean(error.validation))
    return 'invalid_parameter';
  const { code, statusCode } = error as {
    code?: unknown;
    statusCode?: unknown;
  };
  if (typeof code !== 'string' || !code.startsWith('FST_ERR_CTP_'))
    return undefined;
  if (typeof statusCode !== 'number' || statusCode < 400 || statusCode >= 500)
    return undefined;
  return code === 'FST_ERR_CTP_BODY_TOO_LARGE'
    ? 'body_too_large'
    : 'malformed_body';
}

/** The parameters a form body carries more than once. */
export function repeatedParameters(body: unknown): string[] {
  if (typeof body !== 'object' || body === null) return [];
  return Object.entries(body)
    .filter(([, value]) => Array.isArray(value))
    .map(([name]) => name);
}

/** Whether the request's body presents an `auth_session`: a later round of a transaction. */
function hasAuthSession(request: FastifyRequest): boolean {
  const body = request.body;
  return typeof body === 'object' && body !== null && 'auth_session' in body;
}

/** The realm's issuer identifier, as discovery publishes it, or `undefined` with no realm. */
function issuerOf(request: FastifyRequest): string | undefined {
  const realm = request.realm;
  return realm === null || realm === undefined
    ? undefined
    : resolveIssuerIdentifier(realmIssuer(realm));
}

/** The address the request came from, in the form an event carries it. */
function peerIpOf(request: FastifyRequest): string {
  return normalizeIP(request.ip, 128);
}

/**
 * Make every answer the wire of ADR-017 Decision 3: `Cache-Control: no-store`,
 * no cookie, and on every JSON body `iss` and no `error_description`, the
 * code's 200 included. The error handler writes the RFC 6749 §5.2 body for
 * every refusal; this hook makes it this endpoint's.
 */
async function authorizeChallengeWire(
  request: FastifyRequest,
  reply: FastifyReply,
  payload: unknown
): Promise<unknown> {
  reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');
  reply.removeHeader('set-cookie');
  if (typeof payload !== 'string') return payload;
  let body: unknown;
  try {
    body = JSON.parse(payload);
  } catch {
    return payload;
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body))
    return payload;
  const record = body as Record<string, unknown>;
  const { auth_session: handle, ...unbound } = record;
  // A handle only on the answers of ADR-017 Decision 6, whatever wrote it.
  const sent =
    handle === undefined ||
    mayCarryAuthSession(reply.statusCode, record['error'])
      ? record
      : unbound;
  const { error_description: _description, ...rest } = sent;
  const issuer = issuerOf(request);
  return JSON.stringify(issuer === undefined ? rest : { ...rest, iss: issuer });
}

export default async function (fastify: FastifyInstance) {
  if (!env.FIRST_PARTY_LOGIN_ENABLED) {
    fastify.log.debug(
      'Authorization challenge endpoint not registered (FIRST_PARTY_LOGIN_ENABLED is off)'
    );
    return;
  }

  /**
   * Count one answer of the endpoint: by its round's step, or, for an answer
   * before the round, by whether the request presented an `auth_session`.
   */
  const count = (request: FastifyRequest, outcome: string, step?: string) =>
    fastify.metrics.firstPartySteps.inc({
      step: step ?? (hasAuthSession(request) ? CONTINUED_STEP : INITIAL_STEP),
      outcome,
    });

  /** The rounds, over the endpoint's sign-in engines, built once. */
  const rounds = createChallengeRounds(fastify);

  /**
   * The errors the route audited before it threw them, so the `onError` hook
   * does not audit them again.
   */
  const audited = new WeakSet<object>();

  /** Audit and count a request refused with `code`. */
  const recordRequestRefusal = async (
    request: FastifyRequest,
    realm: RealmRow,
    reason: RequestRefusalReason,
    code: string,
    options: { readonly clientId?: string; readonly endUserIp?: string } = {}
  ): Promise<void> => {
    await emitUserEvent(
      request,
      'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
      {
        error: code,
        reason,
        ipSource: options.endUserIp === undefined ? 'peer' : 'asserted',
        peerIp: peerIpOf(request),
      },
      {
        realmId: realm.id,
        ...(options.clientId === undefined
          ? {}
          : { clientId: options.clientId, actor: 'client' }),
        ...(options.endUserIp === undefined ? {} : { ip: options.endUserIp }),
      }
    );
    count(request, code);
  };

  /**
   * Refuse a request, audited: with `invalid_request`, or with what client
   * authentication threw (`invalid_client`, or 503 `temporarily_unavailable`
   * when a secret check was shed).
   */
  const refuseRequest = async (
    request: FastifyRequest,
    realm: RealmRow,
    reason: RequestRefusalReason,
    error: unknown,
    options: { readonly clientId?: string; readonly endUserIp?: string } = {}
  ): Promise<never> => {
    await recordRequestRefusal(
      request,
      realm,
      reason,
      failureData(error).error,
      options
    );
    if (typeof error === 'object' && error !== null) audited.add(error);
    throw error;
  };

  /**
   * Refuse a client with `unauthorized_client`, audited. `client` is the
   * authenticated client, or `null` for a CIMD client refused before it
   * authenticates. A public client named itself by its `client_id` alone and
   * proved nothing, so it is recorded as the event's client but not as its
   * actor.
   */
  const refuseClient = async (
    request: FastifyRequest,
    realm: RealmRow,
    reason: ClientRefusalReason,
    flow: FirstPartyFlow,
    client: OAuthClientLike | null
  ): Promise<never> => {
    await emitUserEvent(
      request,
      'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
      {
        error: 'unauthorized_client',
        reason,
        profile:
          client?.firstPartyProfile === 'web_redirect' ||
          client?.firstPartyProfile === 'native_backend'
            ? client.firstPartyProfile
            : null,
        flow,
        ipSource: 'peer',
        peerIp: peerIpOf(request),
      },
      {
        realmId: realm.id,
        ...(client === null ? {} : { clientId: client.clientId }),
        ...(client === null || client.tokenEndpointAuthMethod === 'none'
          ? {}
          : { actor: 'client' as const }),
      }
    );
    count(request, 'unauthorized_client');
    const refused = new UnauthorizedClientError();
    audited.add(refused);
    throw refused;
  };

  /**
   * Whether `clientId` names a CIMD client: a Client ID Metadata Document URL
   * that no stored client holds, or that only a CIMD client's materialised row
   * holds. A stored client is read before any document, as `resolveClient`
   * reads it, so an operator's client with a URL `client_id` keeps its path.
   */
  const isCimdClaim = async (
    realm: RealmRow,
    clientId: string | null
  ): Promise<boolean> => {
    if (clientId === null || !isCimdClientId(clientId)) return false;
    const stored = await fastify.repositories.oauthClients.findByClientId(
      realm.id,
      clientId
    );
    return !stored || isCimdClient(stored);
  };

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/authorize-challenge',
    {
      bodyLimit: AUTHORIZE_CHALLENGE_BODY_LIMIT,
      schema: {
        description:
          "Experimental (ADR-017): the authorization challenge endpoint of OAuth 2.0 for First-Party Applications, for an operator-flagged native_backend client, server to server. Every request carries client authentication; a private_key_jwt assertion lives at most 60 seconds, carries iat and names the end user's address in qauth_end_user_ip. While DPOP_ENABLED is on, a DPoP-bound client, the default for native_backend, also sends a DPoP proof with a nonce of the realm in every request; the code and the auth_session are bound to its key, a refused proof is answered invalid_dpop_proof, and one without a current nonce use_dpop_nonce with the DPoP-Nonce header. Round 0 carries the authorization request and the steps the client can render (interaction_types_supported), and may answer the first step eagerly; each later round presents the auth_session of the round before and answers the step it offered. The answer is 200 with authorization_code, 403 insufficient_authorization with the next step and a new auth_session, 403 redirect_to_web for what only a browser can do, 429 with Retry-After for a throttle, or an OAuth error. Registered only while FIRST_PARTY_LOGIN_ENABLED is on.",
        tags: ['OAuth', 'First-party login'],
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [400, 401, 403, 429, 503],
        // Every answer is an error body of RFC 6749 §5.2 with `iss`, the
        // 403 `redirect_to_web` of FiPA §5.2.2.1 among them: the OAuthError
        // schema of every OAuth protocol endpoint (#513).
        body: authorizeChallengeBodySchema,
      },
      onSend: authorizeChallengeWire,
      config: {
        surface: 'api',
        // An OAuth protocol endpoint: errors answer the RFC 6749 §5.2 body
        // (ADR-019 Decision 7, #513), which the onSend hook gives `iss`.
        errorFormat: 'oauth',
        // No browser may call it (ADR-017 Decision 1): no CORS header, and a
        // preflight answered as an unknown route.
        cors: false,
        // The token endpoint's cap, tiered by the realm's environment
        // (ADR-008 §5): the endpoint takes one request per round of a
        // sign-in, as the token endpoint takes one per code. A first-party
        // backend listed in FIRST_PARTY_BACKEND_PEERS counts under its own
        // per-minute cap instead (ADR-017 Decision 7).
        rateLimit: withFirstPartyBackendPeerCap({
          max: (request: FastifyRequest) =>
            resolveRealmRateLimitMax(request.realm, {
              lenientMax: env.TOKEN_RATE_LIMIT_LENIENT,
              strictMax: env.TOKEN_RATE_LIMIT,
            }),
          timeWindow: env.TOKEN_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        }),
      },
      // Before the body is read, so a browser's request, an unbindable header
      // and a body that is not a form are refused, and audited, whatever the
      // body holds and however large it is. In `preParsing`, not `onRequest`:
      // the rate limiter's `onRequest` hook runs after a route's own.
      preParsing: async (request) => {
        const realm = requestRealm(request);
        if (
          BROWSER_HEADERS.some(
            (header) => request.headers[header] !== undefined
          )
        ) {
          await refuseRequest(
            request,
            realm,
            'browser_origin',
            new InvalidRequestError()
          );
        }
        const unbindable = fastify.dpop
          ? UNBINDABLE_HEADERS
          : ['dpop', ...UNBINDABLE_HEADERS];
        if (
          unbindable.some((header) => request.headers[header] !== undefined)
        ) {
          await refuseRequest(
            request,
            realm,
            'unsupported_header',
            new InvalidRequestError()
          );
        }
        if (!isFormRequest(request)) {
          await refuseRequest(
            request,
            realm,
            'unsupported_media_type',
            new InvalidRequestError()
          );
        }
      },
      // Before the body is validated, so a repeated parameter is refused, and
      // audited, whatever else the body holds.
      preValidation: async (request) => {
        if (repeatedParameters(request.body).length > 0) {
          await refuseRequest(
            request,
            requestRealm(request),
            'repeated_parameter',
            new InvalidRequestError()
          );
        }
      },
      // Every refusal is audited (ADR-017 Decision 11), those Fastify answers
      // before the handler too: a body over the limit, one the form parser
      // cannot read, one the schema refuses. The hook runs before the error
      // handler, which answers as before; an event it fails to write is
      // logged, never answered. A refusal the route audited, the rate
      // limiter's 429 and a request of no realm are not recorded here.
      onError: async (request, _reply, error) => {
        const realm = request.realm;
        if (audited.has(error) || realm === null || realm === undefined) return;
        const reason = edgeRefusalReason(error);
        if (reason === undefined) return;
        try {
          await recordRequestRefusal(request, realm, reason, 'invalid_request');
        } catch (err) {
          request.log.error(
            { err, reason },
            'Could not audit a refused authorization challenge request'
          );
        }
      },
    },
    async (request, reply) => {
      const startTime = Date.now();
      const body = request.body;
      const realm = requestRealm(request);
      const flow = requestedFlow(body);

      // 2. A CIMD client is never first party (ADR-017 Decision 2): refused
      //    before it authenticates, so its document is never fetched.
      if (await isCimdClaim(realm, claimedClientId(body))) {
        return refuseClient(request, realm, 'cimd_client', flow, null);
      }

      // 3. Client authentication, on every round (ADR-017 Decision 2), of a
      //    stored client only. A public client authenticates by its client_id
      //    alone, so that the gate refuses it as `unauthorized_client`.
      let claims: Readonly<JWTPayload> | undefined;
      let client: OAuthClientLike;
      try {
        client = await authenticateClientRequest(
          fastify,
          realm,
          request,
          body,
          {
            allowPublic: true,
            storedClientsOnly: true,
            assertion: {
              maxLifetimeSeconds: 60,
              requireIat: true,
              onAccepted: (accepted) => {
                claims = accepted;
              },
            },
          }
        );
      } catch (err) {
        await ensureMinimumResponseTime(startTime, MIN_RESPONSE_TIME_MS.TOKEN);
        const refused = withoutClientAuthenticationReason(
          fastify.log,
          request,
          '/oauth/authorize-challenge',
          err
        );
        // The caller did not authenticate: its claimed client_id is not
        // recorded as the event's client.
        return refuseRequest(
          request,
          realm,
          'client_authentication_failed',
          refused
        );
      }

      // 4. The first-party gate (ADR-017 Decision 2). A later round's flow is
      //    its transaction's, which the round reads.
      const gateRefusal = firstPartyGateRefusal(
        client,
        body.auth_session === undefined ? flow : null
      );
      if (gateRefusal !== null) {
        return refuseClient(request, realm, gateRefusal, flow, client);
      }

      // 5. The end-user address the backend asserts (ADR-017 Decision 7).
      //    Development, the effective environment of the client in its realm
      //    (ADR-008 §5), takes any address, so a backend on a developer's
      //    machine can sign in.
      const { environment } = resolveEnvironmentPolicy(client, realm);
      const endUser = readEndUserIp(claims ?? {}, environment);
      if (endUser.refusal !== undefined) {
        return refuseRequest(
          request,
          realm,
          endUser.refusal,
          new InvalidRequestError(),
          {
            clientId: client.clientId,
          }
        );
      }

      // 6. No parameter the endpoint does not honour, on any round: a client
      //    must not believe its code bound to the key `dpop_jkt` names, or its
      //    request taken from a request object, when it is not (ADR-017
      //    Decision 3).
      //    Then a later round carries no authorization-request parameter:
      //    both refused before its handle is taken, so the transaction stays
      //    live.
      if (UNSUPPORTED_PARAMETERS.some((name) => body[name] !== undefined)) {
        return refuseRequest(
          request,
          realm,
          'unsupported_parameter',
          new InvalidRequestError(),
          {
            clientId: client.clientId,
            endUserIp: endUser.ip,
          }
        );
      }
      if (
        body.auth_session !== undefined &&
        frozenParametersIn(body).length > 0
      ) {
        return refuseRequest(
          request,
          realm,
          'frozen_parameter',
          new InvalidRequestError(),
          {
            clientId: client.clientId,
            endUserIp: endUser.ip,
          }
        );
      }

      //    The round's DPoP proof (FiPA §9.5.1, #716), before the handle is
      //    taken too: a client told to use a nonce, or to send another proof,
      //    sends the same handle again.
      let dpopJkt: string | undefined;
      try {
        dpopJkt = await verifyTokenRequestProof(
          fastify,
          request,
          reply,
          client
        );
      } catch (err) {
        const who = { clientId: client.clientId, endUserIp: endUser.ip };
        if (
          !(err instanceof DpopProofError) ||
          err.reason === 'replay-store-unavailable'
        ) {
          // Fail closed (ADR-017 Decision 7): the signer whose key the nonces
          // are made with, or the store of the used proofs, cannot answer.
          request.log.error({ err }, 'A DPoP proof could not be checked');
          return refuseRequest(
            request,
            realm,
            'sign_in_unavailable',
            new TemporarilyUnavailableError(STORE_RETRY_SECONDS, {
              reason: 'sign_in_unavailable',
            }),
            who
          );
        }
        // Which check failed goes to the operator's log, never to the wire: it
        // would help tune a forged proof.
        request.log.warn(
          { reason: err.reason },
          'authorization challenge: DPoP proof refused'
        );
        return refuseRequest(
          request,
          realm,
          err.error === 'use_dpop_nonce'
            ? 'dpop_nonce_required'
            : err.reason === 'missing-proof'
              ? 'dpop_missing_proof'
              : 'dpop_proof_refused',
          dpopRefusalError(err),
          who
        );
      }

      // 7. The auth_session of a later round (ADR-017 Decision 6): taken
      //    once, by the client it is bound to, with the DPoP key it is bound to.
      let taken: AuthSessionState | null = null;
      if (body.auth_session !== undefined) {
        const audited = {
          realmId: realm.id,
          clientId: client.clientId,
          actor: 'client' as const,
        };
        const addresses = {
          ipSource: 'asserted' as const,
          peerIp: peerIpOf(request),
        };
        let take: Awaited<ReturnType<typeof takeAuthSession>>;
        try {
          take = await takeAuthSession(
            fastify.redis,
            {
              realmId: realm.id,
              clientId: client.clientId,
              handle: body.auth_session,
              endUserIp: endUser.ip,
              ...(dpopJkt === undefined ? {} : { dpopJkt }),
            },
            request.log
          );
        } catch (err) {
          // Fail closed (ADR-017 Decision 7): no round runs on a session
          // the store cannot answer for.
          request.log.error({ err }, 'The auth_session store failed');
          return refuseRequest(
            request,
            realm,
            'session_store_unavailable',
            new TemporarilyUnavailableError(SESSION_STORE_RETRY_SECONDS, {
              reason: 'session_store_unavailable',
            }),
            { clientId: client.clientId, endUserIp: endUser.ip }
          );
        }
        if (!take.taken) {
          const { reason } = take;
          // The session is bound to a DPoP key and the round did not prove it
          // (FiPA §9.6.1). With DPoP switched off since, no proof can be
          // checked: the session is refused instead, and the client starts
          // again.
          if (
            reason === 'dpop_key_mismatch' ||
            (reason === 'dpop_missing_proof' && fastify.dpop)
          ) {
            return refuseRequest(
              request,
              realm,
              reason,
              new InvalidDpopProofError(),
              {
                clientId: client.clientId,
                endUserIp: endUser.ip,
              }
            );
          }
          await emitUserEvent(
            request,
            'urn:qauth:event:authorize_challenge.session_rejected:v1-rc.0',
            {
              reason:
                reason === 'dpop_missing_proof' ? 'dpop_disabled' : reason,
              ...(take.transactionId === undefined
                ? {}
                : { transactionId: take.transactionId }),
              ...addresses,
            },
            { ...audited, ip: endUser.ip }
          );
          count(request, 'invalid_session');
          return reply.code(400).send({
            error: 'invalid_session',
            iss: resolveIssuerIdentifier(realmIssuer(realm)),
          });
        }
        taken = take.state;
        markAuthSessionRound(request, taken.transactionId);
        // A risk signal, never a refusal (ADR-017 Decision 6).
        if (take.previousEndUserIp !== undefined) {
          await emitUserEvent(
            request,
            'urn:qauth:event:authorize_challenge.end_user_ip_changed:v1-rc.0',
            {
              transactionId: taken.transactionId,
              previousIp: take.previousEndUserIp,
              changes: taken.ipChanges,
              ...addresses,
            },
            { ...audited, ip: endUser.ip }
          );
        }
      }

      // 8. One round of the sign-in engine (#665).
      const answer = await rounds.run(request, {
        realm,
        // The stored row, which authentication returned: its redirect URIs
        // and environment with it.
        client: client as ChallengeClient,
        body,
        endUserIp: endUser.ip,
        peerIp: peerIpOf(request),
        environment,
        receivedAt: startTime,
        taken,
        dpopJkt: dpopJkt ?? null,
      });
      count(request, answer.outcome, answer.step);
      if (answer.retryAfter !== undefined) {
        reply.header('Retry-After', String(answer.retryAfter));
      }
      return reply.code(answer.status).send(answer.body);
    }
  );
}
