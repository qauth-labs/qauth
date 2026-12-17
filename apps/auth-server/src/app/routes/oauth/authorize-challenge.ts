import { normalizeIP } from '@fastify/rate-limit';
import { InvalidRequestError, UnauthorizedClientError } from '@qauth-labs/shared-errors';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { type FirstPartyFlow, resolveFirstPartyProfile } from '@qauth-labs/shared-validation';
import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ZodTypeProvider } from 'fastify-type-provider-zod';
import type { JWTPayload } from 'jose';
import { z } from 'zod';

import { env } from '../../../config/env';
import { MIN_RESPONSE_TIME_MS } from '../../constants';
import { isCimdClientId } from '../../helpers/cimd';
import { readAssertionSubject } from '../../helpers/client-assertion';
import {
  firstPartyFieldsOf,
  type OAuthClientLike,
  withoutClientAuthenticationReason,
} from '../../helpers/client-auth';
import { authenticateClientRequest } from '../../helpers/client-authentication';
import { isCimdClient } from '../../helpers/client-kind';
import { isClientUsable } from '../../helpers/client-status';
import { resolveIssuerIdentifier } from '../../helpers/discovery';
import { type EndUserIpRefusal, readEndUserIp } from '../../helpers/end-user-ip';
import { resolveEnvironmentPolicy } from '../../helpers/environment-policy';
import { withFirstPartyBackendPeerCap } from '../../helpers/first-party-peer-rate-limit';
import { realmRateLimitKey, resolveRealmRateLimitMax } from '../../helpers/realm-rate-limit';
import { realmIssuer } from '../../helpers/realm-url';
import { type RealmRow, requestRealm } from '../../helpers/request-realm';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import { emitUserEvent, failureData } from '../../helpers/user-events';
import { clientAuthenticationFields } from '../../schemas/oauth';

/**
 * POST /oauth/authorize-challenge
 * The authorization challenge endpoint of OAuth 2.0 for First-Party
 * Applications (FiPA -04 §4.1), EXPERIMENTAL (ADR-017, #646).
 *
 * Registered only while `FIRST_PARTY_LOGIN_ENABLED` is on; off, the route
 * does not exist (404) and discovery says nothing of it. The boot refuses the
 * switch unless `NODE_ENV` is `test` until the endpoint drives the sign-in
 * engine (ADR-017 Phasing, #666).
 *
 * The backend of a native app calls it server to server for each of its
 * users, never a browser. Every request, in this order:
 *
 * 1. Refused with 400 `invalid_request`, and audited, when it carries
 *    `Origin` or `Sec-Fetch-Site` (a browser sent it, ADR-017 Decision 1), a
 *    `DPoP` or `OAuth-Client-Attestation` header (the endpoint cannot bind
 *    either yet, Decision 3) or a body that is not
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
 * 6. Until the endpoint drives the sign-in engine (#665), every request that
 *    passes is answered 403 `redirect_to_web`: FiPA's own continuation, so
 *    the app continues in a browser on the redirect flow.
 *
 * Every answer carries `iss` and `Cache-Control: no-store`, sets no cookie
 * and sends no `error_description` (Decision 3); the route sends no CORS
 * headers, and a preflight to it is answered as an unknown route. A listed
 * first-party backend (`FIRST_PARTY_BACKEND_PEERS`) counts under its own
 * per-minute cap here instead of the route's.
 */

/** The largest body the endpoint reads (ADR-017 Decision 3, #646). */
export const AUTHORIZE_CHALLENGE_BODY_LIMIT = 16 * 1024;

/** The headers that mark a request a browser sent (ADR-017 Decision 1). */
const BROWSER_HEADERS = ['origin', 'sec-fetch-site'] as const;

/**
 * The headers of proofs the endpoint cannot bind yet: a `DPoP` proof until
 * the code and the `auth_session` are bound to its key (ADR-017 phase F3),
 * and the attestation headers until attested clients (phase F4), so no
 * client believes its code is bound when it is not (ADR-017 Decision 3).
 */
const UNBINDABLE_HEADERS = ['dpop', 'oauth-client-attestation', 'oauth-client-attestation-pop'];

/** The only media type of a request body (FiPA §5.1). */
const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded';

/** The step that selects the reset path (ADR-017 Decision 8). */
const PASSWORD_RESET_STEP = stepUrn('password_reset');

/** The `step` label of a request that starts a transaction: the only one served yet. */
const INITIAL_STEP = 'initial';

/** The longest value of any parameter the endpoint does not read yet. */
const PARAMETER_MAX_LENGTH = AUTHORIZE_CHALLENGE_BODY_LIMIT;

/**
 * The request body. Client authentication as at the token endpoint, bounded
 * as there (`client_assertion` at most 8192 characters); `prompt` and
 * `qauth_interaction_type` pick the flow the gate checks. The other
 * parameters of an authorization challenge request (FiPA §5.1) are accepted
 * as strings, and read once the endpoint drives the sign-in engine (#665).
 */
export const authorizeChallengeBodySchema = z
  .object({
    ...clientAuthenticationFields,
    prompt: z.string().max(256).optional().meta({
      description:
        '`create` starts registration (OpenID Connect Prompt Create 1.0), a flow the client must list.',
    }),
    qauth_interaction_type: z
      .string()
      .max(256)
      .optional()
      .meta({
        description: `The step this request answers or selects. \`${PASSWORD_RESET_STEP}\` starts the reset flow, which the client must list.`,
      }),
  })
  .catchall(z.string().max(PARAMETER_MAX_LENGTH));

export type AuthorizeChallengeBody = z.infer<typeof authorizeChallengeBodySchema>;

/** Why Fastify refused a request before the handler, through the error handler. */
type EdgeRefusalReason = 'body_too_large' | 'malformed_body' | 'invalid_parameter';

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
  | EndUserIpRefusal;

/** Why the first-party gate refuses an authenticated client. */
type ClientRefusalReason =
  | 'cimd_client'
  | 'client_disabled'
  | 'not_first_party'
  | 'profile_not_native_backend'
  | 'authorization_code_grant_missing'
  | 'flow_not_allowed';

/** The flow a request starts: registration, reset, or a sign-in. */
export function requestedFlow(
  body: Pick<AuthorizeChallengeBody, 'prompt' | 'qauth_interaction_type'>
): FirstPartyFlow {
  const prompts = (body.prompt ?? '').split(' ').filter((value) => value.length > 0);
  if (prompts.includes('create')) return 'register';
  if (body.qauth_interaction_type === PASSWORD_RESET_STEP) return 'reset';
  return 'login';
}

/**
 * The first-party gate (ADR-017 Decision 2): why an authenticated client may
 * not use the endpoint for `flow`, or `null` when it may.
 */
export function firstPartyGateRefusal(
  client: OAuthClientLike,
  flow: FirstPartyFlow
): ClientRefusalReason | null {
  if (!isClientUsable(client)) return 'client_disabled';
  if (client.firstPartyProfile === 'web_redirect') return 'profile_not_native_backend';
  if (
    client.firstPartyProfile === 'native_backend' &&
    !client.grantTypes.includes('authorization_code')
  ) {
    return 'authorization_code_grant_missing';
  }
  const fields = firstPartyFieldsOf(client);
  const resolved = fields === null ? null : resolveFirstPartyProfile(fields);
  if (resolved === null) return 'not_first_party';
  if (resolved.profile !== 'native_backend') return 'profile_not_native_backend';
  if (!resolved.policy.flows.includes(flow)) return 'flow_not_allowed';
  return null;
}

/** Whether the request's body is a form, whatever its parameters say of the charset. */
export function isFormRequest(request: Pick<FastifyRequest, 'headers'>): boolean {
  const type = request.headers['content-type'];
  return typeof type === 'string' && type.split(';')[0].trim().toLowerCase() === FORM_MEDIA_TYPE;
}

/**
 * The `client_id` a request names: its own, or else its client assertion's
 * unverified subject. Read only to tell a CIMD client before authentication.
 */
export function claimedClientId(
  body: Pick<AuthorizeChallengeBody, 'client_id' | 'client_assertion'>
): string | null {
  if (body.client_id !== undefined) return body.client_id;
  return body.client_assertion === undefined ? null : readAssertionSubject(body.client_assertion);
}

/**
 * The refusal an error Fastify raised before the handler is, or `undefined`
 * when it is none: a body over the limit (`413`), one the form parser could
 * not read (a 4xx of the content-type parser), or one the route's schema
 * refused. The error handler answers each with `invalid_request`. The rate
 * limiter's `429`, a route's own refusal and a server failure are not.
 */
export function edgeRefusalReason(error: FastifyError | Error): EdgeRefusalReason | undefined {
  if ('validation' in error && Boolean(error.validation)) return 'invalid_parameter';
  const { code, statusCode } = error as { code?: unknown; statusCode?: unknown };
  if (typeof code !== 'string' || !code.startsWith('FST_ERR_CTP_')) return undefined;
  if (typeof statusCode !== 'number' || statusCode < 400 || statusCode >= 500) return undefined;
  return code === 'FST_ERR_CTP_BODY_TOO_LARGE' ? 'body_too_large' : 'malformed_body';
}

/** The parameters a form body carries more than once. */
export function repeatedParameters(body: unknown): string[] {
  if (typeof body !== 'object' || body === null) return [];
  return Object.entries(body)
    .filter(([, value]) => Array.isArray(value))
    .map(([name]) => name);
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
 * no cookie, and on a JSON error body `iss` and no `error_description`. The
 * error handler writes the RFC 6749 §5.2 body for every refusal; this hook
 * makes it this endpoint's.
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
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return payload;
  const record = body as Record<string, unknown>;
  if (typeof record['error'] !== 'string') return payload;
  const { error_description: _description, ...rest } = record;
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

  /** Count one answer of the endpoint. */
  const count = (outcome: string) =>
    fastify.metrics.firstPartySteps.inc({ step: INITIAL_STEP, outcome });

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
        ...(options.clientId === undefined ? {} : { clientId: options.clientId, actor: 'client' }),
        ...(options.endUserIp === undefined ? {} : { ip: options.endUserIp }),
      }
    );
    count(code);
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
    await recordRequestRefusal(request, realm, reason, failureData(error).error, options);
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
    count('unauthorized_client');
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
  const isCimdClaim = async (realm: RealmRow, clientId: string | null): Promise<boolean> => {
    if (clientId === null || !isCimdClientId(clientId)) return false;
    const stored = await fastify.repositories.oauthClients.findByClientId(realm.id, clientId);
    return !stored || isCimdClient(stored);
  };

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/authorize-challenge',
    {
      bodyLimit: AUTHORIZE_CHALLENGE_BODY_LIMIT,
      schema: {
        description:
          "Experimental (ADR-017): the authorization challenge endpoint of OAuth 2.0 for First-Party Applications, for an operator-flagged native_backend client, server to server. Every request carries client authentication; a private_key_jwt assertion lives at most 60 seconds, carries iat and names the end user's address in qauth_end_user_ip. Until the endpoint drives the sign-in engine, every request that passes its checks is answered 403 redirect_to_web. Registered only while FIRST_PARTY_LOGIN_ENABLED is on.",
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
      // body holds and however large it is.
      onRequest: async (request) => {
        const realm = requestRealm(request);
        if (BROWSER_HEADERS.some((header) => request.headers[header] !== undefined)) {
          await refuseRequest(request, realm, 'browser_origin', new InvalidRequestError());
        }
        if (UNBINDABLE_HEADERS.some((header) => request.headers[header] !== undefined)) {
          await refuseRequest(request, realm, 'unsupported_header', new InvalidRequestError());
        }
        if (!isFormRequest(request)) {
          await refuseRequest(request, realm, 'unsupported_media_type', new InvalidRequestError());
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
        client = await authenticateClientRequest(fastify, realm, request, body, {
          allowPublic: true,
          storedClientsOnly: true,
          assertion: {
            maxLifetimeSeconds: 60,
            requireIat: true,
            onAccepted: (accepted) => {
              claims = accepted;
            },
          },
        });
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
        return refuseRequest(request, realm, 'client_authentication_failed', refused);
      }

      // 4. The first-party gate (ADR-017 Decision 2).
      const gateRefusal = firstPartyGateRefusal(client, flow);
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
        return refuseRequest(request, realm, endUser.refusal, new InvalidRequestError(), {
          clientId: client.clientId,
        });
      }

      // 6. No sign-in engine behind the endpoint yet (#665): continue in a
      //    browser, on the redirect flow.
      await emitUserEvent(
        request,
        'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0',
        { flow, ipSource: 'asserted', peerIp: peerIpOf(request) },
        { realmId: realm.id, clientId: client.clientId, actor: 'client', ip: endUser.ip }
      );
      count('redirect_to_web');
      const issuer = resolveIssuerIdentifier(realmIssuer(realm));
      return reply.code(403).send({ error: 'redirect_to_web', iss: issuer });
    }
  );
}
