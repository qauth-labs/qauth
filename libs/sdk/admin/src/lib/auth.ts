import { type CryptoKey, importJWK, type JWK, SignJWT } from 'jose';

import {
  AdminConfigurationError,
  AdminTokenError,
  cleanServerText,
  type TokenErrorCode,
} from './errors.js';
import { type HttpContext, type RequestBody, sendWithProof } from './http.js';
import { isSecureUrl, issuerOf, withoutTrailingSlashes } from './urls.js';

/**
 * THE ADMIN TOKEN (#669, ADR-019 Decision 7): a short-lived access token for
 * the admin API's audience, bound to the client's DPoP key, from the token
 * endpoint of the operator realm's issuer. A service account gets it one of
 * two ways, and has no static key in either:
 *
 * - **`private_key_jwt`** (RFC 7523): a `client_credentials` request
 *   authenticated by an assertion its private key signs, `iss` and `sub` its
 *   client, `aud` the issuer, a fresh `jti` and a minute of life.
 * - **A workload token** (RFC 8693): a CI platform's OpenID Connect token,
 *   exchanged for the admin token of the service account the operator realm's
 *   `admin.workloadIssuers` maps it to. No client authentication.
 *
 * Both requests carry a proof of the client's DPoP key; an answer that is
 * not a `DPoP` token is refused. The token is kept until shortly before it
 * expires, then asked for again; concurrent calls share one request.
 *
 * A third way serves a person, not a service account (#677): a
 * backend-for-frontend such as the admin console signs the admin in itself,
 * holds their DPoP-bound admin token and its key, and gives the client the
 * token (**`access_token`**). The client then asks no token endpoint: it
 * sends the token it is given, with a proof of the key the caller passes as
 * `dpopKey`.
 */

/** The admin API's audience: the only `resource` an admin token is issued for. */
export const ADMIN_AUDIENCE = 'urn:qauth:aud:admin:v1-rc.0';

/** The admin API's scopes (ADR-019 Decision 7). */
export type AdminScope =
  | 'qauth:admin:read'
  | 'qauth:admin:write'
  | 'qauth:admin:security';

export const ADMIN_SCOPES: readonly AdminScope[] = [
  'qauth:admin:read',
  'qauth:admin:write',
  'qauth:admin:security',
];

/** A service account that signs in with its private key. */
export interface PrivateKeyJwtAuth {
  readonly method: 'private_key_jwt';
  /** The operator realm's issuer, exactly as its discovery document names it. */
  readonly issuer: string;
  /** The `client_id` of the service account's client. */
  readonly clientId: string;
  /** Its private signing key, as a JWK or a WebCrypto key. */
  readonly privateKey: JWK | CryptoKey;
  /** The key's JWS algorithm; taken from the JWK's `alg` when absent. */
  readonly algorithm?: string;
  /** The key's id, sent as `kid`; taken from the JWK's `kid` when absent. */
  readonly keyId?: string;
  /** The admin scopes to ask for. The token carries those the account's grants allow. */
  readonly scopes: readonly AdminScope[];
}

/** A CI job that exchanges its CI platform's workload token for a service account's admin token. */
export interface WorkloadTokenAuth {
  readonly method: 'workload_token';
  /** The operator realm's issuer, exactly as its discovery document names it. */
  readonly issuer: string;
  /**
   * The workload token, or a function that gets a fresh one from the CI
   * platform. A workload token is exchanged once: with a string, the client
   * gets one admin token and asks for no other; with a function, it asks for
   * a new workload token each time its admin token is due.
   */
  readonly workloadToken: string | (() => string | Promise<string>);
  /** The admin scopes to ask for. The token carries those the service account's grants allow. */
  readonly scopes: readonly AdminScope[];
  /** The service account's client, if the request should name it; the server checks it. */
  readonly clientId?: string;
}

/**
 * A backend-for-frontend that signed a person in and holds their admin token,
 * such as the admin console (#677). The token must be bound (`cnf.jkt`) to
 * the key the client's `dpopKey` names, which this method requires: the
 * client makes no key of its own for it.
 */
export interface AccessTokenAuth {
  readonly method: 'access_token';
  /**
   * The DPoP-bound admin token, or a function that answers the current one,
   * such as a session's `getAccessToken()`. A function is asked before every
   * request, and once more after the API answered that the token expired, so
   * it can refresh it; a string is sent until the API refuses it.
   */
  readonly accessToken: string | (() => string | Promise<string>);
}

/** How the client gets its admin token. */
export type AdminAuth = PrivateKeyJwtAuth | WorkloadTokenAuth | AccessTokenAuth;

/**
 * The algorithms a client assertion may be signed with: never `none` and
 * never an HMAC algorithm, since an assertion proves possession of a private
 * key.
 */
export const CLIENT_ASSERTION_ALGORITHMS: readonly string[] = [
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
];

const CLIENT_ASSERTION_TYP = 'client-authentication+jwt';
const CLIENT_ASSERTION_TYPE =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const CLIENT_ASSERTION_LIFETIME_SECONDS = 60;
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

/** How long before its expiry a token is asked for again, at most, in milliseconds. */
const RENEWAL_MARGIN_MS = 30_000;

/** The admin token the client holds. */
interface HeldToken {
  readonly accessToken: string;
  /** Epoch milliseconds from which the token is asked for again. */
  readonly renewAt: number;
  /** Epoch milliseconds at which it expires. */
  readonly expiresAt: number;
}

/** The admin token of one client. */
export interface TokenSource {
  /** The token to send now: the one held while it is fresh, else a new one. */
  current(): Promise<string>;
  /** Forget the held token, so the next call asks for a new one. */
  forget(token: string): void;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

function isCryptoKey(key: unknown): key is CryptoKey {
  return (
    isObject(key) && 'algorithm' in key && 'type' in key && 'usages' in key
  );
}

function checkScopes(scopes: unknown): readonly AdminScope[] {
  if (
    !Array.isArray(scopes) ||
    scopes.length === 0 ||
    !scopes.every((scope) => ADMIN_SCOPES.includes(scope as AdminScope))
  ) {
    throw new AdminConfigurationError(
      'invalid_config',
      `auth.scopes names one or more of ${ADMIN_SCOPES.join(', ')}`
    );
  }
  return [...new Set(scopes as AdminScope[])];
}

/** The signer of a service account's client assertions, its key checked once. */
function assertionSigner(
  auth: PrivateKeyJwtAuth
): (issuer: string) => Promise<string> {
  if (typeof auth.clientId !== 'string' || auth.clientId === '') {
    throw new AdminConfigurationError(
      'invalid_config',
      'auth.clientId is required'
    );
  }
  const { privateKey } = auth;
  if (!isObject(privateKey)) {
    throw new AdminConfigurationError(
      'invalid_config',
      'auth.privateKey is required'
    );
  }
  const jwk = isCryptoKey(privateKey) ? undefined : (privateKey as JWK);
  const algorithm = auth.algorithm ?? jwk?.alg;
  if (
    algorithm === undefined ||
    !CLIENT_ASSERTION_ALGORITHMS.includes(algorithm)
  ) {
    throw new AdminConfigurationError(
      'unsupported_alg',
      `a client assertion is signed with one of ${CLIENT_ASSERTION_ALGORITHMS.join(', ')}; never none or an HMAC algorithm`
    );
  }
  if (jwk !== undefined && typeof jwk.d !== 'string') {
    throw new AdminConfigurationError(
      'invalid_config',
      'auth.privateKey has no private part'
    );
  }
  if (isCryptoKey(privateKey) && privateKey.type !== 'private') {
    throw new AdminConfigurationError(
      'invalid_config',
      'auth.privateKey is not a private key'
    );
  }
  const keyId = auth.keyId ?? jwk?.kid;
  let signingKey: Promise<CryptoKey | Uint8Array> | undefined;
  const key = () => {
    signingKey ??=
      jwk === undefined
        ? Promise.resolve(privateKey as CryptoKey)
        : importJWK(jwk, algorithm).catch(() => {
            signingKey = undefined;
            throw new AdminConfigurationError(
              'invalid_config',
              `auth.privateKey is not a ${algorithm} private key`
            );
          });
    return signingKey;
  };
  const clientId = auth.clientId;
  return async (issuer) => {
    const now = Math.floor(Date.now() / 1000);
    // A fresh, unpredictable jti for each assertion: the server burns it, so
    // an assertion cannot be replayed within its minute.
    return (
      new SignJWT({ jti: crypto.randomUUID() })
        .setProtectedHeader({
          alg: algorithm,
          typ: CLIENT_ASSERTION_TYP,
          ...(keyId === undefined ? {} : { kid: keyId }),
        })
        .setIssuer(clientId)
        .setSubject(clientId)
        // The issuer identifier as the single audience, never the token endpoint
        // (test-vectors/client/private-key-jwt.json).
        .setAudience(issuer)
        .setIssuedAt(now)
        .setExpirationTime(now + CLIENT_ASSERTION_LIFETIME_SECONDS)
        .sign(await key())
    );
  };
}

/** The form of each token request, made for each attempt. */
type FormSource = (issuer: string) => Promise<RequestBody>;

function formOf(
  fields: Record<string, string>,
  secrets: readonly string[]
): RequestBody {
  return { text: new URLSearchParams(fields).toString(), secrets };
}

/**
 * What a service account's configuration makes: its form, whether a spent
 * token can be asked for again, and what to note once the endpoint issued a
 * token for a form.
 */
function formSourceOf(
  auth: PrivateKeyJwtAuth | WorkloadTokenAuth,
  timeoutMs: number
): {
  form: FormSource;
  renewable: () => boolean;
  issued: () => void;
} {
  if (!isObject(auth))
    throw new AdminConfigurationError('invalid_config', 'auth is required');
  const scope = checkScopes(auth.scopes).join(' ');
  if (auth.method === 'private_key_jwt') {
    const sign = assertionSigner(auth);
    return {
      renewable: () => true,
      issued: () => undefined,
      form: async (issuer) => {
        const assertion = await sign(issuer);
        return formOf(
          {
            grant_type: 'client_credentials',
            client_id: auth.clientId,
            client_assertion_type: CLIENT_ASSERTION_TYPE,
            client_assertion: assertion,
            scope,
            resource: ADMIN_AUDIENCE,
          },
          [assertion]
        );
      },
    };
  }
  if (auth.method === 'workload_token') {
    const given = auth.workloadToken;
    if (
      typeof given !== 'function' &&
      (typeof given !== 'string' || given === '')
    ) {
      throw new AdminConfigurationError(
        'invalid_config',
        'auth.workloadToken is a token or a function that gets one'
      );
    }
    if (
      auth.clientId !== undefined &&
      (typeof auth.clientId !== 'string' || auth.clientId === '')
    ) {
      throw new AdminConfigurationError(
        'invalid_config',
        'auth.clientId is a string'
      );
    }
    let spent = false;
    return {
      renewable: () => typeof given === 'function' || !spent,
      // Spent once the endpoint issued a token for it: a request it refused,
      // or that never reached it, sends the same token again (a nonce retry).
      issued: () => {
        if (typeof given === 'string') spent = true;
      },
      form: async () => {
        if (typeof given === 'string' && spent) {
          throw new AdminTokenError(
            'workload_token_spent',
            'the admin token is due, and the workload token was exchanged already: give auth.workloadToken as a function that gets a fresh one'
          );
        }
        const token =
          typeof given === 'function'
            ? await workloadTokenOf(given, timeoutMs)
            : given;
        if (typeof token !== 'string' || token === '') {
          throw new AdminConfigurationError(
            'invalid_config',
            'auth.workloadToken gave no workload token'
          );
        }
        return formOf(
          {
            grant_type: TOKEN_EXCHANGE,
            subject_token: token,
            subject_token_type: JWT_TOKEN_TYPE,
            resource: ADMIN_AUDIENCE,
            scope,
            ...(auth.clientId === undefined
              ? {}
              : { client_id: auth.clientId }),
          },
          [token]
        );
      },
    };
  }
  throw new AdminConfigurationError(
    'invalid_config',
    'auth.method is private_key_jwt, workload_token or access_token'
  );
}

/**
 * What `get` answers within `ms`: the admin token is asked for once for every
 * caller, so a function that never answers must not hold every later call.
 */
function workloadTokenOf(get: () => unknown, ms: number): Promise<unknown> {
  return answerWithin(
    get,
    ms,
    'workload_token_timeout',
    `auth.workloadToken gave no workload token within ${ms} ms`
  );
}

/** What `get` answers within `ms`, or a token error with `code` and `message`. */
async function answerWithin(
  get: () => unknown,
  ms: number,
  code: TokenErrorCode,
  message: string
): Promise<unknown> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(tokenError(code, message)), ms);
  });
  try {
    return await Promise.race([Promise.resolve().then(get), late]);
  } finally {
    clearTimeout(timer);
  }
}

function tokenError(
  code: TokenErrorCode,
  message: string,
  details: { status?: number; error?: string; errorDescription?: string } = {}
): AdminTokenError {
  return new AdminTokenError(code, message, details);
}

/** The token endpoint the issuer's discovery document names, which must name the issuer exactly. */
async function tokenEndpointOf(
  context: HttpContext,
  issuer: string,
  signal: AbortSignal | undefined
): Promise<string> {
  const url = `${withoutTrailingSlashes(issuer)}/.well-known/openid-configuration`;
  let response: Response;
  try {
    response = await context.fetch(url, {
      method: 'GET',
      headers: { accept: 'application/json' },
      credentials: 'omit',
      redirect: 'manual',
      signal:
        signal === undefined
          ? AbortSignal.timeout(context.timeoutMs)
          : AbortSignal.any([signal, AbortSignal.timeout(context.timeoutMs)]),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw tokenError(
      'discovery_failed',
      `the discovery document ${url} could not be fetched`
    );
  }
  let document: unknown;
  try {
    document = await response.json();
  } catch {
    document = undefined;
  }
  if (response.status !== 200 || !isObject(document)) {
    throw tokenError(
      'discovery_failed',
      `the discovery document ${url} answered HTTP ${response.status}`,
      { status: response.status }
    );
  }
  if (document['issuer'] !== issuer) {
    // RFC 8414 §3.3: the document must name the issuer it was asked for.
    throw tokenError(
      'discovery_failed',
      `the discovery document ${url} names another issuer: give the issuer exactly as it names itself`
    );
  }
  const endpoint = document['token_endpoint'];
  let parsed: URL | undefined;
  try {
    parsed = typeof endpoint === 'string' ? new URL(endpoint) : undefined;
  } catch {
    parsed = undefined;
  }
  if (
    parsed === undefined ||
    !isSecureUrl(parsed) ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw tokenError(
      'discovery_failed',
      `the discovery document ${url} names no https token endpoint`
    );
  }
  return parsed.href;
}

/** The token endpoint's answer: a DPoP-bound access token, or the error it gave. */
async function heldTokenOf(
  response: Response,
  secrets: readonly string[]
): Promise<HeldToken> {
  let body: Record<string, unknown> = {};
  try {
    const parsed: unknown = await response.json();
    if (isObject(parsed)) body = parsed;
  } catch {
    // Reported below by the status.
  }
  if (response.status !== 200) {
    const error =
      typeof body['error'] === 'string'
        ? cleanServerText(body['error'], secrets)
        : undefined;
    const errorDescription =
      typeof body['error_description'] === 'string'
        ? cleanServerText(body['error_description'], secrets)
        : undefined;
    throw tokenError(
      'token_refused',
      `the token endpoint refused the admin token (HTTP ${response.status}${
        error === undefined ? '' : `, ${error}`
      })${errorDescription === undefined ? '' : `: ${errorDescription}`}`,
      {
        status: response.status,
        ...(error === undefined ? {} : { error }),
        ...(errorDescription === undefined ? {} : { errorDescription }),
      }
    );
  }
  const accessToken = body['access_token'];
  const tokenType = body['token_type'];
  const expiresIn = body['expires_in'];
  if (typeof accessToken !== 'string' || accessToken === '') {
    throw tokenError(
      'invalid_token_response',
      'the token endpoint answered no access token'
    );
  }
  if (typeof tokenType !== 'string' || tokenType.toLowerCase() !== 'dpop') {
    // The admin API takes DPoP-bound tokens only; never send one that is not.
    throw tokenError(
      'invalid_token_response',
      'the token endpoint answered a token that is not bound to the DPoP key'
    );
  }
  const lifetimeMs =
    (typeof expiresIn === 'number' && expiresIn > 0 ? expiresIn : 60) * 1000;
  const now = Date.now();
  return {
    accessToken,
    expiresAt: now + lifetimeMs,
    renewAt: now + lifetimeMs - Math.min(RENEWAL_MARGIN_MS, lifetimeMs / 2),
  };
}

/**
 * The token source of an {@link AccessTokenAuth}: the token it is given, or
 * what its function answers within the client's time limit. Nothing is
 * cached, so a function that refreshes the token is asked each time.
 */
function heldTokenSourceOf(
  auth: AccessTokenAuth,
  timeoutMs: number
): TokenSource {
  const given = auth.accessToken;
  if (
    typeof given !== 'function' &&
    (typeof given !== 'string' || given === '')
  ) {
    throw new AdminConfigurationError(
      'invalid_config',
      'auth.accessToken is a token or a function that answers one'
    );
  }
  return {
    async current() {
      const token =
        typeof given === 'function'
          ? await answerWithin(
              given,
              timeoutMs,
              'access_token_timeout',
              `auth.accessToken gave no access token within ${timeoutMs} ms`
            )
          : given;
      if (typeof token !== 'string' || token === '') {
        throw tokenError(
          'access_token_missing',
          'auth.accessToken gave no access token'
        );
      }
      return token;
    },
    forget: () => undefined,
  };
}

/** The admin token source of `auth`; throws an {@link AdminConfigurationError} for one that cannot work. */
export function tokenSourceOf(
  auth: AdminAuth,
  context: HttpContext
): TokenSource {
  if (
    typeof auth === 'object' &&
    auth !== null &&
    auth.method === 'access_token'
  ) {
    return heldTokenSourceOf(auth, context.timeoutMs);
  }
  const { form, renewable, issued } = formSourceOf(auth, context.timeoutMs);
  const issuer = issuerOf(auth.issuer, 'auth.issuer');
  let endpoint: string | undefined;
  let held: HeldToken | undefined;
  let pending: Promise<HeldToken> | undefined;

  const request = async (
    signal: AbortSignal | undefined
  ): Promise<HeldToken> => {
    endpoint ??= await tokenEndpointOf(context, issuer, signal);
    const { response, secrets } = await sendWithProof(context, {
      method: 'POST',
      url: endpoint,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: () => form(issuer),
      ...(signal === undefined ? {} : { signal }),
    });
    const token = await heldTokenOf(response, secrets);
    issued();
    return token;
  };

  return {
    async current() {
      const now = Date.now();
      if (
        held !== undefined &&
        (now < held.renewAt || (!renewable() && now < held.expiresAt))
      ) {
        return held.accessToken;
      }
      // One request at a time: concurrent calls wait for the same token, so
      // none of their signals cancels it; each request has its time limit.
      pending ??= request(undefined).finally(() => {
        pending = undefined;
      });
      held = await pending;
      return held.accessToken;
    },
    forget(token) {
      if (held?.accessToken === token) held = undefined;
    },
  };
}
