import { randomUUID } from 'node:crypto';

import { CliError } from '../errors';
import type { Runtime } from '../runtime';
import { printable } from '../text';
import type { DpopKey } from './dpop';
import { type NonceStore, REQUEST_TIMEOUT_MS, sendWithProof } from './http';
import { signJws } from './jws';
import { readServiceAccountKey, type ServiceAccountKey } from './key-file';
import { type Credentials, isLoopback } from './options';

/**
 * THE ADMIN TOKEN (#520, #522, #526): a short-lived, DPoP-bound access token
 * for the admin API's audience, from the token endpoint of the operator
 * realm's issuer. The CLI gets it one of two ways:
 *
 * - **A service account's key** (`private_key_jwt`, RFC 7523): a
 *   `client_credentials` request authenticated by an assertion the key
 *   signs, `iss` and `sub` the client, `aud` the issuer, a minute of life.
 *   It can be asked again when the token expires.
 * - **A workload token** (RFC 8693): a CI platform's token, exchanged for the
 *   admin token of the service account the operator realm's
 *   `admin.workloadIssuers` maps it to. A workload token is exchanged once,
 *   so this token cannot be renewed: a run that outlives it ends.
 *
 * Both requests carry a proof of the run's DPoP key, which the token is
 * bound to. The token endpoint is the one the issuer's discovery document
 * names, and the document must name the issuer exactly (RFC 8414 §3.3).
 */

/** The admin API's audience, the only `resource` an admin token is issued for. */
export const ADMIN_AUDIENCE = 'urn:qauth:aud:admin:v1-rc.0';

const CLIENT_ASSERTION_TYPE =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

/** How long a client assertion lives, in seconds: the server takes at most five minutes. */
const ASSERTION_LIFETIME_SECONDS = 60;

/** An admin token and when to stop using it. */
export interface AdminToken {
  readonly accessToken: string;
  /** Epoch milliseconds after which the token is not sent any more. */
  readonly expiresAt: number;
}

/** Where admin tokens come from, for one run. */
export interface TokenSource {
  /** Whether {@link TokenSource.acquire} may be called again once a token expires. */
  readonly renewable: boolean;
  acquire(): Promise<AdminToken>;
}

/** What the token sources share. */
export interface TokenSourceContext {
  readonly runtime: Runtime;
  readonly issuer: string;
  readonly dpop: DpopKey;
  readonly nonces: NonceStore;
  /** The admin scopes the command needs, space-separated. */
  readonly scope: string;
}

/** A URL the CLI may send a credential to: https, or http on this machine. */
function isSafeEndpoint(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' ||
      (url.protocol === 'http:' && isLoopback(url.hostname))
    );
  } catch {
    return false;
  }
}

/** The token endpoint the issuer's discovery document names. */
async function tokenEndpointOf(
  runtime: Runtime,
  issuer: string
): Promise<string> {
  const url = `${issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
  let response: Response;
  try {
    response = await runtime.fetch(url, {
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    throw new CliError(
      `The issuer's discovery document, ${url}, could not be fetched.`
    );
  }
  let document: { issuer?: unknown; token_endpoint?: unknown };
  try {
    document = (await response.json()) as typeof document;
  } catch {
    document = {};
  }
  if (!response.ok || typeof document !== 'object' || document === null) {
    throw new CliError(
      `The issuer's discovery document, ${url}, answered HTTP ${response.status}.`
    );
  }
  if (document.issuer !== issuer) {
    throw new CliError(
      `The discovery document at ${url} names another issuer: give the issuer exactly as the operator realm's discovery document names it.`
    );
  }
  const endpoint = document.token_endpoint;
  if (typeof endpoint !== 'string' || !isSafeEndpoint(endpoint)) {
    throw new CliError(
      `The discovery document at ${url} names no https token endpoint.`
    );
  }
  return endpoint;
}

/** The answer of the token endpoint: an admin token, or the error the endpoint gave. */
async function tokenOf(
  runtime: Runtime,
  response: Response,
  what: string
): Promise<AdminToken> {
  let body: Record<string, unknown> = {};
  try {
    const parsed: unknown = await response.json();
    if (typeof parsed === 'object' && parsed !== null)
      body = parsed as Record<string, unknown>;
  } catch {
    // Reported below by the status.
  }
  if (!response.ok) {
    const error =
      typeof body['error'] === 'string'
        ? body['error']
        : `HTTP ${response.status}`;
    const description =
      typeof body['error_description'] === 'string'
        ? `: ${body['error_description']}`
        : '';
    throw new CliError(
      printable(`The token endpoint refused ${what} (${error})${description}.`)
    );
  }
  const accessToken = body['access_token'];
  const tokenType = body['token_type'];
  const expiresIn = body['expires_in'];
  if (typeof accessToken !== 'string' || accessToken === '') {
    throw new CliError('The token endpoint answered no access token.');
  }
  if (typeof tokenType !== 'string' || tokenType.toLowerCase() !== 'dpop') {
    // The admin API takes DPoP-bound tokens only; a bearer token would be refused anyway.
    throw new CliError(
      'The token endpoint answered a token not bound to the DPoP key.'
    );
  }
  const lifetime =
    typeof expiresIn === 'number' && expiresIn > 0 ? expiresIn : 60;
  return { accessToken, expiresAt: runtime.now() + lifetime * 1000 };
}

/**
 * POST the form `form` makes to the issuer's token endpoint with a proof of
 * the run's key. It is made again for a retry with a DPoP nonce: the server
 * spends a client assertion's `jti` before it checks the proof.
 */
async function requestToken(
  context: TokenSourceContext,
  form: () => Record<string, string>,
  what: string
): Promise<AdminToken> {
  const endpoint = await tokenEndpointOf(context.runtime, context.issuer);
  const response = await sendWithProof(
    context.runtime,
    context.dpop,
    context.nonces,
    {
      method: 'POST',
      url: endpoint,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: () => new URLSearchParams(form()).toString(),
    }
  );
  return tokenOf(context.runtime, response, what);
}

/** A client assertion of `clientId` for `issuer`, signed with `key` (RFC 7523 §3). */
export function clientAssertion(
  key: ServiceAccountKey,
  clientId: string,
  issuer: string,
  nowMs: number
): string {
  const now = Math.floor(nowMs / 1000);
  return signJws(
    key.kid === undefined ? {} : { kid: key.kid },
    {
      iss: clientId,
      sub: clientId,
      aud: issuer,
      jti: randomUUID(),
      iat: now,
      exp: now + ASSERTION_LIFETIME_SECONDS,
    },
    key
  );
}

/** The token source for `credentials`. */
export function tokenSourceOf(
  credentials: Credentials,
  context: TokenSourceContext
): TokenSource {
  if (credentials.kind === 'workload-token') {
    let spent = false;
    return {
      renewable: false,
      acquire: async () => {
        if (spent) {
          throw new CliError(
            'The admin token expired, and a workload token is exchanged once: run the command again with a new workload token.'
          );
        }
        spent = true;
        return requestToken(
          context,
          () => ({
            grant_type: TOKEN_EXCHANGE,
            subject_token: credentials.token,
            subject_token_type: JWT_TOKEN_TYPE,
            resource: ADMIN_AUDIENCE,
            scope: context.scope,
          }),
          'the workload token'
        );
      },
    };
  }
  let key: ServiceAccountKey | undefined;
  return {
    renewable: true,
    acquire: async () => {
      const signer = (key ??= await readServiceAccountKey(
        credentials.keyFile,
        (message) => context.runtime.stderr(`${message}\n`)
      ));
      return requestToken(
        context,
        () => ({
          grant_type: 'client_credentials',
          client_id: credentials.clientId,
          client_assertion_type: CLIENT_ASSERTION_TYPE,
          client_assertion: clientAssertion(
            signer,
            credentials.clientId,
            context.issuer,
            context.runtime.now()
          ),
          scope: context.scope,
          resource: ADMIN_AUDIENCE,
        }),
        "the service account's token request"
      );
    },
  };
}
