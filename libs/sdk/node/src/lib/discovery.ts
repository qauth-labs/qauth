import { LoginError } from './errors.js';
import { type HttpLimits, isPlainLoopback, requestJson } from './http.js';

/**
 * The authorization server's metadata, read from its OpenID Connect
 * configuration document (openid-connect-discovery-1_0@live §4) and cached
 * for a bounded time (#598).
 */

/** The members of the metadata this SDK reads. */
export interface AuthorizationServerMetadata {
  readonly issuer: string;
  readonly authorization_endpoint: string;
  readonly token_endpoint: string;
  readonly jwks_uri?: string;
  /** Where to revoke a token (RFC 7009). */
  readonly revocation_endpoint?: string;
  /** Where to send the browser to sign out (openid-connect-rpinitiated-1_0@live §2.1). */
  readonly end_session_endpoint?: string;
  /** Whether the server sends `iss` in every authorization response (RFC 9207). */
  readonly authorization_response_iss_parameter_supported?: boolean;
  readonly code_challenge_methods_supported?: readonly string[];
  readonly id_token_signing_alg_values_supported?: readonly string[];
  readonly token_endpoint_auth_methods_supported?: readonly string[];
  /** Every other member, as the server sent it. */
  readonly [member: string]: unknown;
}

/** The document's path below the issuer (openid-connect-discovery-1_0@live §4.1). */
const CONFIGURATION_PATH = '/.well-known/openid-configuration';

/** The default and the longest time the metadata is cached, in seconds. */
export const DISCOVERY_CACHE_DEFAULT_SECONDS = 3600;
export const DISCOVERY_CACHE_MAX_SECONDS = 86_400;

/** Where the issuer's configuration document is. */
export function configurationUrl(issuer: string): string {
  // Trailing slashes dropped by a scan from the end, not a `/\/+$/` regex,
  // whose backtracking grows with the number of slashes.
  let end = issuer.length;
  while (end > 0 && issuer.charCodeAt(end - 1) === 0x2f) end -= 1;
  return `${issuer.slice(0, end)}${CONFIGURATION_PATH}`;
}

/**
 * Whether `value` is an endpoint URL the SDK may call: absolute, with no
 * fragment, `https:` unless the issuer itself is a plain-http development
 * server.
 */
export function isEndpoint(value: unknown, issuer: URL): value is string {
  if (typeof value !== 'string') return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.hash !== '' || url.username !== '' || url.password !== '')
    return false;
  // Plain http only for a development issuer on this machine, and only to this machine.
  return (
    url.protocol === 'https:' ||
    (issuer.protocol === 'http:' && isPlainLoopback(url))
  );
}

const isStringList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((entry) => typeof entry === 'string');

/** `body` as metadata of `issuer`, or a `discovery_failed` error. */
export function parseMetadata(
  body: unknown,
  issuer: string,
  requireJwks: boolean
): AuthorizationServerMetadata {
  const fail = () => new LoginError('discovery_failed');
  if (typeof body !== 'object' || body === null || Array.isArray(body))
    throw fail();
  const metadata = body as Record<string, unknown>;
  // openid-connect-discovery-1_0@live §4.3: exactly the issuer the document
  // was fetched for.
  if (metadata['issuer'] !== issuer) throw fail();
  const issuerUrl = new URL(issuer);
  if (!isEndpoint(metadata['authorization_endpoint'], issuerUrl)) throw fail();
  if (!isEndpoint(metadata['token_endpoint'], issuerUrl)) throw fail();
  if (metadata['jwks_uri'] !== undefined || requireJwks) {
    if (!isEndpoint(metadata['jwks_uri'], issuerUrl)) throw fail();
  }
  // Optional; when present, held to the same rules as the other endpoints
  // (#676): the client sends a token or an ID token hint to each.
  for (const member of ['revocation_endpoint', 'end_session_endpoint']) {
    if (
      metadata[member] !== undefined &&
      !isEndpoint(metadata[member], issuerUrl)
    )
      throw fail();
  }
  const iss = metadata['authorization_response_iss_parameter_supported'];
  if (iss !== undefined && typeof iss !== 'boolean') throw fail();
  for (const member of [
    'code_challenge_methods_supported',
    'id_token_signing_alg_values_supported',
    'token_endpoint_auth_methods_supported',
  ]) {
    if (metadata[member] !== undefined && !isStringList(metadata[member]))
      throw fail();
  }
  // A server that lists its PKCE methods and leaves out S256 would refuse
  // every request this SDK makes.
  const pkce = metadata['code_challenge_methods_supported'] as
    | string[]
    | undefined;
  if (pkce !== undefined && !pkce.includes('S256')) throw fail();
  return metadata as AuthorizationServerMetadata;
}

/**
 * One issuer's metadata: fetched on first use, kept for `ttlSeconds`, and
 * fetched once more however many callers wait for it. A failed fetch is not
 * cached, and nothing is used past its time.
 */
export class DiscoveryCache {
  #cached: { metadata: AuthorizationServerMetadata; until: number } | undefined;
  #inFlight: Promise<AuthorizationServerMetadata> | undefined;

  // Fields assigned in the constructor, not parameter properties: an app
  // that compiles this source with `erasableSyntaxOnly` (the admin console
  // does) cannot strip those.
  private readonly issuer: string;
  private readonly requireJwks: boolean;
  private readonly ttlSeconds: number;
  private readonly limits: HttpLimits;

  constructor(
    issuer: string,
    requireJwks: boolean,
    ttlSeconds: number,
    limits: HttpLimits
  ) {
    this.issuer = issuer;
    this.requireJwks = requireJwks;
    this.ttlSeconds = ttlSeconds;
    this.limits = limits;
  }

  /** The metadata, from the cache while it is fresh. */
  async get(): Promise<AuthorizationServerMetadata> {
    if (this.#cached !== undefined && Date.now() < this.#cached.until) {
      return this.#cached.metadata;
    }
    this.#inFlight ??= this.#fetch().finally(() => {
      this.#inFlight = undefined;
    });
    return this.#inFlight;
  }

  async #fetch(): Promise<AuthorizationServerMetadata> {
    const response = await requestJson(
      this.limits,
      configurationUrl(this.issuer),
      { method: 'GET', headers: { accept: 'application/json' } },
      'discovery_failed'
    );
    if (response.status !== 200) throw new LoginError('discovery_failed');
    const metadata = parseMetadata(
      response.body,
      this.issuer,
      this.requireJwks
    );
    this.#cached = { metadata, until: Date.now() + this.ttlSeconds * 1000 };
    return metadata;
  }
}
