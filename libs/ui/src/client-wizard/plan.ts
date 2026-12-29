import {
  type AppType,
  type ClientEnvironment,
  isSecretMethod,
  profileOf,
  type RedirectForm,
  type TokenEndpointAuthMethod,
  type WizardGrantType,
} from './app-types';

/**
 * What the surface that shows the wizard lets the person set, and what the realm allows
 * (ADR-008). The developer portal's developer API sets none of the operator's settings, so a
 * developer's client starts in production with DPoP, the agent flag and its keys left to the
 * realm's admin; the admin console sets them all, within the realm's environment ceiling.
 */
export interface AppHost {
  /**
   * The environments a new client may take, laxest first: those within the realm's ceiling
   * (`environmentsWithin`). The strictest is the default; with one, it is shown, not asked.
   */
  readonly environments: readonly ClientEnvironment[];
  /** Whether this surface sets DPoP-bound access tokens. */
  readonly setsDpop: boolean;
  /** Whether this surface marks an agent client (`is_agent`). */
  readonly setsAgent: boolean;
  /** Whether this surface registers a `private_key_jwt` client's public keys (a JWKS URL). */
  readonly setsKeys: boolean;
}

/** The details step's fields, as typed: the lists one entry per line. */
export interface AppDetails {
  readonly name: string;
  readonly description: string;
  readonly redirectUris: string;
  readonly scopes: string;
  readonly authMethod: TokenEndpointAuthMethod;
  readonly environment: ClientEnvironment;
  readonly dpop: boolean;
  readonly jwksUri: string;
}

/** Bounds of the developer API's create (`schemas/developer-api.ts`), checked before the call. */
export const DETAILS_LIMITS = Object.freeze({
  name: 255,
  description: 2000,
  redirectUris: 20,
  redirectUri: 2000,
  scopes: 100,
  scope: 255,
});

/** A field of the details step that can be wrong. */
export type DetailsField =
  | 'name'
  | 'description'
  | 'redirectUris'
  | 'scopes'
  | 'jwksUri';

/** Why a field is wrong; each has a message of its own (`ui.client-wizard.problem.*`). */
export type DetailsProblemCode =
  | 'name-required'
  | 'name-too-long'
  | 'description-too-long'
  | 'redirect-required'
  | 'redirect-too-many'
  | 'redirect-too-long'
  | 'redirect-invalid'
  | 'redirect-fragment'
  | 'redirect-https'
  | 'redirect-loopback'
  | 'redirect-native'
  | 'scopes-required'
  | 'scopes-too-many'
  | 'scope-too-long'
  | 'jwks-uri-required'
  | 'jwks-uri';

export interface DetailsProblem {
  readonly field: DetailsField;
  readonly code: DetailsProblemCode;
  /** The redirect URI the problem is about, when it is about one. */
  readonly uri?: string;
}

/** What the realm's admin sets for a client this surface cannot set, and the wizard names. */
export type AdminSetting = 'dpop' | 'agent' | 'keys';

/**
 * The client the wizard creates: the members a create takes, named as the admin API names them.
 * The developer portal sends the ones its developer API takes; the realm's admin sets the rest
 * (`forTheAdmin`).
 */
export interface ClientPlan {
  readonly type: AppType;
  readonly name: string;
  readonly description: string | null;
  readonly redirectUris: readonly string[];
  readonly scopes: readonly string[];
  readonly grantTypes: readonly WizardGrantType[];
  /** `code` with the authorization code grant, none without it. */
  readonly responseTypes: readonly 'code'[];
  readonly tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  /** Always true: QAuth requires PKCE (S256) of every client that signs users in. */
  readonly requirePkce: true;
  readonly dpopBoundAccessTokens: boolean;
  readonly environment: ClientEnvironment;
  readonly isAgent: boolean;
  /** A `private_key_jwt` client's JWKS URL, when this surface registers it and one was given. */
  readonly jwksUri: string | null;
  /** What the answer asks for that this surface leaves to the realm's admin. */
  readonly forTheAdmin: readonly AdminSetting[];
}

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '[::1]',
]);

/** The entries of a list typed one per line, trimmed, empty lines and repeats dropped. */
export function linesOf(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0)
    ),
  ];
}

/** The scopes typed with spaces, commas or line breaks between them, repeats dropped. */
export function scopesOf(raw: string): string[] {
  return [...new Set(raw.split(/[\s,]+/).filter((scope) => scope.length > 0))];
}

/** The details step's first values for an answer: the profile's defaults on this surface. */
export function detailsFor(type: AppType, host: AppHost): AppDetails {
  const profile = profileOf(type);
  return {
    name: '',
    description: '',
    redirectUris: '',
    scopes: (profile?.scopes ?? []).join(' '),
    authMethod: profile?.authMethods[0] ?? 'none',
    environment: strictestOf(host.environments),
    dpop: profile !== null && profile.dpop !== 'off',
    jwksUri: '',
  };
}

/** The strictest of `environments`, production when none is listed (fail-safe, ADR-008). */
function strictestOf(
  environments: readonly ClientEnvironment[]
): ClientEnvironment {
  return environments.at(-1) ?? 'production';
}

/**
 * Why `uri` is not a redirect URI of `form` for a client in `environment`, or `undefined` when it
 * is one. Advisory: the server checks every redirect URI again (its own rules may be stricter,
 * never laxer than these for the browser-based forms).
 *
 * - Every form: an absolute URI with no fragment (OAuth 2.1).
 * - `web`: `https`, or a loopback `http` URL for a development client: a production or staging
 *   client's browser-based app is served over `https`. The rule is #603's, stricter than the
 *   server's: under ADR-008's loopback carve-out the server accepts a loopback URL in every
 *   environment that enforces PKCE, and the full form registers one.
 * - `native`: a private-use scheme named after a domain (RFC 8252 §7.1), a loopback `http` URL
 *   (§7.3) in any environment, as ADR-008's loopback carve-out allows, or `https` (§7.2).
 */
export function redirectUriProblem(
  uri: string,
  form: RedirectForm,
  environment: ClientEnvironment
): DetailsProblemCode | undefined {
  if (uri.length > DETAILS_LIMITS.redirectUri) return 'redirect-too-long';
  if (/[\s]/.test(uri) || !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(uri))
    return 'redirect-invalid';
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return 'redirect-invalid';
  }
  if (uri.includes('#')) return 'redirect-fragment';
  const loopback =
    url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
  if (form === 'native') {
    if (url.protocol === 'https:' && url.hostname !== '') return undefined;
    if (loopback) return undefined;
    if (url.protocol === 'http:') return 'redirect-native';
    // A private-use scheme: a reverse domain name, so it holds a period.
    return url.protocol.includes('.') ? undefined : 'redirect-native';
  }
  if (url.protocol === 'https:' && url.hostname !== '') return undefined;
  if (loopback)
    return environment === 'development' ? undefined : 'redirect-loopback';
  return 'redirect-https';
}

/** What is wrong with the details of an answer, one problem per field at most; empty when nothing. */
export function detailsProblems(
  type: AppType,
  details: AppDetails,
  host: AppHost
): DetailsProblem[] {
  const profile = profileOf(type);
  if (profile === null) return [];
  const problems: DetailsProblem[] = [];
  const name = details.name.trim();
  if (name.length === 0)
    problems.push({ field: 'name', code: 'name-required' });
  else if (name.length > DETAILS_LIMITS.name)
    problems.push({ field: 'name', code: 'name-too-long' });
  if (details.description.trim().length > DETAILS_LIMITS.description) {
    problems.push({ field: 'description', code: 'description-too-long' });
  }

  if (profile.redirectForm !== 'none') {
    const uris = linesOf(details.redirectUris);
    if (uris.length === 0) {
      problems.push({ field: 'redirectUris', code: 'redirect-required' });
    } else if (uris.length > DETAILS_LIMITS.redirectUris) {
      problems.push({ field: 'redirectUris', code: 'redirect-too-many' });
    } else {
      const environment = environmentOf(details, host);
      for (const uri of uris) {
        const code = redirectUriProblem(uri, profile.redirectForm, environment);
        if (code !== undefined) {
          problems.push({ field: 'redirectUris', code, uri });
          break;
        }
      }
    }
  }

  const scopes = scopesOf(details.scopes);
  if (
    scopes.length === 0 &&
    profile.grantTypes.includes('client_credentials')
  ) {
    // A client credentials token carries only the client's own scopes, and the server issues
    // none without one (`scope_required`): a machine client with none could never get a token.
    problems.push({ field: 'scopes', code: 'scopes-required' });
  } else if (scopes.length > DETAILS_LIMITS.scopes) {
    problems.push({ field: 'scopes', code: 'scopes-too-many' });
  } else if (scopes.some((scope) => scope.length > DETAILS_LIMITS.scope)) {
    problems.push({ field: 'scopes', code: 'scope-too-long' });
  }

  const jwksUri = details.jwksUri.trim();
  if (keysAsked(type, details, host) && jwksUri.length === 0) {
    // The admin API registers a private_key_jwt client only with its keys (RFC 7591 §2).
    problems.push({ field: 'jwksUri', code: 'jwks-uri-required' });
  } else if (keysAsked(type, details, host)) {
    let url: URL | undefined;
    try {
      url = new URL(jwksUri);
    } catch {
      url = undefined;
    }
    if (
      url === undefined ||
      url.protocol !== 'https:' ||
      jwksUri.includes('#')
    ) {
      problems.push({ field: 'jwksUri', code: 'jwks-uri' });
    }
  }
  return problems;
}

/** The method the details name, or the answer's default when they name one it does not offer. */
export function authMethodOf(
  type: AppType,
  details: AppDetails
): TokenEndpointAuthMethod {
  const methods = profileOf(type)?.authMethods ?? ['none'];
  return methods.includes(details.authMethod)
    ? details.authMethod
    : (methods[0] ?? 'none');
}

/** The environment the details name, or the strictest the host allows when they name another. */
export function environmentOf(
  details: AppDetails,
  host: AppHost
): ClientEnvironment {
  return host.environments.includes(details.environment)
    ? details.environment
    : strictestOf(host.environments);
}

/**
 * Whether the details step asks for a JWKS URL, and needs one: a `private_key_jwt` client on a
 * surface that registers keys.
 */
export function keysAsked(
  type: AppType,
  details: AppDetails,
  host: AppHost
): boolean {
  return host.setsKeys && authMethodOf(type, details) === 'private_key_jwt';
}

/**
 * The client the answer and its details make, or `undefined` for an answer that makes none (an
 * MCP server). Call it once {@link detailsProblems} is empty.
 */
export function planOf(
  type: AppType,
  details: AppDetails,
  host: AppHost
): ClientPlan | undefined {
  const profile = profileOf(type);
  if (profile === null) return undefined;
  const method = authMethodOf(type, details);
  const description = details.description.trim();
  const jwksUri = details.jwksUri.trim();
  const forTheAdmin: AdminSetting[] = [];
  if (profile.dpop !== 'off' && !host.setsDpop) forTheAdmin.push('dpop');
  if (profile.agent && !host.setsAgent) forTheAdmin.push('agent');
  if (method === 'private_key_jwt' && !host.setsKeys) forTheAdmin.push('keys');
  return {
    type,
    name: details.name.trim(),
    description: description.length > 0 ? description : null,
    redirectUris:
      profile.redirectForm === 'none' ? [] : linesOf(details.redirectUris),
    scopes: scopesOf(details.scopes),
    grantTypes: [...profile.grantTypes],
    responseTypes: profile.grantTypes.includes('authorization_code')
      ? ['code']
      : [],
    tokenEndpointAuthMethod: method,
    requirePkce: true,
    dpopBoundAccessTokens: host.setsDpop && details.dpop,
    environment: environmentOf(details, host),
    isAgent: host.setsAgent && profile.agent,
    jwksUri:
      keysAsked(type, details, host) && jwksUri.length > 0 ? jwksUri : null,
    forTheAdmin,
  };
}

/** Whether the created client's secret, when the server answers one, is the one it authenticates with. */
export function showsSecret(
  plan: Pick<ClientPlan, 'tokenEndpointAuthMethod'>
): boolean {
  return isSecretMethod(plan.tokenEndpointAuthMethod);
}
