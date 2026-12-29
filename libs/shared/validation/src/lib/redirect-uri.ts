import { authorizationResponseParameterIn } from './authorization-response-parameters';
import { redirectTarget } from './redirect-target';

/**
 * The redirect URI rule every source of registered redirect URIs clears:
 * Dynamic Client Registration, the management API, the seed manifest and a
 * Client ID Metadata Document (#604 moved it here from the auth server, so the
 * CIMD validator of the developer portal and the CLI applies the very rule the
 * authorization path applies).
 */

/** The hosts a plain `http` redirect URI may name (RFC 8252 §7.3). */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  '127.0.0.1',
  '[::1]',
  '::1',
  'localhost',
]);

/**
 * An RFC 8252 §7.1 private-use URI scheme: "a URI scheme based on a domain
 * name under [the app's] control, expressed in reverse order", e.g.
 * `com.example.app`. So at least two dot-separated labels, each non-empty;
 * a scheme without a period is not one. Matched against `URL.protocol`, which
 * is lower-cased and carries the trailing colon.
 */
const PRIVATE_USE_SCHEME = /^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+:$/;

/** Printable ASCII without the space: the characters an RFC 3986 URI is made of. */
const URI_CHARACTERS = /^[\x21-\x7E]*$/;

/**
 * Whether a redirect URI's scheme may receive an authorization response at
 * all: `https:`, `http:` (whose host is judged separately: loopback only), an
 * RFC 8252 §7.1 private-use scheme, or one of `allowedCustomSchemes`, the bare
 * schemes the deployment lists (`REDIRECT_URI_CUSTOM_SCHEMES`, #774) with the
 * ones it may never list already taken out by the caller. Unparseable input
 * is not allowed.
 */
export function redirectUriSchemeAllowed(
  redirectUri: string,
  allowedCustomSchemes: readonly string[]
): boolean {
  let protocol: string;
  try {
    protocol = new URL(redirectUri).protocol;
  } catch {
    return false;
  }
  if (
    protocol === 'https:' ||
    protocol === 'http:' ||
    PRIVATE_USE_SCHEME.test(protocol)
  ) {
    return true;
  }
  // `URL.protocol` is lower-cased and ends with the colon.
  return allowedCustomSchemes.includes(protocol.slice(0, -1));
}

/**
 * Which part of the redirect URI rule a URI breaks:
 *
 * - `line_break`: it holds a tab or a line break;
 * - `characters`: it holds a character outside printable ASCII, or a space;
 * - `unparseable`: it is not an absolute URI;
 * - `fragment`: it carries a fragment (RFC 6749 §3.1.2);
 * - `target`: its host is no DNS name of valid labels, IPv4 address or
 *   loopback address, or its scheme is longer than 64 characters;
 * - `http_not_loopback`: it is plain `http` to a host other than a loopback
 *   one (RFC 8252 §7.3);
 * - `scheme`: its scheme is none of `https`, `http`, a private-use scheme or a
 *   scheme the deployment lists;
 * - `response_parameter`: its query carries a parameter of the authorization
 *   response, which OAuth 2.1 forbids (draft-ietf-oauth-v2-1@17 §2.3, #929).
 */
export type RedirectUriRule =
  | 'line_break'
  | 'characters'
  | 'unparseable'
  | 'fragment'
  | 'target'
  | 'http_not_loopback'
  | 'scheme'
  | 'response_parameter';

/** A refusal of {@link redirectUriProblem}. */
export interface RedirectUriProblem {
  readonly rule: RedirectUriRule;
  /**
   * The refusal, in the words registration answers with
   * (`invalid_redirect_uri`). It may quote the URI, so it is for the client
   * that sent it and the server's log.
   */
  readonly description: string;
}

/** Options of {@link redirectUriProblem}. */
export interface RedirectUriProblemOptions {
  /**
   * Whether the URI receives an authorization response, so its query may not
   * carry one of the response's parameters: true for `redirect_uris`, false
   * for `post_logout_redirect_uris`, whose answer is not one.
   */
  readonly authorizationResponse: boolean;
}

/**
 * Why `uri` may not be registered as a redirect URI, or `undefined` when it
 * may. `allowedCustomSchemes` are the bare schemes the deployment lists
 * (#774), without any the deployment may never list. The checks run in a fixed
 * order and the first that fails is reported.
 */
export function redirectUriProblem(
  uri: string,
  allowedCustomSchemes: readonly string[],
  options: RedirectUriProblemOptions
): RedirectUriProblem | undefined {
  const formProblem = redirectUriFormProblem(uri, allowedCustomSchemes);
  if (formProblem !== undefined || !options.authorizationResponse)
    return formProblem;
  // OAuth 2.1 §2.3 (draft-ietf-oauth-v2-1@17, #929): the server adds the
  // response's parameters to this query, so one already in it makes the
  // response ambiguous.
  const responseParameter = authorizationResponseParameterIn(uri);
  if (responseParameter !== undefined) {
    return {
      rule: 'response_parameter',
      description: `redirect_uri must not carry the authorization response parameter "${responseParameter}" in its query`,
    };
  }
  return undefined;
}

/** The form a redirect URI and a post-logout redirect URI both take. */
function redirectUriFormProblem(
  uri: string,
  allowedCustomSchemes: readonly string[]
): RedirectUriProblem | undefined {
  // `new URL()` silently deletes an ASCII tab, LF or CR, so it would accept a
  // URI carrying one, and the value is stored as sent. The authorization
  // endpoint trims the requested redirect_uri and refuses one with such a
  // character inside it, so a registered URI that holds one could never match.
  if (/[\t\n\r]/.test(uri)) {
    return {
      rule: 'line_break',
      description: 'redirect_uri must not contain a tab or line break',
    };
  }
  // Checked before the parse: `new URL()` is quadratic in the distinct
  // non-ASCII characters of a host, and a registration may carry twenty URIs.
  // An RFC 3986 URI is ASCII; an IDN host is written in its `xn--` form.
  if (!URI_CHARACTERS.test(uri)) {
    return {
      rule: 'characters',
      description: 'redirect_uri must be printable ASCII',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return { rule: 'unparseable', description: `${uri} is not a valid URI` };
  }

  // RFC 6749 §3.1.2.
  if (parsed.hash && parsed.hash.length > 0) {
    return {
      rule: 'fragment',
      description: 'redirect_uri must not include a fragment',
    };
  }

  if (redirectTarget(uri) === undefined) {
    return {
      rule: 'target',
      description:
        'redirect_uri must name a DNS host of valid labels, an IPv4 address or a loopback address, or a scheme of at most 64 characters',
    };
  }

  if (parsed.protocol === 'http:') {
    if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
      return {
        rule: 'http_not_loopback',
        description:
          'http:// redirect_uri is only permitted for loopback addresses',
      };
    }
    return undefined;
  }

  if (parsed.protocol === 'https:') return undefined;

  // A private-use scheme for a native app (RFC 8252 §7.1): a reverse domain
  // name such as `com.example.app:/cb`, or a bare scheme the deployment lists
  // (#774). Any other scheme is refused, whatever it would do in a browser.
  if (redirectUriSchemeAllowed(uri, allowedCustomSchemes)) return undefined;

  return {
    rule: 'scheme',
    description: `unsupported scheme: ${parsed.protocol} (use https, http to a loopback host, or a private-use scheme such as com.example.app: per RFC 8252 §7.1)`,
  };
}
