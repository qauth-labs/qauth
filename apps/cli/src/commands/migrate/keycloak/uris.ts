import { hasUrlCredentials } from '@qauth-labs/realm-file';
import {
  redirectUriProblem,
  type RedirectUriProblemOptions,
  type RedirectUriRule,
} from '@qauth-labs/shared-validation';

import { filled, holdsOneOf } from './values';

/**
 * The URIs of a client (#1337), as Keycloak reads them and as QAuth takes
 * them. No text here quotes a URI: it may hold a secret.
 */

/** A URI QAuth can hold, or why there is none. */
export type UriOutcome =
  | { readonly uri: string }
  | { readonly problem: string };

/** A property Keycloak replaces when it reads a URL, such as `${authBaseUrl}`. */
const PLACEHOLDER = '${';

/**
 * `uri` as Keycloak resolves it (`RedirectUtils`, `ResolveRelative`): one that
 * starts with `/` is appended to `rootUrl`, as text. One that holds one of
 * `secrets`, those of the export, is not carried over.
 */
export function resolvedUri(
  uri: string,
  rootUrl: string | null | undefined,
  secrets: readonly string[]
): UriOutcome {
  let resolved = uri;
  if (uri.startsWith('/')) {
    const root = filled(rootUrl);
    if (root === undefined) {
      return {
        problem:
          'A relative URI of a client with no `rootUrl`, so it points at Keycloak itself. Give the full URI.',
      };
    }
    resolved = `${root}${uri}`;
  }
  if (resolved.includes(PLACEHOLDER)) {
    return {
      problem:
        'It holds a property only Keycloak can fill in, such as `${authBaseUrl}`. Give the full URI.',
    };
  }
  if (hasUrlCredentials(resolved)) {
    return {
      problem:
        'It carries a user name or a password, which no realm file may hold. Give the URI without them.',
    };
  }
  if (holdsOneOf(resolved, secrets)) {
    return {
      problem:
        'It holds a secret of the export, which goes in no file. Give the client another secret in Keycloak, or a URI without it.',
    };
  }
  return { uri: resolved };
}

const REDIRECT_PROBLEMS: Readonly<Record<RedirectUriRule, string>> =
  Object.freeze({
    line_break: 'It holds a tab or a line break, which no redirect URI may.',
    characters:
      'It holds a space or a character outside ASCII, which no redirect URI may.',
    unparseable: 'It is not an absolute URI.',
    fragment: 'It has a fragment (`#`), which no redirect URI may.',
    target:
      'QAuth cannot show people where it goes: its host or its scheme is not valid.',
    http_not_loopback:
      'QAuth takes `http` for this computer only, such as `localhost`. Use `https`.',
    scheme:
      'QAuth takes an app’s own scheme when it has a dot, such as `com.example.app`, or when the deployment lists it in `REDIRECT_URI_CUSTOM_SCHEMES`. List it there, then add the URI to the client.',
    response_parameter:
      'Its query holds a parameter of the authorization response, such as `code` or `state`.',
  });

/** `uri` as a client of QAuth may register it, or why not. */
export function registrableUri(
  uri: string,
  rootUrl: string | null | undefined,
  secrets: readonly string[],
  options: RedirectUriProblemOptions
): UriOutcome {
  if (uri.includes('*')) {
    return {
      problem:
        'A wildcard: QAuth matches a redirect URI exactly. List every URI the app uses. Replace the wildcard in Keycloak and convert again, or add them in realm.json.',
    };
  }
  const resolved = resolvedUri(uri, rootUrl, secrets);
  if ('problem' in resolved) return resolved;
  const problem = redirectUriProblem(resolved.uri, [], options);
  return problem === undefined
    ? resolved
    : { problem: REDIRECT_PROBLEMS[problem.rule] };
}
