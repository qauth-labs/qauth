import {
  redirectUriProblem,
  type RedirectUriProblemOptions,
  type RedirectUriRule,
} from '@qauth-labs/shared-validation';

import { filled, holdsCredentials, holdsOneOf } from './values';

/**
 * The URIs of a client (#1337), as Keycloak reads them and as QAuth takes
 * them. No text here quotes a URI: it may hold a secret.
 */

/** A URI QAuth can hold, or why there is none. */
export type UriOutcome = { readonly uri: string } | UriProblem;

/** Why QAuth cannot hold a URI. */
export interface UriProblem {
  /** The reason, for the client's part of the report. */
  readonly problem: string;
  /**
   * Set for a URI that no file may hold: the reason, for the realm's part.
   * `problem` then says only that the value was withheld, since the client's
   * part goes to the people who run the app (#1872).
   */
  readonly withheld?: string;
}

/** A property Keycloak replaces when it reads a URL, such as `${authBaseUrl}`. */
const PLACEHOLDER = '${';

/**
 * `uri` as Keycloak resolves it (`RedirectUtils`, `ResolveRelative`): one that
 * starts with `/` is appended to `rootUrl`, as text. Without one it stays as it is.
 */
const resolve = (uri: string, rootUrl: string | null | undefined): string =>
  uri.startsWith('/') ? `${filled(rootUrl) ?? ''}${uri}` : uri;

/**
 * Why no file may hold `resolved`, if none may: it holds a user name or a
 * password, or one of `secrets`, those of the export. This comes before every
 * other reason, since the report withholds such a value in any case.
 */
function withheldProblem(
  resolved: string,
  secrets: readonly string[]
): UriProblem | undefined {
  const withheld = holdsCredentials(resolved)
    ? 'This address, or the `rootUrl` before it, has a user name or a password, which no file may hold. The client’s part of the report says only that it was withheld. Give the client an address without them in Keycloak and convert again.'
    : holdsOneOf(resolved, secrets)
      ? 'This address, or the `rootUrl` before it, holds a secret of the export, which goes in no file. The client’s part of the report says only that it was withheld. Change the secret in Keycloak, or take it out of the address, and convert again.'
      : undefined;
  return withheld === undefined
    ? undefined
    : {
        problem:
          'The value was withheld, because no file may hold it. The realm’s part of the report says why, to whoever runs the migration.',
        withheld,
      };
}

/** `uri` as Keycloak resolves it, or why it is not carried over. */
export function resolvedUri(
  uri: string,
  rootUrl: string | null | undefined,
  secrets: readonly string[]
): UriOutcome {
  const resolved = resolve(uri, rootUrl);
  const withheld = withheldProblem(resolved, secrets);
  if (withheld !== undefined) return withheld;
  if (uri.startsWith('/') && filled(rootUrl) === undefined) {
    return {
      problem:
        'A relative URI of a client with no `rootUrl`, so it points at Keycloak itself. Give the full URI.',
    };
  }
  if (resolved.includes(PLACEHOLDER)) {
    return {
      problem:
        'It holds a property only Keycloak can fill in, such as `${authBaseUrl}`. Give the full URI.',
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
  const withheld = withheldProblem(resolve(uri, rootUrl), secrets);
  if (withheld !== undefined) return withheld;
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
