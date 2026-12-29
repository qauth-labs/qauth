/**
 * The parameters of an authorization response, which a redirect URI's query
 * must not carry (#929).
 *
 * OAuth 2.1 (draft-ietf-oauth-v2-1@17 §2.3): "The query string component MUST
 * NOT include any parameters defined for use in the authorization response."
 * The authorization server adds those parameters to the redirect URI's query,
 * keeping what the query already holds: `code`, `state` and `iss` on success
 * (§4.1.2), `error`, `error_description`, `error_uri`, `state` and `iss` on an
 * error (§4.1.2.1). A registered URI that already carries one makes the
 * response ambiguous. QAuth replaces a parameter it sends (`buildRedirectUrl`
 * in the auth server), but one it does not send stays: a registered `error`
 * beside the `code` of a success, or a registered `state` in the answer to a
 * request that sent none. The client may read either.
 *
 * The same rule serves every registration path (dynamic registration, the
 * developer and admin APIs, CIMD documents, the operator's seed manifest and
 * the system client's provisioner) and the operator's listing of stored
 * clients that hold such a URI.
 */

/** The parameters of an authorization response, success and error alike. */
export const AUTHORIZATION_RESPONSE_PARAMETERS = [
  'code',
  'state',
  'iss',
  'error',
  'error_description',
  'error_uri',
] as const;

/** One of {@link AUTHORIZATION_RESPONSE_PARAMETERS}. */
export type AuthorizationResponseParameter =
  (typeof AUTHORIZATION_RESPONSE_PARAMETERS)[number];

const RESPONSE_PARAMETERS: ReadonlySet<string> = new Set(
  AUTHORIZATION_RESPONSE_PARAMETERS
);

function isResponseParameter(
  name: string
): name is AuthorizationResponseParameter {
  return RESPONSE_PARAMETERS.has(name);
}

/**
 * The first authorization response parameter a redirect URI's query carries,
 * named as a client reads it from the response: percent-decoded, with a value
 * or without one (`?code=x`, `?code`, `?%63ode=x`). A name is matched
 * exactly, so `CODE` or `codes` is another parameter.
 *
 * @returns `undefined` when the query carries none of them, and when the URI
 * does not parse, which every registration path refuses by its own rule.
 */
export function authorizationResponseParameterIn(
  redirectUri: string
): AuthorizationResponseParameter | undefined {
  let url: URL;
  try {
    url = new URL(redirectUri);
  } catch {
    return undefined;
  }
  for (const name of url.searchParams.keys()) {
    if (isResponseParameter(name)) return name;
  }
  return undefined;
}
