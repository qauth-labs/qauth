/**
 * THE CLAIMS NO MAPPER WRITES (ADR-020 fork E, issue #703): the claims the
 * server sets itself. A mapper that names one is refused when it is saved
 * ({@link checkTokenMapper}) and again each time it is applied
 * ({@link applyTokenMappers}), so a list that grows in a later release also
 * stops a mapper saved before it.
 *
 * The list is the issue's (`qauth_upstream` of #1176 among them), with the
 * claims of the token builders beside it: `tree_id` (ADR-020's amendment of
 * 2026-10-19), the access token's `aud`, `client_name` and `token_use`, and
 * the other names a verifier reads to decide what a token is or whom it
 * names (`typ`, `may_act`, `s_hash`, `authorization_details`, OIDC's
 * aggregated and distributed claims, `scp`, which QAuth reads as the scopes
 * of a token with no `scope`, and `events`, which makes a token a logout
 * token or a security event). Every name QAuth reads back from a token it
 * verifies is in it, so no mapper output ever reaches a lookup of an
 * account, a session or a client. `name` is the server's too: it derives it
 * from the account's name parts, under the `profile` scope alone, and a
 * mapper would release it without that scope. `phone_number_verified` is the server's to
 * assert as `email_verified` is: QAuth verifies no phone number, so no token
 * says one is verified.
 *
 * `aud` is no exception for the audience mapper: that mapper names a
 * registered resource, never a claim, and the claim step adds the resource to
 * the access token's `aud` itself.
 *
 * Names are compared folded ({@link foldClaimName}): case, `_` and `-` do not
 * matter, so `Email`, `authTime` and `client-id` are refused too. Every name
 * of QAuth's own namespace, folded to start with `qauth` or `urn:qauth:`, is
 * reserved as well.
 */
export const RESERVED_CLAIMS = Object.freeze([
  'iss',
  'sub',
  'aud',
  'exp',
  'nbf',
  'iat',
  'jti',
  'typ',
  'token_use',
  'sid',
  'tree_id',
  'act',
  'may_act',
  'cnf',
  'client_id',
  'client_name',
  'azp',
  'scope',
  'scp',
  'authorization_details',
  'amr',
  'acr',
  'auth_time',
  'nonce',
  'at_hash',
  'c_hash',
  's_hash',
  'email',
  'email_verified',
  'name',
  'phone_number_verified',
  'events',
  '_claim_names',
  '_claim_sources',
  'qauth_upstream',
] as const);

/** One of {@link RESERVED_CLAIMS}. */
export type ReservedClaim = (typeof RESERVED_CLAIMS)[number];

/** The folded prefixes of QAuth's own claim namespace, reserved whole. */
export const RESERVED_CLAIM_PREFIXES = Object.freeze([
  'qauth',
  'urn:qauth:',
] as const);

/**
 * A claim name as the reserved list compares it: lower case, without `_` and
 * `-`, so two spellings of one name compare equal.
 */
export function foldClaimName(name: string): string {
  return name.toLowerCase().replace(/[_-]/g, '');
}

const RESERVED: ReadonlySet<string> = new Set(
  RESERVED_CLAIMS.map(foldClaimName)
);

/**
 * Whether `name`, a top-level claim name, is one the server sets itself, in
 * any spelling, or one of QAuth's own namespace.
 */
export function isReservedClaim(name: string): boolean {
  const folded = foldClaimName(name);
  return (
    RESERVED.has(folded) ||
    RESERVED_CLAIM_PREFIXES.some((prefix) => folded.startsWith(prefix))
  );
}
