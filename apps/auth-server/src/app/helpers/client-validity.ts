/**
 * WHETHER A CLIENT STILL ACCEPTS A CREDENTIAL IT WAS ISSUED (#1111).
 *
 * An operator's suspension of a client is a cut-off (ADR-012, as amended
 * 2026-10-19): while it lasts the client obtains nothing and authenticates
 * nowhere, and what it was issued before it stays refused once the
 * suspension is lifted. `oauth_clients.not_valid_before` holds when the
 * client was last suspended (migration 0085), however it was suspended: the
 * `db:suspend-oauth-client` tool, the admin API's `clients.disable` or an
 * `UPDATE` by hand. It moves to the commit of the suspending transaction, and
 * lifting the suspension never clears it.
 *
 * Each place that accepts a credential issued to a client asks
 * {@link clientCredentialRefusal} with that client and the credential's issue
 * time, beside `accountCredentialRefusal` for the credential's user (#748):
 * an authorization code, a refresh token (by its family's start), an access
 * token (by its `iat`, through {@link tokenClientRefusal} where the client is
 * not loaded yet) and an admin's act session. A browser session is the
 * account's, not a client's, and a client's suspension does not end it.
 *
 * The issue times come from the clocks and precisions `account-validity.ts`
 * describes, and the same margin, {@link NOT_VALID_BEFORE_MARGIN_MS}, covers
 * them: a credential issued up to a second after the suspension, an access
 * token up to two, counts as issued before it. That costs nothing: a
 * suspended client is issued nothing, so only a credential issued within
 * those seconds after the suspension lifted is refused too.
 *
 * The owner's switch (`oauth_clients.enabled`) is a pause, not a cut-off: it
 * moves no time, and what the client held works again when it is switched
 * back on.
 */

import { isAdminActChain } from './admin-act-chain';
import { issuedBeforeDisablement, NOT_VALID_BEFORE_MARGIN_MS } from './account-validity';

export { NOT_VALID_BEFORE_MARGIN_MS };

/** What these checks read of an `oauth_clients` row. */
export interface ClientCutOff {
  /**
   * When the client was last suspended, in epoch ms; `null` when it never
   * was. Optional for the structural client shapes of older callers
   * (`OAuthClientLike`); every stored row carries it, and every repository
   * read returns it.
   */
  readonly notValidBefore?: number | null;
}

/** Why a client no longer accepts a credential it was issued. */
export type ClientCredentialRefusal = 'issued_before_client_suspension';

/**
 * Why `client` refuses a credential it was issued at `issuedAtMs` (epoch ms),
 * or `null` when it accepts it: refused when the client was suspended after
 * the credential was issued, whether the suspension lasts or was lifted. A
 * credential with no issue time counts as issued before, once the client has
 * been suspended.
 *
 * Whether the client may be used now (enabled, not suspended) is
 * `isClientUsable`'s, which client authentication asks first.
 */
export function clientCredentialRefusal(
  client: ClientCutOff,
  issuedAtMs: number | undefined
): ClientCredentialRefusal | null {
  return issuedBeforeDisablement({ notValidBefore: client.notValidBefore ?? null }, issuedAtMs)
    ? 'issued_before_client_suspension'
    : null;
}

/** How {@link tokenClientRefusal} reads a client: `repositories.oauthClients`. */
export interface ClientLookup {
  findByClientId(realmId: string, clientId: string): Promise<ClientCutOff | undefined>;
}

/** What {@link tokenClientRefusal} reads of an access token's verified claims. */
export interface TokenClientClaims {
  /** The token's `client_id` (RFC 9068 §2.2). */
  readonly clientId?: string;
  /** The token's `iat`, in whole seconds. */
  readonly iat?: number;
  /** The token's `act` chain. */
  readonly act?: unknown;
}

/**
 * Why the client an access token was issued to refuses it, or `null` (see
 * {@link clientCredentialRefusal}). The client is the token's `client_id` in
 * `realmId`, the realm that issued the token, read only when `known` is not
 * that client already.
 *
 * Not refused here:
 *
 * - a token whose `act` chain names an admin (#523): it was issued to the
 *   admin's client, in the admin's realm, and the act-chain check reads that
 *   client against the act session (`admin-access.ts`);
 * - a token whose client the realm no longer holds: deleting a client
 *   removes its codes and refresh tokens, and its access tokens are left to
 *   expire, as before;
 * - a token with no `client_id`, which this server does not issue.
 */
export async function tokenClientRefusal(
  oauthClients: ClientLookup,
  realmId: string,
  claims: TokenClientClaims,
  known?: ClientCutOff & { readonly clientId: string }
): Promise<ClientCredentialRefusal | null> {
  const { clientId } = claims;
  if (typeof clientId !== 'string' || clientId.length === 0) return null;
  if (isAdminActChain(claims.act as Parameters<typeof isAdminActChain>[0])) return null;
  const client =
    known !== undefined && known.clientId === clientId
      ? known
      : await oauthClients.findByClientId(realmId, clientId);
  if (client === undefined || client === null) return null;
  return clientCredentialRefusal(
    client,
    typeof claims.iat === 'number' && Number.isFinite(claims.iat) ? claims.iat * 1000 : undefined
  );
}
