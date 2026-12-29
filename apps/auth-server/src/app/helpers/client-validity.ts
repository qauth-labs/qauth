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
 * Where no client authentication runs first, as for an access token at
 * introspection, the same checks also refuse what a client still suspended
 * holds, whenever it was issued.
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

import {
  issuedBeforeDisablement,
  NOT_VALID_BEFORE_MARGIN_MS,
} from './account-validity';
import { isAdminActChain } from './admin-act-chain';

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
  /** Whether an operator suspended the client and has not lifted it. */
  readonly suspended?: boolean;
  /** When the row was made, in epoch ms: a deleted client's `client_id` may be stored again. */
  readonly createdAt?: number;
}

/**
 * Why a client no longer accepts a credential it was issued: issued before
 * its last suspension, or its client suspended now.
 */
export type ClientCredentialRefusal =
  | 'issued_before_client_suspension'
  | 'client_suspended';

/** How far the clocks of two nodes may be apart where a token's `iat` is held to its client's row. */
const CLIENT_CREATION_TOLERANCE_MS = 30_000;

/**
 * Why an access token is refused for its client: as above, or the client it
 * was issued to is gone from the realm.
 */
export type TokenClientRefusal = ClientCredentialRefusal | 'client_unknown';

/**
 * Why `client` refuses a credential it was issued at `issuedAtMs` (epoch ms),
 * or `null` when it accepts it: refused when the client was suspended after
 * the credential was issued, whether the suspension lasts or was lifted. A
 * credential with no issue time counts as issued before, once the client has
 * been suspended. A client suspended now refuses every credential, whenever
 * it was issued.
 *
 * Whether the owner switched the client off (`enabled`) is
 * `isClientUsable`'s, which client authentication asks first.
 */
export function clientCredentialRefusal(
  client: ClientCutOff,
  issuedAtMs: number | undefined
): ClientCredentialRefusal | null {
  if (
    issuedBeforeDisablement(
      { notValidBefore: client.notValidBefore ?? null },
      issuedAtMs
    )
  ) {
    return 'issued_before_client_suspension';
  }
  return client.suspended === true ? 'client_suspended' : null;
}

/**
 * Whether a token issued at `issuedAtMs` (epoch ms) is older than the row of
 * `client`: it was issued to a client of the same `client_id` that is gone.
 */
export function issuedToEarlierClient(
  client: ClientCutOff,
  issuedAtMs: number | undefined
): boolean {
  return (
    issuedAtMs !== undefined &&
    client.createdAt !== undefined &&
    issuedAtMs + CLIENT_CREATION_TOLERANCE_MS < client.createdAt
  );
}

/** How {@link tokenClientRefusal} reads a client: `repositories.oauthClients`. */
export interface ClientLookup {
  findByClientId(
    realmId: string,
    clientId: string
  ): Promise<ClientCutOff | undefined>;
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
 * A token whose client the realm no longer holds is refused
 * (`client_unknown`): the time of a suspension goes with the client's row, so
 * its deletion, by whoever may delete it, ends its access tokens as it ends
 * its codes and refresh tokens. So is a token older than the client's row: a
 * CIMD client that was deleted is stored again at its next request, under the
 * same `client_id`, and is not the client the token was issued to.
 *
 * Not refused here:
 *
 * - an admin's act-chain token (#523): its `act` names the admin's issuer and
 *   client, and its `client_id` is that client, in the admin's realm, which
 *   the act-chain check reads against the act session (`admin-access.ts`). A
 *   token with an admin in its chain issued to another client is that
 *   client's, and checked here;
 * - a token with no `client_id`, which this server does not issue.
 */
export async function tokenClientRefusal(
  oauthClients: ClientLookup,
  realmId: string,
  claims: TokenClientClaims,
  known?: ClientCutOff & { readonly clientId: string }
): Promise<TokenClientRefusal | null> {
  const { clientId } = claims;
  if (typeof clientId !== 'string' || clientId.length === 0) return null;
  if (isAdminActChainOfItsClient(clientId, claims.act)) return null;
  const client =
    known !== undefined && known.clientId === clientId
      ? known
      : await oauthClients.findByClientId(realmId, clientId);
  if (client === undefined || client === null) return 'client_unknown';
  const issuedAt =
    typeof claims.iat === 'number' && Number.isFinite(claims.iat)
      ? claims.iat * 1000
      : undefined;
  if (issuedToEarlierClient(client, issuedAt)) return 'client_unknown';
  return clientCredentialRefusal(client, issuedAt);
}

/**
 * Whether a token issued to `clientId` is an admin's act-chain token of that
 * client: its chain names an admin (`isAdminActChain`) and its outermost
 * actor names `clientId` as the admin's client, as `admin-access.ts` holds it.
 */
function isAdminActChainOfItsClient(clientId: string, act: unknown): boolean {
  if (!isAdminActChain(act as Parameters<typeof isAdminActChain>[0]))
    return false;
  return (
    typeof act === 'object' &&
    act !== null &&
    (act as { readonly client_id?: unknown }).client_id === clientId
  );
}
