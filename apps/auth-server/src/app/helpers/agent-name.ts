import { realmIssuerHost, type RealmUrlSource } from './realm-url';

/**
 * The name of an agent outside its realm: `handle@issuer-host` (ADR-016 §5,
 * #1666). A handle is unique in its realm alone, and anybody can run a QAuth of
 * their own with an agent of the same handle, so the host says whose it is.
 *
 * Every handle that leaves QAuth goes through here. Inside its realm, such as on
 * the consent screen and in the account console, the bare handle is shown.
 *
 * @throws Error when the realm has no issuer, as `realmIssuer` does
 */
export function agentNameOf(realm: RealmUrlSource, handle: string): string {
  return `${handle}@${realmIssuerHost(realm)}`;
}
