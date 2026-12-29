import type { DbClient } from '@qauth-labs/infra-db';
import type { RealmKeysBootResult } from '@qauth-labs/server-keys/custody';
import type { FastifyBaseLogger } from 'fastify';

import { bootRealmKeysByName, type RealmKeysDependencies } from './realm-keys';

/**
 * THE KEYS OF A NEW REALM, as the admin API creates one (ADR-019 Decisions 1,
 * 9 and 11, issue #694): a realm created by the admin, or a live realm's
 * paired sandbox, gets its standard keys in the transaction that creates it,
 * so the realm and its keys commit together, or neither does.
 *
 * The keys are those the key boot step (#485) gives a realm with no key
 * variables: token signing (with RS256, as a fresh realm gets), the session
 * cookie, event signing and data at rest, each generated here and sealed
 * under this signer's KEK. None is imported from the environment, which
 * configures the default realm's keys alone, and none is copied from another
 * realm: a sandbox's keys are its own.
 *
 * It runs where the KEK is, in the signer's wiring; a process that does not
 * hold the signer role decorates `realmKeyProvisioning` as `null`, and the
 * admin API's realm creation answers 503 there.
 */
export interface RealmKeyProvisioning {
  /**
   * Give the realm named `realmName` its standard keys in `tx`, the
   * transaction that created it.
   *
   * @throws Error when `tx` holds no realm of that name
   */
  provision(realmName: string, tx: DbClient): Promise<RealmKeysBootResult>;
}

/** Build {@link RealmKeyProvisioning} over the signer's KEK and algorithms. */
export function createRealmKeyProvisioning(
  deps: Omit<RealmKeysDependencies, 'db'> & {
    readonly log: Pick<FastifyBaseLogger, 'info' | 'warn'>;
  }
): RealmKeyProvisioning {
  return {
    provision: (realmName, tx) =>
      bootRealmKeysByName(
        { ...deps, db: tx },
        { realmName, environmentKeys: {} }
      ),
  };
}
