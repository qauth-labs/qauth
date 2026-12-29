import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';
import type { DbClient } from '@qauth-labs/infra-db';
import type { KeyRotationDays, KidDenylistView } from '@qauth-labs/server-keys';
import type { KekEnv } from '@qauth-labs/server-keys/custody';
import type { FastifyPluginOptions } from 'fastify';

import type { RealmKeysBootSettings } from './lib/realm-keys';

export type {
  EnvironmentKeySettings,
  EnvironmentKeySource,
} from '@qauth-labs/server-keys/custody';

/** Options of `signerPlugin`. */
export interface SignerPluginOptions extends FastifyPluginOptions {
  /**
   * The database the keys and realms are read from, usually `fastify.db` of
   * `@qauth-labs/fastify-plugin-db`. The signer only reads it.
   */
  db: DbClient;
  /**
   * The KEK provider's settings: `KEK_PROVIDER`, `KEK`, `KEK_PATH`,
   * `KEK_PREVIOUS`, `KEK_PREVIOUS_PATH`, an adapter's own variables and
   * `NODE_ENV`. Usually `process.env`.
   */
  kekEnv: KekEnv;
  /** `cryptoEnv.enabledSignatureAlgorithms` (`SIGNING_ALGORITHM_MODE`). */
  enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
  /** `HYBRID_SIGNING_ENABLED`. */
  hybridSigning: boolean;
  /**
   * `PQC_HBS_SIGNING_THREADS` (#1248): the threads of the pool that makes the
   * hash-based (SLH-DSA-SHA2-128f) signatures of hybrid tokens. The pool runs
   * with hybrid signing on alone, and starts its threads at its first
   * signature. Defaults to 1.
   */
  hashBasedSigningThreads?: number;
  /** The most unwrapped keys the signer holds at once. */
  keyCacheSize?: number;
  /** How long the signer trusts a key lookup before it reads the store again, in ms. */
  refreshIntervalMs?: number;
  /**
   * Run the key boot step for this realm when the server is ready (#485):
   * import the keys the deployment configured in variables, create the
   * standard keys the realm lacks, and log a warning per key variable still
   * set. Absent: the plugin reads nothing at boot, as for a boot with no
   * database.
   */
  realmKeysBoot?: RealmKeysBootSettings;
  /**
   * The windows of the scheduled key rotation (#542), in days:
   * `KEY_ROTATION_PERIOD_DAYS`, `KEY_PREPUBLISH_DAYS` and
   * `KEY_RETIRED_RETENTION_DAYS`. Defaults to 90, 7 and 14.
   */
  keyRotation?: KeyRotationDays;
  /**
   * The node's copy of the `kid` denylist (#551, `createKidDenylist`). The
   * signer then drops every key list it cached when the denylist changes,
   * and never signs with, verifies with or publishes a denied key, so an
   * emergency retirement reaches it on the next call rather than a refresh
   * interval later.
   */
  keyDenylist?: KidDenylistView;
}
