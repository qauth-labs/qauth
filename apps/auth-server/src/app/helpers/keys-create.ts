import { parseArgs } from 'node:util';

import {
  createRealmKey,
  type CreateRealmKeyDependencies,
  type CreateRealmKeyInput,
  type CreateRealmKeyOptions,
} from '@qauth-labs/fastify-plugin-signer';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { RESERVED_OPERATIONS } from './admin-operations-reserved';
import type {
  HostAuditEntry,
  HostRecordTransaction,
} from './host-security-record';
import { describeKeysRetireError } from './keys-retire';

/**
 * The operator command `auth-server:keys:create` (ADR-019 Decision 9, issue
 * #485), which creates one key for a realm, purpose and algorithm on a host
 * that holds the KEK: its arguments, and the record of what it created
 * (#1842).
 *
 * The record commits with the keys, or neither does: one
 * `admin.change_applied` event per key, whose target is the key, then one row
 * of the realm's admin audit log that names every key of the run. Both name
 * the operating-system user. The events come first, the order the admin API's
 * pipeline takes the realm's two chain locks in.
 *
 * Unlike a retirement or a KEK rotation from the host
 * (`./host-security-record.ts`), a new key ends nothing and changes no key in
 * use, so it is recorded and not announced by a critical security event.
 */

export const KEYS_CREATE_USAGE = `Usage: keys:create --purpose <purpose> [--algorithm <algorithm>] [--realm <name>] [--status active|next] [--scope <id>] [--companion ML-DSA-65|ML-DSA-87]

Create one key for a realm, sealed under the KEK and stored in the realm's key store.

  --purpose    A key purpose, such as token_signing.
  --algorithm  One of the purpose's algorithms, such as RS256. Default: the purpose's default,
               which for token_signing and event_signing is the classical algorithm
               SIGNING_ALGORITHM_MODE names: EdDSA, or ES384 under an ecdsa-p384 mode.
  --realm      The realm's name. Default: DEFAULT_REALM_NAME.
  --status     active (the default) or next. A realm has one active key per purpose and
               algorithm; create a replacement as next.
  --scope      The owner of a scoped key, for a scoped purpose only.
  --companion  With hybrid signing on, the post-quantum partner of an EdDSA or ES384
               token_signing pair: ML-DSA-65 or ML-DSA-87, by default the set
               SIGNING_ALGORITHM_MODE names. A realm's partner changes by a new pair:
               create it as next, and the rotation switches to it.

Example, an RS256 signing key for an OpenID Foundation conformance run:

  pnpm nx run auth-server:keys:create --purpose=token_signing --algorithm=RS256

Example, the next pair of a realm moving to an ML-DSA-87 partner:

  pnpm nx run auth-server:keys:create --purpose=token_signing --status=next --companion=ML-DSA-87

Example, the key that signs the plain ML-DSA-65 tokens clients and resources may ask for:

  pnpm nx run auth-server:keys:create --purpose=ml_dsa_token_signing --algorithm=ML-DSA-65`;

/** Thrown for arguments the command does not take; the message ends with the usage. */
export class KeysCreateUsageError extends Error {
  constructor(problem: string) {
    super(`${problem}\n\n${KEYS_CREATE_USAGE}`);
    this.name = 'KeysCreateUsageError';
  }
}

/**
 * Read the command's arguments.
 *
 * @param argv - the arguments after the script name
 * @param defaultRealm - `DEFAULT_REALM_NAME`, used when `--realm` is absent
 * @throws KeysCreateUsageError for an unknown option, a missing `--purpose`
 *   or a `--status` other than `active` or `next`
 */
export function parseKeysCreateArguments(
  argv: readonly string[],
  defaultRealm: string
): CreateRealmKeyInput {
  let values: Record<string, string | undefined>;
  try {
    ({ values } = parseArgs({
      args: [...argv],
      options: {
        purpose: { type: 'string' },
        algorithm: { type: 'string' },
        realm: { type: 'string' },
        status: { type: 'string' },
        scope: { type: 'string' },
        companion: { type: 'string' },
      },
      strict: true,
      allowPositionals: false,
    }));
  } catch (error) {
    throw new KeysCreateUsageError(
      error instanceof Error ? error.message : String(error)
    );
  }

  const { purpose, algorithm, realm, status, scope, companion } = values;
  if (purpose === undefined || purpose.length === 0) {
    throw new KeysCreateUsageError('--purpose is required.');
  }
  if (status !== undefined && status !== 'active' && status !== 'next') {
    throw new KeysCreateUsageError(
      `--status is active or next, not "${status}".`
    );
  }
  return {
    realmName: realm ?? defaultRealm,
    purpose,
    ...(algorithm === undefined ? {} : { algorithm }),
    ...(status === undefined ? {} : { status }),
    ...(scope === undefined ? {} : { scopeId: scope }),
    ...(companion === undefined ? {} : { companion }),
  };
}

/** The operation a created key is recorded as, reserved for the admin API too. */
export const KEY_CREATE_OPERATION = 'keys.create';

/** The effects of `keys.create`, as the reserved operation ids name them. */
export const KEY_CREATE_EFFECTS = (() => {
  const reserved = RESERVED_OPERATIONS.find(
    (entry) => entry.id === KEY_CREATE_OPERATION
  );
  if (reserved === undefined)
    throw new Error(`'${KEY_CREATE_OPERATION}' is not reserved`);
  return reserved.effects;
})();

/** What a run created, as `createRealmKey` hands it to its `onCreated` step. */
type CreatedRealmKeys = Parameters<
  NonNullable<CreateRealmKeyOptions['onCreated']>
>[0];
type CreatedKey = CreatedRealmKeys['keys'][number];

type Repositories = FastifyInstance['repositories'];
/** One admin change, as the event store records it. */
type AdminEventInput = Parameters<Repositories['events']['emitAdminEvent']>[1];

/**
 * What is recorded of a key: metadata, member by member. A created key may
 * carry its public JWK and, for a webhook key, its secret; neither is read
 * here, so no private material reaches a record.
 */
function recordedKey(key: CreatedKey) {
  return {
    kid: key.kid,
    purpose: key.purpose,
    algorithm: key.algorithm,
    status: key.status,
    ...(key.scopeId === null ? {} : { scopeId: key.scopeId }),
  };
}

/** The `admin.change_applied` event of one created key, by the host's operator. */
export function keyCreatedEvent(
  realmId: string,
  key: CreatedKey,
  operatingSystemUser: string
): AdminEventInput {
  return {
    realm: realmId,
    actor: { type: 'operator_cli', id: operatingSystemUser },
    operation: KEY_CREATE_OPERATION,
    target: { type: 'key', id: key.kid },
    before: null,
    after: recordedKey(key),
  };
}

/** The admin audit row of a run: who created which keys. */
export function keysCreatedAuditEntry(
  { realmId, keys }: CreatedRealmKeys,
  operatingSystemUser: string
): HostAuditEntry {
  return {
    realmId,
    actorKind: 'host_operator',
    actorId: operatingSystemUser,
    actorRealmId: null,
    actChain: null,
    operationId: KEY_CREATE_OPERATION,
    operationClass: 'security',
    effects: KEY_CREATE_EFFECTS,
    outcome: 'succeeded',
    diff: {
      change: { before: null, after: { keys: keys.map(recordedKey) } },
      annotations: {},
    },
    approvals: [],
    requestDigest: null,
    traceId: null,
  };
}

/** Thrown when a new key could not be recorded: it was not stored either. */
export class KeysCreateRecordError extends Error {
  constructor(cause: unknown) {
    super(
      `The new key could not be recorded, so it was not stored: ${describeKeysRetireError(cause)}`,
      { cause }
    );
    this.name = 'KeysCreateRecordError';
  }
}

/** What {@link createRecordedRealmKey} creates and records with. */
export interface KeysCreateDependencies {
  /** The key library's creation, over this host's database and KEK. */
  readonly createRealmKey: (
    input: CreateRealmKeyInput,
    options: CreateRealmKeyOptions
  ) => Promise<readonly CreatedKey[]>;
  readonly events: Pick<Repositories['events'], 'emitAdminEvent'>;
  readonly adminAuditLog: Pick<
    Repositories['adminAuditLog'],
    'appendAdminAudit'
  >;
  /** The user the command runs as, as the operating system names it. */
  readonly operatingSystemUser: string;
}

/** The decorators of the process the command uses: its database plugin's. */
export interface KeysCreateHost {
  readonly db: FastifyInstance['db'];
  readonly log: Pick<FastifyBaseLogger, 'warn'>;
  readonly repositories: Pick<Repositories, 'events' | 'adminAuditLog'>;
}

/** The settings the command reads from the environment, and who runs it. */
export interface KeysCreateSettings extends Pick<
  CreateRealmKeyDependencies,
  'kekEnv' | 'enabledSignatureAlgorithms' | 'hybridSigning'
> {
  readonly operatingSystemUser: string;
}

/** The command's dependencies over a process's database plugin and this host's KEK. */
export function keysCreateDependencies(
  host: KeysCreateHost,
  settings: KeysCreateSettings
): KeysCreateDependencies {
  const { operatingSystemUser, ...keySettings } = settings;
  return {
    createRealmKey: (input, options) =>
      createRealmKey(
        {
          ...keySettings,
          db: host.db,
          warn: ({ variable, message }) => host.log.warn({ variable }, message),
        },
        input,
        options
      ),
    events: host.repositories.events,
    adminAuditLog: host.repositories.adminAuditLog,
    operatingSystemUser,
  };
}

/**
 * Create the key the operator asked for, with the rest of its hybrid set, and
 * record it in the transaction that stores it. See the module comment.
 *
 * @returns the stored keys, as `createRealmKey` returns them
 * @throws KeysCreateRecordError when the record cannot be written: no key is
 *   stored
 * @throws the errors of `createRealmKey`, with nothing stored or recorded
 */
export function createRecordedRealmKey(
  deps: KeysCreateDependencies,
  input: CreateRealmKeyInput
): Promise<readonly CreatedKey[]> {
  const { operatingSystemUser } = deps;
  return deps.createRealmKey(input, {
    onCreated: async (created, client) => {
      // The key store runs the step inside its transaction, which the event
      // log and the audit log write in.
      const tx = client as HostRecordTransaction;
      try {
        for (const key of created.keys) {
          await deps.events.emitAdminEvent(
            tx,
            keyCreatedEvent(created.realmId, key, operatingSystemUser)
          );
        }
        await deps.adminAuditLog.appendAdminAudit(
          tx,
          keysCreatedAuditEntry(created, operatingSystemUser)
        );
      } catch (error) {
        throw new KeysCreateRecordError(error);
      }
    },
  });
}
