import {
  AUTOMATIC_ROTATION_PURPOSES,
  isKeyPurpose,
  isRetirableKeyPurpose,
  type KeyPurpose,
  planKeyRetirement,
  RETIRABLE_KEY_PURPOSES,
} from '@qauth-labs/fastify-plugin-signer';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import {
  entityTagOf,
  entityTagValue,
} from '../../api-conventions/conditional-requests';
import { RealmKeyConflictError } from '../../helpers/realm-key-errors';

/**
 * One key of a realm as `keys.rotate` and `keys.retire` read it before they
 * are classified, approved and run (ADR-019 Decision 7, issue #1510): the key,
 * the realm's other keys of its purpose, the version of both, and what each
 * operation would take. Apart from what the API shows (`./keys.ts`), as the
 * operation registry loads this in every process that imports it.
 */

type Repositories = FastifyInstance['repositories'];

/** What these reads take of the server. */
export type KeyServer = Pick<FastifyInstance, 'repositories'>;

/** The admin call's transaction, or none outside a handler. */
export type KeyTransaction = Parameters<
  Repositories['realmPublicKeys']['listMetadata']
>[1];

/** One key of a realm, by its metadata alone. The times are epoch ms. */
export type RealmKeyMetadata = Awaited<
  ReturnType<Repositories['realmPublicKeys']['listMetadata']>
>[number];

/** The entity a missing key is named as. */
export const REALM_KEY_ENTITY = 'Key';

/** Whether the scheduled rotation, and so a manual one, rotates keys of `purpose`. */
export function rotates(purpose: string): purpose is KeyPurpose {
  return isKeyPurpose(purpose) && AUTOMATIC_ROTATION_PURPOSES.includes(purpose);
}

/** One key of a realm, with the realm's other keys of its purpose and scope. */
export interface RealmKeyState {
  readonly key: RealmKeyMetadata;
  /** Every key of the purpose and scope, the key itself among them, by `kid`. */
  readonly keys: readonly RealmKeyMetadata[];
}

/**
 * The key `kid` of the realm, read in `tx`.
 *
 * @throws NotFoundError when the realm holds no such key: one of another realm
 *   is not found either
 */
export async function readRealmKey(
  server: KeyServer,
  realmId: string,
  kid: string,
  tx?: KeyTransaction
): Promise<RealmKeyState> {
  const all = await server.repositories.realmPublicKeys.listMetadata(
    realmId,
    tx
  );
  const key = all.find((candidate) => candidate.kid === kid);
  if (key === undefined) throw new NotFoundError(REALM_KEY_ENTITY, kid);
  return {
    key,
    keys: all
      .filter(
        (other) =>
          other.purpose === key.purpose && other.scopeId === key.scopeId
      )
      .sort((a, b) => (a.kid < b.kid ? -1 : 1)),
  };
}

/**
 * The version of a key as `keys.rotate` and `keys.retire` meet it: the key, and
 * the state of every key of its purpose, since either operation acts on more
 * than the key it names. A key that rotates, waits or is retired meanwhile
 * moves it; time passing does not.
 */
export function realmKeyVersion({ key, keys }: RealmKeyState): string {
  return entityTagValue(
    entityTagOf([
      key.kid,
      key.purpose,
      ...keys.map((other) => [
        other.kid,
        other.status,
        other.pairId,
        other.activateAt,
      ]),
    ])
  );
}

/**
 * The active keys a rotation of the key replaces: every active key of its
 * purpose, as the key library rotates the purpose whole.
 *
 * @throws RealmKeyConflictError for a key that signs no more or not yet, and
 *   for one of a purpose that rotates with its owner or by hand
 */
export function rotatedWith({
  key,
  keys,
}: RealmKeyState): readonly RealmKeyMetadata[] {
  if (!rotates(key.purpose)) {
    throw new RealmKeyConflictError(
      `A '${key.purpose}' key is not rotated by keys.rotate: only the purposes the rotation schedule replaces are`
    );
  }
  if (key.status !== 'active') {
    throw new RealmKeyConflictError(
      `Only an active key is rotated: this one is ${key.status}. Read the realm's keys again`
    );
  }
  return keys.filter((other) => other.status === 'active');
}

/** The `next` keys of the key's purpose that wait already: a rotation answers them. */
export function waitingWith({
  keys,
}: RealmKeyState): readonly RealmKeyMetadata[] {
  return keys.filter((other) => other.status === 'next');
}

/** What a retirement of the key takes out, and since when it signed. */
export interface RetirementOutlook {
  readonly retiring: readonly RealmKeyMetadata[];
  /** Whether one of them is the active key, so a new one signs at once. */
  readonly replaced: boolean;
  /** Epoch ms; `null` when none ever signed. */
  readonly signedSince: number | null;
}

/**
 * What retiring the key now takes out.
 *
 * @throws RealmKeyConflictError for a key of a purpose no emergency
 *   retirement takes (`RETIRABLE_KEY_PURPOSES`), and for one compromised already
 */
export function retiredWith(
  { key, keys }: RealmKeyState,
  now: number
): RetirementOutlook {
  if (!isRetirableKeyPurpose(key.purpose)) {
    throw new RealmKeyConflictError(
      `Only a key that signs tokens (${RETIRABLE_KEY_PURPOSES.join(', ')}) is retired in an emergency: this one is a '${key.purpose}' key`
    );
  }
  if (key.status === 'compromised') {
    throw new RealmKeyConflictError(
      'The key is retired already: nothing it signed is accepted'
    );
  }
  const { retiring, signedSince } = planKeyRetirement(key, keys, now);
  return {
    retiring,
    signedSince,
    replaced: retiring.some((retired) => retired.status === 'active'),
  };
}
