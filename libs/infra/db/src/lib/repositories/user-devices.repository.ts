import { sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { USER_DEVICES_MAX_PER_USER, userDevices } from '../schema/user-devices';

/**
 * The browsers that signed in to each account (`user_devices`, #689): the
 * browser sign-ins record theirs, and a browser the account has no row for is
 * a new device.
 */

/** What {@link UserDevicesRepository.recordSignIn} writes. */
export interface RecordDeviceSignInInput {
  /** The realm of the user. The user must belong to it. */
  readonly realmId: string;
  readonly userId: string;
  /** SHA-256 of the browser's device id bound to the account, 64 lowercase hex digits. */
  readonly deviceHash: string;
  /** When the sign-in happened, in epoch ms on the auth server's clock. */
  readonly at: number;
}

/** The device repository (#689). */
export interface UserDevicesRepository {
  /**
   * Record a sign-in from a browser, in one transaction: `known` when the
   * account already had the browser's row, whose last-seen time moves (never
   * back), `new` when the row is added. Past
   * {@link USER_DEVICES_MAX_PER_USER} rows, adding one forgets the account's
   * least recently seen.
   *
   * @param tx - a transaction to write in, so the caller's event of a new
   *   device commits with the row; a transaction of its own when omitted
   * @throws Error from the database when the realm has no such user: the
   *   row's foreign key refuses it. A row of the same user and hash under
   *   another realm is never touched, and reads as `new`.
   */
  recordSignIn(
    input: RecordDeviceSignInInput,
    tx?: DbClient
  ): Promise<'new' | 'known'>;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * Factory for the device repository (#689).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createUserDevicesRepository(
  defaultDb: DbClient
): UserDevicesRepository {
  return {
    async recordSignIn(
      { realmId, userId, deviceHash, at },
      client = defaultDb
    ) {
      if (!SHA256_HEX.test(deviceHash)) {
        throw new TypeError(
          'user devices: the device hash is not a SHA-256 in lowercase hex'
        );
      }
      return client.transaction(async (tx) => {
        // One statement for both: `old` (Postgres 18) is NULL on the row
        // the INSERT added, and the conflict's UPDATE leaves another realm's
        // row as it is, returning nothing.
        const { rows } = await tx.execute<{ inserted: boolean }>(sql`
          insert into ${userDevices} ("realm_id", "user_id", "device_hash", "first_seen_at", "last_seen_at")
          values (${realmId}::uuid, ${userId}::uuid, ${deviceHash}, ${at}, ${at})
          on conflict ("user_id", "device_hash") do update
            set "last_seen_at" = greatest(${userDevices.lastSeenAt}, excluded."last_seen_at")
            where ${userDevices.realmId} = excluded."realm_id"
          returning (old."id" is null) as "inserted"
        `);
        const [row] = rows;
        if (row === undefined) return 'new';
        if (!row.inserted) return 'known';
        // A new row: past the cap, the account forgets the browsers it saw
        // longest ago. The new one is kept whatever its time says against
        // the others' (another node's clock may run ahead of this one's).
        await tx.execute(sql`
          delete from ${userDevices}
          where ${userDevices.id} in (
            select ${userDevices.id} from ${userDevices}
            where ${userDevices.userId} = ${userId}::uuid and ${userDevices.realmId} = ${realmId}::uuid
              and ${userDevices.deviceHash} <> ${deviceHash}
            order by ${userDevices.lastSeenAt} desc, ${userDevices.id} desc
            offset ${USER_DEVICES_MAX_PER_USER - 1}
          )
        `);
        return 'new';
      });
    },
  };
}
