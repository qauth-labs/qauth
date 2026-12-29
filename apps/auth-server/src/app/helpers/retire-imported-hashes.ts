import { buildReplacedPasswordHash } from '@qauth-labs/fastify-plugin-federation';
import {
  PBKDF2_HASH_FORMATS,
  type Pbkdf2HashFormat,
} from '@qauth-labs/fastify-plugin-password';
import type { FastifyInstance } from 'fastify';

/**
 * THE END OF AN IMPORT (`db:import-users --retire-imported-hashes`, issue
 * #1342; ADR-017 F1d and question 5).
 *
 * A first sign-in replaces an imported PBKDF2 hash with Argon2id, so the
 * accounts that still hold one are those that have not signed in since the
 * import. Once enough people have, the operator retires the rest: each hash
 * becomes one no password matches, and its person resets the password. What
 * goes with them is a hash weaker than Argon2id at rest, and the timing that
 * tells such an account from no account at all.
 *
 * Only the hash changes. The address keeps its proof, a mark the failure
 * ladder set stays, and no session ends: the password was never found to be
 * wrong, only its hash is gone.
 */

/** An account whose password is still an imported PBKDF2 hash. */
export interface ImportedHashAccount {
  /** The credential's id: the walk's order. */
  readonly id: string;
  readonly userId: string;
  readonly passwordHash: string;
}

/** What the retirement asks of the database, in one realm. */
export interface RetirementStore {
  /** The accounts after the credential `after`, in the credentials' order, at most `limit`. */
  imported(page: {
    readonly after?: string;
    readonly limit: number;
  }): Promise<readonly ImportedHashAccount[]>;
  /**
   * Retire the hashes and record each, in one transaction. The answer has the
   * format of each hash it retired: a sign-in or a reset that replaced one in
   * between keeps its own.
   */
  retire(
    accounts: readonly ImportedHashAccount[]
  ): Promise<readonly Pbkdf2HashFormat[]>;
}

/** Hashes per batch: one transaction holds the realm's event-chain lock for its last few of them. */
export const RETIREMENT_BATCH_SIZE = 100;

export interface Retirement {
  readonly store: RetirementStore;
  /** Count the hashes, and change nothing. */
  readonly dryRun: boolean;
  readonly batchSize?: number;
  /** Called with the counts so far when a batch is done, so a run that stops can say them. */
  readonly progress?: (retired: ReadonlyMap<Pbkdf2HashFormat, number>) => void;
}

/** The PBKDF2 format a stored hash names, whether or not the rest of it can be read. */
function formatOf({ passwordHash }: ImportedHashAccount): Pbkdf2HashFormat {
  const format = PBKDF2_HASH_FORMATS.find((name) =>
    passwordHash.startsWith(`$${name}$`)
  );
  if (format === undefined)
    throw new Error('a hash to retire is no PBKDF2 hash');
  return format;
}

/** Retire every PBKDF2 hash of the realm; resolves to how many, by format. */
export async function retireImportedHashes({
  store,
  dryRun,
  batchSize = RETIREMENT_BATCH_SIZE,
  progress,
}: Retirement): Promise<ReadonlyMap<Pbkdf2HashFormat, number>> {
  const counts = new Map<Pbkdf2HashFormat, number>();
  let after: string | undefined;
  for (;;) {
    const accounts = await store.imported({
      limit: batchSize,
      ...(after === undefined ? {} : { after }),
    });
    const last = accounts.at(-1);
    if (last === undefined) return counts;
    const retired = dryRun
      ? accounts.map(formatOf)
      : await store.retire(accounts);
    for (const format of retired)
      counts.set(format, (counts.get(format) ?? 0) + 1);
    progress?.(counts);
    after = last.id;
  }
}

/** The parts of the server the retirement works with. */
export interface RetirementServer {
  readonly db: FastifyInstance['db'];
  readonly passwordHasher: Pick<
    FastifyInstance['passwordHasher'],
    'unmatchableHash'
  >;
  readonly repositories: Pick<
    FastifyInstance['repositories'],
    'userCredentials' | 'events'
  >;
}

/** The retirement's database, in the realm `realmId`, as the operating-system user `operator`. */
export function createRetirementStore(
  server: RetirementServer,
  realmId: string,
  operator: string
): RetirementStore {
  return {
    imported: (page) =>
      server.repositories.userCredentials.listImportedPasswordHashes(
        realmId,
        page
      ),

    // READ COMMITTED whatever the server's default: a hash a sign-in replaced
    // is seen as replaced, and the event chain's head is read after its lock
    // is held.
    retire: (accounts) =>
      server.db.transaction(
        async (tx) => {
          const retired: {
            readonly userId: string;
            readonly format: Pbkdf2HashFormat;
          }[] = [];
          for (const account of accounts) {
            const replaced =
              await server.repositories.userCredentials.replacePasswordHash(
                realmId,
                account.userId,
                account.passwordHash,
                {
                  ...buildReplacedPasswordHash(
                    server.passwordHasher.unmatchableHash(),
                    'nfc'
                  ),
                },
                tx
              );
            if (replaced)
              retired.push({
                userId: account.userId,
                format: formatOf(account),
              });
          }
          // The events last: the first takes the realm's chain lock, which
          // every admin change of the realm waits for, until the commit.
          for (const { userId, format } of retired) {
            await server.repositories.events.emit(tx, {
              type: 'urn:qauth:event:user.imported_password_retired:v1-rc.0',
              realm: realmId,
              actor: { type: 'operator_cli', id: operator },
              subject: { type: 'user', id: userId },
              data: { format },
            });
          }
          return retired.map(({ format }) => format);
        },
        { isolationLevel: 'read committed' }
      ),
  };
}
