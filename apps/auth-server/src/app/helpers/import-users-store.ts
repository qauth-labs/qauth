import {
  buildPasswordCredentialData,
  EMAIL_ATTR_KEY,
  PASSWORD_PROVIDER_TYPE,
  SELF_REPORTED_SOURCE,
} from '@qauth-labs/fastify-plugin-federation';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import type { ImportAccount, ImportStore } from './import-users';

/** The parts of the server the import writes through. */
export interface ImportServer {
  readonly db: FastifyInstance['db'];
  readonly repositories: Pick<
    FastifyInstance['repositories'],
    'users' | 'userCredentials' | 'userAttributes' | 'events'
  >;
}

/**
 * The user import's database (#648), in the realm `realmId`, as the
 * operating-system user `operator`.
 *
 * An account is written as a registration writes one (ADR-002): the `users`
 * row, its `password` credential, the account's primary identity, whose
 * `external_sub` is the address, and the self-reported `email` attribute.
 * Three things differ:
 *
 * - the hash is the source's, with no normalisation marker: nobody knows how
 *   the source normalised the password, so a sign-in verifies it as typed;
 * - the address is verified only when the source proved the account's primary
 *   identity (ADR-017 Decision 12). Without it the account is unclaimed;
 * - the credential records no set time, since nobody knows it.
 */
export function createImportStore(
  server: ImportServer,
  realmId: string,
  operator: string
): ImportStore {
  /** One account in a savepoint of its own; `undefined` when its address was taken. */
  const createAccount = async (
    tx: Parameters<Parameters<ImportServer['db']['transaction']>[0]>[0],
    { email, passwordHash, identityProved }: ImportAccount
  ): Promise<string | undefined> => {
    try {
      return await tx.transaction(async (savepoint) => {
        const user = await server.repositories.users.create(
          { realmId },
          {
            providerType: PASSWORD_PROVIDER_TYPE,
            externalSub: email,
            credentialData: {
              ...buildPasswordCredentialData(passwordHash, identityProved, null, null),
            },
          },
          savepoint
        );
        await server.repositories.userAttributes.upsertMany(
          user.id,
          [
            {
              source: SELF_REPORTED_SOURCE,
              attrKey: EMAIL_ATTR_KEY,
              attrValue: email,
              verified: identityProved,
              expiresAt: null,
            },
          ],
          savepoint
        );
        return user.id;
      });
    } catch (error) {
      // Its cause quotes the refused row, the hash included: never passed on.
      if (error instanceof UniqueConstraintError) return undefined;
      throw error;
    }
  };

  return {
    importedAccounts: () => server.repositories.events.importedAccounts(realmId),

    holdersOf: (addresses) =>
      server.repositories.userCredentials.findHoldersByProviderSubs(
        realmId,
        PASSWORD_PROVIDER_TYPE,
        addresses
      ),

    // READ COMMITTED whatever the server's default: an address another
    // transaction took is seen as taken, and the event chain's head is read
    // after its lock is held.
    create: (accounts) =>
      server.db.transaction(
        async (tx) => {
          const subs: (string | undefined)[] = [];
          for (const account of accounts) subs.push(await createAccount(tx, account));
          // The events last: the first takes the realm's chain lock, which
          // every admin change of the realm waits for, until the commit.
          for (const [index, { identityProved, sourceSubject }] of accounts.entries()) {
            const sub = subs[index];
            if (sub === undefined) continue;
            await server.repositories.events.emit(tx, {
              type: 'urn:qauth:event:user.imported:v1-rc.0',
              realm: realmId,
              actor: { type: 'operator_cli', id: operator },
              subject: { type: 'user', id: sub },
              data: {
                ...(sourceSubject === undefined ? {} : { sourceSubject }),
                identityProved,
              },
            });
          }
          return subs;
        },
        { isolationLevel: 'read committed' }
      ),
  };
}
