import {
  buildPasswordCredentialData,
  EMAIL_ATTR_KEY,
  PASSWORD_PROVIDER_TYPE,
  SELF_REPORTED_SOURCE,
} from '@qauth-labs/fastify-plugin-federation';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import type { CreatedAccount, ImportAccount, ImportStore } from './import-users';

/** The parts of the server the import writes through. */
export interface ImportServer {
  readonly db: FastifyInstance['db'];
  readonly repositories: Pick<
    FastifyInstance['repositories'],
    'users' | 'userCredentials' | 'userAttributes' | 'events'
  >;
}

/** The constraint `users.create` names when an account has the id already. */
const USER_ID_CONSTRAINT = 'users_pkey';

/**
 * The user import's database (#648), in the realm `realmId`, as the
 * operating-system user `operator`.
 *
 * An account is written as a registration writes one (ADR-002): the `users`
 * row, its `password` credential, the account's primary identity, whose
 * `external_sub` is the address, and the self-reported `email` attribute.
 * Four things differ:
 *
 * - the hash is the source's, with no normalisation marker: nobody knows how
 *   the source normalised the password, so a sign-in verifies it as typed;
 * - the address is verified only when the source proved the account's primary
 *   identity (ADR-017 Decision 12). Without it the account is unclaimed;
 * - the credential records no set time, since nobody knows it;
 * - the account may keep the id it had at the source, and be disabled from the
 *   start (#1341).
 */
export function createImportStore(
  server: ImportServer,
  realmId: string,
  operator: string
): ImportStore {
  /** One account in a savepoint of its own, which undoes it when something of it is taken. */
  const createAccount = async (
    tx: Parameters<Parameters<ImportServer['db']['transaction']>[0]>[0],
    { email, passwordHash, identityProved, id, firstName, lastName, enabled }: ImportAccount
  ): Promise<CreatedAccount> => {
    try {
      return await tx.transaction(async (savepoint) => {
        const user = await server.repositories.users.create(
          { realmId, id, firstName, lastName, enabled },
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
        return { sub: user.id };
      });
    } catch (error) {
      // Its cause quotes the refused row, the hash included: never passed on.
      if (error instanceof UniqueConstraintError) {
        return { taken: error.constraint === USER_ID_CONSTRAINT ? 'id' : 'address' };
      }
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

    idsInUse: (ids) => server.repositories.users.idsInUse(realmId, ids),

    // READ COMMITTED whatever the server's default: an address another
    // transaction took is seen as taken, and the event chain's head is read
    // after its lock is held.
    create: (accounts) =>
      server.db.transaction(
        async (tx) => {
          const created: CreatedAccount[] = [];
          for (const account of accounts) created.push(await createAccount(tx, account));
          // The events last: the first takes the realm's chain lock, which
          // every admin change of the realm waits for, until the commit.
          for (const [index, { identityProved, sourceSubject }] of accounts.entries()) {
            const account = created[index];
            if (account === undefined || !('sub' in account)) continue;
            await server.repositories.events.emit(tx, {
              type: 'urn:qauth:event:user.imported:v1-rc.0',
              realm: realmId,
              actor: { type: 'operator_cli', id: operator },
              subject: { type: 'user', id: account.sub },
              data: {
                ...(sourceSubject === undefined ? {} : { sourceSubject }),
                identityProved,
              },
            });
          }
          return created;
        },
        { isolationLevel: 'read committed' }
      ),
  };
}
