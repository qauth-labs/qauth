import { DISPLAY_NAME_FIELD } from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';

import { displayNameOf } from './profile-claims';
import { profileFieldsOf } from './user-profile';

type Transaction = Parameters<FastifyInstance['repositories']['users']['findProfileNames']>[2];

/**
 * The display names of the realm's accounts `ids`, by id, for a list that names
 * people (a client's sessions, a realm's): the name each account's `name`
 * claim carries (`displayNameOf`), or `null` for an account with none. An id
 * the realm does not hold is left out.
 */
export async function displayNamesOf(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'>,
  realmId: string,
  ids: readonly string[],
  tx?: Transaction
): Promise<ReadonlyMap<string, string | null>> {
  if (ids.length === 0) return new Map();
  const accounts = await server.repositories.users.findProfileNames(realmId, ids, tx);
  const fields = await profileFieldsOf(server, realmId, tx);
  const rows = fields.some((field) => field.name === DISPLAY_NAME_FIELD)
    ? await server.repositories.userAttributes.listOfKey(realmId, ids, DISPLAY_NAME_FIELD, tx)
    : [];
  return new Map(
    accounts.map((account) => [
      account.id,
      displayNameOf(
        account,
        fields,
        rows.filter((row) => row.userId === account.id)
      ) ?? null,
    ])
  );
}
