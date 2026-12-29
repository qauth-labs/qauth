import type { MappedAttribute } from '@qauth-labs/shared-claim-mappers';
import { profileValueProblem } from '@qauth-labs/shared-user-profile';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { upstreamAttributeProvenance } from './upstream-attribute-provenance';
import { profileFieldsOf } from './user-profile';

/**
 * WHERE THE CLAIM MAPPERS' OUTPUT GOES (#713): what an upstream provider's
 * mappers gave (`upstream-mappers.ts`), written to the account's attributes.
 *
 * Every row is the provider's own (its type is the `source`) and never
 * verified, and only an attribute and a value the realm's profile schema
 * takes now is written: a sign-in may hold what was mapped for minutes, while
 * the person chooses or signs in to the account an identity joins.
 *
 * Kept apart from `upstream-mappers.ts`, which reads the realm's mappers: the
 * account links (`upstream-links.ts`) import this module, and they are also
 * part of the account API, whose database user reads no mapper.
 */

type Transaction = Parameters<
  FastifyInstance['repositories']['userAttributes']['upsertMany']
>[2];

/** One attribute row, as the attribute repository writes it. */
type AttributeRow = Parameters<
  FastifyInstance['repositories']['userAttributes']['upsertMany']
>[1][number];

/** Whether a realm's profile schema takes a value for an attribute. */
export async function profileSchemaOf(
  server: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  tx?: Transaction
): Promise<(attribute: string, value: string) => boolean> {
  const fields = new Map(
    (await profileFieldsOf(server, realmId, tx)).map((field) => [
      field.name,
      field,
    ])
  );
  return (attribute, value) => {
    const field = fields.get(attribute);
    return (
      field !== undefined && profileValueProblem(field, value) === undefined
    );
  };
}

/**
 * Of attributes mapped at an earlier step of the sign-in, those the realm's
 * profile schema still takes: a new account is created once the person chose
 * it, which may be minutes after the provider answered.
 */
export async function stillAcceptedAttributes(
  server: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  mapped: readonly MappedAttribute[],
  tx?: Transaction
): Promise<MappedAttribute[]> {
  if (mapped.length === 0) return [];
  const accepts = await profileSchemaOf(server, realmId, tx);
  return mapped.filter(({ attribute, value }) => accepts(attribute, value));
}

/**
 * The rows of mapped attributes: under the provider's type, never verified,
 * whatever the provider says of them.
 */
export function mappedAttributeRows(
  server: Partial<Pick<FastifyInstance, 'authMethodPlugins'>>,
  type: string,
  mapped: readonly MappedAttribute[]
): AttributeRow[] {
  const provenance = upstreamAttributeProvenance(server, type);
  return mapped.map(({ attribute, value }) => ({
    source: type,
    attrKey: attribute,
    attrValue: value,
    verified: false,
    expiresAt: null,
    provenance,
  }));
}

/** The account a sign-in's mapped attributes are written to. */
export interface MappedAccount {
  readonly realmId: string;
  readonly userId: string;
  /** The provider's type: the `source` of every row. */
  readonly type: string;
}

/**
 * Write mapped attributes to an account, those the realm's profile schema
 * still takes. A mapper never decides whether a person signs in: a write that
 * fails is logged, and the sign-in goes on without it.
 *
 * `tx` is the transaction that creates the account. They are then written in a
 * savepoint of it: a failed statement would otherwise end the transaction, and
 * the account with it.
 */
export async function storeMappedAttributes(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'> &
    Partial<Pick<FastifyInstance, 'authMethodPlugins'>>,
  log: Pick<FastifyBaseLogger, 'error'>,
  account: MappedAccount,
  mapped: readonly MappedAttribute[],
  tx?: Transaction
): Promise<void> {
  if (mapped.length === 0) return;
  const { realmId, userId, type } = account;
  const write = async (db?: Transaction): Promise<void> => {
    const accepted = await stillAcceptedAttributes(server, realmId, mapped, db);
    if (accepted.length === 0) return;
    await server.repositories.userAttributes.upsertMany(
      userId,
      mappedAttributeRows(server, type, accepted),
      db
    );
  };
  try {
    await (tx === undefined ? write() : tx.transaction(write));
  } catch (error) {
    log.error(
      { err: error, upstreamProvider: type, userId },
      'the mapped attributes of an upstream sign-in could not be written'
    );
  }
}
