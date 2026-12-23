import type { UpstreamMapperProvider } from '@qauth-labs/fastify-plugin-db';
import { type MappedAttribute, mapUpstreamClaims } from '@qauth-labs/shared-claim-mappers';
import { profileValueProblem } from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';

import { upstreamAttributeProvenance } from './upstream-attribute-provenance';
import { profileFieldsOf } from './user-profile';

/**
 * AN UPSTREAM PROVIDER'S CLAIM MAPPERS AT A SIGN-IN (ADR-020 fork E, issue
 * #713): the claims a provider sent, copied into the attributes of the
 * account that signed in through it.
 *
 * - Which claims: the provider's own mappers (`upstream_provider_mappers`),
 *   in the order they were added, then the default ones for the standard
 *   OpenID Connect claims none of them names (`mapUpstreamClaims`).
 * - Which attributes: only fields of the realm's user profile schema (#697)
 *   whose type and validators take the value, checked at every sign-in as at
 *   the save, so a field removed from the schema since is written no more. No
 *   mapper writes `sub`, `email`, a role, a group or a verified flag
 *   (`isReservedAttribute`).
 * - How they are stored: `user_attributes` rows under the provider's type as
 *   their `source`, never verified. A row is keyed by the account, the source
 *   and the attribute, so a provider overwrites only what it wrote before:
 *   never the person's own value, an admin's, or another provider's.
 * - A claim the provider did not send, or a value the field refuses, writes
 *   nothing: the attribute keeps the value of an earlier sign-in. Some
 *   providers send a claim only once.
 *
 * Nothing here reads an account, and no mapped value finds one: the account
 * was found by the provider's type and the upstream subject before a mapper
 * ran (`lookUpAccount`), and what a mapper gives goes only into the rows
 * {@link mappedAttributeRows} builds (`token-mapper-output.test.ts`).
 */

type Transaction = Parameters<FastifyInstance['repositories']['userAttributes']['upsertMany']>[2];

/** One attribute row, as the attribute repository writes it. */
type AttributeRow = Parameters<
  FastifyInstance['repositories']['userAttributes']['upsertMany']
>[1][number];

/** What a sign-in's mappers read. */
export interface UpstreamMapperInput {
  readonly realmId: string;
  /** The provider, as its mappers are stored with it. */
  readonly provider: UpstreamMapperProvider;
  /** The claims the provider sent, as its method verified them. */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** Whether a realm's profile schema takes a value for an attribute. */
async function profileSchemaOf(
  server: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  tx?: Transaction
): Promise<(attribute: string, value: string) => boolean> {
  const fields = new Map(
    (await profileFieldsOf(server, realmId, tx)).map((field) => [field.name, field])
  );
  return (attribute, value) => {
    const field = fields.get(attribute);
    return field !== undefined && profileValueProblem(field, value) === undefined;
  };
}

/** The attributes the provider's mappers give for the claims of one sign-in. */
export async function mappedUpstreamAttributes(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'>,
  input: UpstreamMapperInput
): Promise<MappedAttribute[]> {
  const [accepts, mappers] = await Promise.all([
    profileSchemaOf(server, input.realmId),
    server.repositories.upstreamProviderMappers.listByProvider(input.realmId, input.provider),
  ]);
  return mapUpstreamClaims(
    input.claims,
    mappers.map((mapper) => mapper.definition),
    accepts
  );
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
