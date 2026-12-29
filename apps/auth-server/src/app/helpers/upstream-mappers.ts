import type { UpstreamMapperProvider } from '@qauth-labs/fastify-plugin-db';
import {
  type MappedAttribute,
  mapUpstreamClaims,
} from '@qauth-labs/shared-claim-mappers';
import type { FastifyInstance } from 'fastify';

import { profileSchemaOf } from './upstream-mapped-attributes';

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
 * `mappedAttributeRows` builds (`upstream-mapped-attributes.ts`,
 * `token-mapper-output.test.ts`).
 */

/** What a sign-in's mappers read. */
export interface UpstreamMapperInput {
  readonly realmId: string;
  /** The provider, as its mappers are stored with it. */
  readonly provider: UpstreamMapperProvider;
  /** The claims the provider sent, as its method verified them. */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** The attributes the provider's mappers give for the claims of one sign-in. */
export async function mappedUpstreamAttributes(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'>,
  input: UpstreamMapperInput
): Promise<MappedAttribute[]> {
  const [accepts, mappers] = await Promise.all([
    profileSchemaOf(server, input.realmId),
    server.repositories.upstreamProviderMappers.listByProvider(
      input.realmId,
      input.provider
    ),
  ]);
  return mapUpstreamClaims(
    input.claims,
    mappers.map((mapper) => mapper.definition),
    accepts
  );
}
