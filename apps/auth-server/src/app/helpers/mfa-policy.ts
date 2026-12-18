import type { RealmPolicyStoreOfRealms } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  type MfaPolicy,
  type MfaPolicyReader,
  NO_SECOND_FACTOR_POLICY,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

/**
 * The MFA policy the sign-in engines read (ADR-020 §2 B, ADR-017 Decision 4,
 * #696): the realm's `signIn.mfa`, read from the realm row on every round,
 * never from the transaction or a cache, so a change an admin saves reaches
 * the next round of every live transaction, on every node.
 *
 * The client's own policy is `off` until a client can hold one (the client
 * screens, ADM-15 and ADM-16): the engine applies the stricter of the two,
 * so the realm's alone decides.
 *
 * A realm the store cannot find, or a read that fails, throws: the engine
 * refuses the round, as for a store outage (ADR-017 Decision 7), and never
 * reads a missing policy as none.
 */
export function realmMfaPolicyReader(sources: {
  readonly policyStore: Pick<RealmPolicyStoreOfRealms, 'get'>;
}): MfaPolicyReader {
  return Object.freeze({
    async read({ realmId }: { readonly realmId: string }): Promise<MfaPolicy> {
      const snapshot = await sources.policyStore.get(realmId);
      if (snapshot === undefined) {
        throw new Error('the realm of the sign-in has no policies to read');
      }
      return Object.freeze({ realm: snapshot.policies.signIn.mfa, client: 'off' });
    },
  });
}

/**
 * Whether the MFA policy the engines read (`fastify.signInMfaPolicy`) asks a
 * second factor of the account, as the engine decides it
 * (`secondFactorRequired`): `required`, or `required_for_admins` for an
 * account that holds a live admin grant in the realm, for the stricter of the
 * realm's and the client's policy. A read that fails throws.
 */
export async function secondFactorRequiredOf(
  fastify: FastifyInstance,
  input: { readonly realmId: string; readonly userId: string; readonly clientId: string }
): Promise<boolean> {
  const policy = await (fastify.signInMfaPolicy ?? NO_SECOND_FACTOR_POLICY).read({
    realmId: input.realmId,
    clientId: input.clientId,
  });
  const modes = [policy.realm, policy.client];
  if (modes.includes('required')) return true;
  if (!modes.includes('required_for_admins')) return false;
  return (await fastify.repositories.adminGrants.listLive(input.realmId, input.userId)).length > 0;
}
