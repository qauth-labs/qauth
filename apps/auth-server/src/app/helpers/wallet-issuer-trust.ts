import {
  isWalletAttributeIssuerTrusted,
  readWalletAttributeProvenance,
  resolveTrustRegistry,
  type TrustRegistry,
} from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';

import { env } from '../../config/env';

/**
 * Which credential issuers a realm trusts (#236), for a presentation and for the
 * attributes an earlier one left.
 *
 * Apart from `wallet-verification.ts`, which can fetch a status list: a token
 * grant or a userinfo response asks only the question here, from the realm row
 * and the configuration, and reaches no egress client.
 */

/** The transaction a caller that holds one reads the realm in. */
type RealmTransaction = Parameters<
  FastifyInstance['repositories']['realms']['findById']
>[1];

/**
 * Resolve the issuer allowlist in force for a realm (#236).
 *
 * Keyed by `realms.name`, which is what `OID4VP_TRUSTED_ISSUERS` is authored
 * against — realm ids are database-minted UUIDs an operator cannot know when
 * writing configuration.
 *
 * @param fastify - server instance, for its repositories.
 * @param realmId - the realm the presentation request was created in.
 * @param tx - the transaction to read the realm in, when the caller holds one.
 * @returns the realm's registry. NEVER `undefined` and never permissive: a realm
 * that cannot be read at all resolves to trusting nobody, which refuses every
 * presentation rather than accepting one from an unknown policy.
 */
export async function resolveRealmTrustRegistry(
  fastify: FastifyInstance,
  realmId: string,
  tx?: RealmTransaction
): Promise<TrustRegistry> {
  let realmName: string | null = null;
  try {
    const realm = await (tx === undefined
      ? fastify.repositories.realms.findById(realmId)
      : fastify.repositories.realms.findById(realmId, tx));
    realmName = realm?.name ?? null;
  } catch (error) {
    // Contained: an unreadable realm must land on deny-all, not on a 500 that
    // an attacker can tell apart from a refusal.
    fastify.log.error(
      { err: error, realmId },
      'failed to read the realm for its issuer allowlist'
    );
  }

  return resolveTrustRegistry(
    { name: realmName },
    { OID4VP_TRUSTED_ISSUERS: env.OID4VP_TRUSTED_ISSUERS }
  );
}

/**
 * Whether the issuer a stored wallet attribute rests on is still trusted by the
 * account's realm (ANT-2026-ULJIA4P4).
 *
 * Asked by claim resolution before a `source='wallet'` row is asserted, on
 * every token grant, userinfo response and password sign-in. Those paths
 * involve no presentation, so without this a wallet attribute outlived the
 * operator removing its issuer from `OID4VP_TRUSTED_ISSUERS`, and outlived
 * wallet federation being switched off altogether.
 *
 * Local only: the account's realm row and the configured allowlist. No
 * status-list fetch happens here. Revocation is re-checked at the account's
 * next wallet sign-in instead (`helpers/wallet-account.ts`).
 *
 * Fail-closed and never throws: wallet federation off, a row with no readable
 * provenance (written before it was recorded), an unreadable realm and an
 * issuer the realm no longer trusts all answer `false`.
 *
 * @param fastify - server instance, for its repositories and logger.
 * @param account - the account the attribute belongs to, as the caller read it
 *   in the request's realm (#489): its realm decides the trust registry.
 * @param provenance - the row's raw `provenance` value.
 * @param tx - the transaction to read the realm in, when the caller holds one.
 */
export async function isWalletAttributeIssuerStillTrusted(
  fastify: FastifyInstance,
  account: { readonly realmId: string },
  provenance: unknown,
  tx?: RealmTransaction
): Promise<boolean> {
  if (!env.WALLET_FEDERATION_ENABLED) return false;
  if (readWalletAttributeProvenance(provenance) === undefined) return false;

  return isWalletAttributeIssuerTrusted(
    provenance,
    await resolveRealmTrustRegistry(fastify, account.realmId, tx)
  );
}
