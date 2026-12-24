import { selectTrustedAttribute, WALLET_SOURCE } from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';

import { isWalletAttributeIssuerStillTrusted } from './wallet-verification';

/**
 * THE VERIFIED VALUE OF AN ACCOUNT'S ATTRIBUTE (ADR-002, #229): of the
 * verified rows of one key, the one QAuth stands behind, by the trust order
 * of `selectTrustedAttribute`. The email claims (`email-claims.ts`) and the
 * account API's profile (#698, `account-profile.ts`) both ask it, so a value
 * is verified by one rule, for a token and for the person who reads it.
 *
 * A `wallet` row counts only while the realm still trusts the issuer it rests
 * on (`isWalletAttributeIssuerStillTrusted`, ANT-2026-ULJIA4P4). One that
 * fails it is treated as absent, so the next source in the order answers.
 */

type Transaction = Parameters<
  FastifyInstance['repositories']['userAttributes']['findVerifiedByUserIdAndKey']
>[2];

/** The account, as the caller read it in the request's realm (#489). */
export interface AttributeSubject {
  readonly id: string;
  readonly realmId: string;
}

/**
 * The value of `attrKey` the server verified for the account, or `undefined`
 * when it verified none that still stands.
 */
export async function trustedAttributeOf(
  fastify: FastifyInstance,
  account: AttributeSubject,
  attrKey: string,
  tx?: Transaction
): Promise<string | undefined> {
  const rows = await (tx === undefined
    ? fastify.repositories.userAttributes.findVerifiedByUserIdAndKey(account.id, attrKey)
    : fastify.repositories.userAttributes.findVerifiedByUserIdAndKey(account.id, attrKey, tx));
  const now = Date.now();
  const winner = selectTrustedAttribute(rows, now);
  if (winner?.source !== WALLET_SOURCE) return winner?.attrValue;
  const trusted = await (tx === undefined
    ? isWalletAttributeIssuerStillTrusted(fastify, account, winner.provenance)
    : isWalletAttributeIssuerStillTrusted(fastify, account, winner.provenance, tx));
  if (trusted) return winner.attrValue;
  return selectTrustedAttribute(
    rows.filter((row) => row.source !== WALLET_SOURCE),
    now
  )?.attrValue;
}
