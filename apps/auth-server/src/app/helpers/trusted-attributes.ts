import {
  isAddressProvedProvenance,
  selectTrustedAttribute,
  SELF_REPORTED_SOURCE,
  UPSTREAM_OIDC_TYPE_PATTERN,
  WALLET_SOURCE,
} from '@qauth-labs/fastify-plugin-federation';
import {
  IMPORTED_PROFILE_SOURCE,
  PROFILE_SOURCES,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';

import { isWalletAttributeIssuerStillTrusted } from './wallet-verification';

/**
 * THE VERIFIED VALUE OF AN ACCOUNT'S ATTRIBUTE (ADR-002, #229): of the
 * verified rows of one key, the one QAuth stands behind, by the trust order
 * of `selectTrustedAttribute`. The email claims (`email-claims.ts`) and the
 * account API's profile (#698, `account-profile.ts`) both ask it, so a value
 * is verified by one rule, for a token and for the person who reads it.
 *
 * What a row rests on is asked again at each read:
 *
 * - A `wallet` row counts only while the realm still trusts the issuer it
 *   rests on (`isWalletAttributeIssuerStillTrusted`, ANT-2026-ULJIA4P4).
 * - A row of an upstream provider counts only while the provider's verified
 *   switch (`marksVerified`, #714) is on, or once the person proved the address
 *   by a code QAuth sent there. Whether the provider is on does not matter, and
 *   a row outlives the deletion of its provider, as it does an unlink: a
 *   deletion with the switch off ends what rested on the provider alone
 *   (`upstream_provider_end_links`, migration 0135).
 *
 * A row that fails its check is treated as absent, so the next source in the
 * order answers.
 */

type Transaction = Parameters<
  FastifyInstance['repositories']['userAttributes']['findVerifiedByUserIdAndKey']
>[2];

type VerifiedAttribute = Awaited<
  ReturnType<
    FastifyInstance['repositories']['userAttributes']['findVerifiedByUserIdAndKey']
  >
>[number];

/** The account, as the caller read it in the request's realm (#489). */
export interface AttributeSubject {
  readonly id: string;
  readonly realmId: string;
}

/** The sources QAuth writes itself: a value of one rests on no upstream provider. */
const OWN_SOURCES: ReadonlySet<string> = new Set([
  SELF_REPORTED_SOURCE,
  IMPORTED_PROFILE_SOURCE,
  ...Object.values(PROFILE_SOURCES),
]);

/**
 * Whether the verified switch of the realm's upstream provider of `type` is
 * on: a generic OpenID Connect provider's row, or the realm's state of the
 * AuthMethod plugin of the type. `true` for a provider the realm no longer
 * has. Read from the realm's rows alone, never from the loaded plugins: the
 * `api` role, which serves the token and userinfo endpoints, loads none.
 */
async function upstreamProviderMarksVerified(
  fastify: FastifyInstance,
  realmId: string,
  type: string,
  tx?: Transaction
): Promise<boolean> {
  const marksVerified = UPSTREAM_OIDC_TYPE_PATTERN.test(type)
    ? (
        await fastify.repositories.realmUpstreamProviders.findSummary(
          realmId,
          type,
          tx
        )
      )?.marksVerified
    : await fastify.repositories.realmAuthMethodPlugins.findVerifiedSwitch(
        realmId,
        type,
        tx
      );
  return marksVerified ?? true;
}

/** Whether what `row` rests on still stands. */
async function stillStands(
  fastify: FastifyInstance,
  account: AttributeSubject,
  row: VerifiedAttribute,
  tx?: Transaction
): Promise<boolean> {
  if (OWN_SOURCES.has(row.source)) return true;
  if (row.source !== WALLET_SOURCE) {
    if (isAddressProvedProvenance(row.provenance)) return true;
    return upstreamProviderMarksVerified(
      fastify,
      account.realmId,
      row.source,
      tx
    );
  }
  return tx === undefined
    ? isWalletAttributeIssuerStillTrusted(fastify, account, row.provenance)
    : isWalletAttributeIssuerStillTrusted(fastify, account, row.provenance, tx);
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
  let rows = await (tx === undefined
    ? fastify.repositories.userAttributes.findVerifiedByUserIdAndKey(
        account.id,
        attrKey
      )
    : fastify.repositories.userAttributes.findVerifiedByUserIdAndKey(
        account.id,
        attrKey,
        tx
      ));
  const now = Date.now();
  for (;;) {
    const winner = selectTrustedAttribute(rows, now);
    if (winner === undefined) return undefined;
    if (await stillStands(fastify, account, winner, tx))
      return winner.attrValue;
    rows = rows.filter((row) => row.source !== winner.source);
  }
}
