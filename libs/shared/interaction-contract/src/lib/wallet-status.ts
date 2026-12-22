import { INTERACTION_API_PREFIX } from './identifiers';
import { closedEnum, type JsonSchema, object } from './schema-kit';

/**
 * How a wallet's presentation stands (#620; ADR-019, "the ceremony app reads
 * the flow's status only through the Interaction API"): `GET
 * …/{interactionId}/wallet-status` (`interactions.walletStatus.get`), which
 * the page of a `wallet_presentation` step asks again and again. The read
 * changes nothing and completes nothing.
 *
 * - `pending`: the wallet has not responded, or, on this device, has not
 *   brought the browser back yet.
 * - `ready`: the presentation can go no further by itself; the page answers
 *   the step.
 * - `moved`: the interaction no longer stands at `wallet_presentation`, as
 *   once the wallet brought the browser back in another tab; the page reads
 *   the step again.
 */
export const WALLET_STATUSES = ['pending', 'ready', 'moved'] as const;

export type WalletStatus = (typeof WALLET_STATUSES)[number];

/** The answer of the status read. */
export const walletStatusSchema: JsonSchema = object(
  {
    status: closedEnum(
      WALLET_STATUSES,
      '`pending`: nothing to do yet. `ready`: answer the step. `moved`: the interaction stands at another step; read it again.'
    ),
  },
  ['status']
);

/** The status read of the interaction `interactionId`, on the realm origin. */
export function walletStatusPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/wallet-status`;
}
