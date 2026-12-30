import type { RoundResult } from '../lib/round';

/**
 * TEST SUPPORT — a round's result as the flow graphs under graphs/flows/core write an answer of the
 * engine: its `kind`, and a `body` with what it says.
 */
export function flowAnswer(result: RoundResult): {
  kind: string;
  body: Record<string, unknown>;
} {
  const { kind, ...rest } = result;
  if (result.kind === 'step')
    return { kind, body: { ...result.offer, personal: result.personal } };
  if (result.kind === 'complete')
    return { kind, body: { transaction: null, ...result.signIn } };
  return { kind, body: rest };
}
