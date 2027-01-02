import type { FastifyInstance } from 'fastify';

/**
 * End what the user's sessions opened, once more, after they ended: a change
 * of the password or the sign-in address sweeps the codes and the refresh
 * families in its transaction, while its other sessions live on until it has
 * committed, and one may mint and redeem a code in between. Codes first, as
 * in the transaction.
 */
export async function sweepAfterSessionsEnded(
  fastify: Pick<FastifyInstance, 'repositories'>,
  userId: string,
  reason: string
): Promise<void> {
  await fastify.repositories.authorizationCodes.invalidateForUser(userId);
  await fastify.repositories.refreshTokens.revokeAllForUser(userId, reason, {
    trees: 'end',
  });
}
