import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import type { EngineMailer } from './engine-mail';
import type { InteractionTransaction } from './interaction-record';
import { recognizeSignInDevice, signedInSessionData } from './sign-in-device';
import { emitUserEvent } from './user-events';

/**
 * How a completed sign-in proved the person, for `user.signed_in`. A wallet's
 * credential (#620) also names the verifier profile it was checked under.
 */
export type SignInMethod =
  | { readonly method: 'password' | 'upstream' | 'passkey' }
  | { readonly method: 'wallet'; readonly verifierProfile: string };

/**
 * Record a sign-in an interaction completed: the account's last sign-in, the
 * `user.signed_in` event with the browser session it started, and the browser,
 * recognised or new (#689). Once per sign-in, by whoever completed it.
 *
 * @param signIn.transaction - what the interaction proved, with a user
 * @param signIn.clientId - the client the event names, or `null` for none
 * @param signIn.mailer - tells the owner of a browser the account had not
 *   been used in (#693)
 */
export async function recordSignIn(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  signIn: {
    readonly realmId: string;
    readonly transaction: InteractionTransaction & { readonly userId: string };
    readonly clientId: string | null;
    readonly how: SignInMethod;
    readonly mailer: Pick<EngineMailer, 'sendUncounted'>;
  }
): Promise<void> {
  const { realmId, clientId, how } = signIn;
  const { userId, sid, authTime } = signIn.transaction;
  await fastify.repositories.users.updateLastLogin(realmId, userId);
  await emitUserEvent(
    request,
    'urn:qauth:event:user.signed_in:v1-rc.0',
    { ...how, ...signedInSessionData(sid, authTime) },
    { realmId, userId, clientId, actor: 'user' }
  );
  if (sid !== undefined && authTime !== undefined) {
    await recognizeSignInDevice(
      request,
      reply,
      {
        realmId,
        userId,
        sid,
        authTime,
        ...(clientId === null ? {} : { clientId }),
      },
      signIn.mailer
    );
  }
}
