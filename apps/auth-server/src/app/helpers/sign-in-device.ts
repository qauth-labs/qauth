import { createHash } from 'node:crypto';

import type { FastifyReply, FastifyRequest } from 'fastify';

import { generateDeviceId, readDeviceCookie, setDeviceCookie } from './session-cookie';
import { emitUserEvent } from './user-events';

/**
 * Device recognition at a browser sign-in (#689, ADR-020 §3).
 *
 * Every browser sign-in that started a session calls
 * {@link recognizeSignInDevice} after its `user.signed_in`: the browser's
 * device cookie names a device id, or the sign-in makes one, and the account
 * records the id's hash (`user_devices`). A browser the account has no
 * record of is a new device: `user.new_device_seen`, with the session's
 * `sid`, the security log's "new device" entry. The cookie is set again
 * either way, so a browser that keeps signing in stays known.
 */

/** What a sign-in tells {@link recognizeSignInDevice}. */
export interface SignInDevice {
  readonly realmId: string;
  readonly userId: string;
  /** The browser session the sign-in started. */
  readonly sid: string;
  /** The client the sign-in was for, as its `user.signed_in` names it; `null` for none. */
  readonly clientId?: string | null;
}

/** The hash an account's device record keeps of a device id: SHA-256, lowercase hex. */
export function deviceHashOf(deviceId: string): string {
  return createHash('sha256').update(deviceId, 'utf8').digest('hex');
}

/**
 * Recognise the browser of a sign-in that just finished, and set its device
 * cookie on `reply`.
 *
 * The sign-in has happened when this runs: its session exists and its
 * `user.signed_in` is recorded. A failure here (the database, or the signer
 * that holds the cookie key) is logged and does not undo it: the person is
 * signed in, and the browser is recognised at its next sign-in. Nothing
 * that failed is recorded, so the next sign-in of a browser not recorded
 * is still a new device.
 */
export async function recognizeSignInDevice(
  request: FastifyRequest,
  reply: FastifyReply,
  signIn: SignInDevice
): Promise<void> {
  const fastify = request.server;
  try {
    const presented = await readDeviceCookie(fastify, request, signIn.realmId);
    const deviceId = presented ?? generateDeviceId();
    // The record and its event commit together: a device is never known
    // without the entry that said it was new.
    await fastify.db.transaction(async (tx) => {
      const seen = await fastify.repositories.userDevices.recordSignIn(
        {
          realmId: signIn.realmId,
          userId: signIn.userId,
          deviceHash: deviceHashOf(deviceId),
          at: Date.now(),
        },
        tx
      );
      if (seen === 'new') {
        await emitUserEvent(
          request,
          'urn:qauth:event:user.new_device_seen:v1-rc.0',
          { sid: signIn.sid },
          {
            realmId: signIn.realmId,
            userId: signIn.userId,
            clientId: signIn.clientId ?? null,
            actor: 'user',
            tx,
          }
        );
      }
    });
    await setDeviceCookie(fastify, reply, signIn.realmId, deviceId);
  } catch (err) {
    request.log.warn(
      { err, realmId: signIn.realmId },
      'device recognition failed; the sign-in stands'
    );
  }
}
