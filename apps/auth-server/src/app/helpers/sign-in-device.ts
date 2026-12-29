import { createHash } from 'node:crypto';

import type { FastifyReply, FastifyRequest } from 'fastify';

import { deviceLabelOf, UNKNOWN_DEVICE_LABEL } from './device-label';
import type { EngineMailer } from './engine-mail';
import { requestRealm } from './request-realm';
import { tellAccount } from './security-notice';
import {
  generateDeviceId,
  readDeviceCookie,
  setDeviceCookie,
} from './session-cookie';
import { emitUserEvent } from './user-events';

/**
 * Device recognition at a browser sign-in (#689, ADR-020 §3).
 *
 * Every browser sign-in that started a session calls
 * {@link recognizeSignInDevice} after its `user.signed_in`: the browser's
 * device cookie names a device id, or the sign-in makes one, and the account
 * records the id's hash, bound to the account (`user_devices`). A browser the account has no
 * record of is a new device: `user.new_device_seen`, with the session's
 * `sid`, the security log's "new device" entry, and the mail that tells the
 * account's owner, unless the realm switched it off (#693). The cookie is set
 * again either way, so a browser that keeps signing in stays known. The
 * browser an account was made in is no new device: its making records it
 * ({@link rememberRegisteredBrowser}).
 */

/** What a sign-in tells {@link recognizeSignInDevice}. */
export interface SignInDevice {
  readonly realmId: string;
  readonly userId: string;
  /** The browser session the sign-in started. */
  readonly sid: string;
  /** When the person proved who they are: the session's `auth_time`, epoch milliseconds. */
  readonly authTime: number;
  /** The client the sign-in was for, as its `user.signed_in` names it; `null` for none. */
  readonly clientId?: string | null;
}

/**
 * The members of a browser sign-in's `user.signed_in` that name its session
 * (#689): its `sid`, and when the person proved who they are, the session's
 * `auth_time`, which the refresh-token families of the sign-in carry too.
 * Empty for a sign-in without a session.
 */
export function signedInSessionData(
  sid: string | undefined,
  authTime: number | undefined
): { sid?: string; authenticatedAt?: string } {
  if (sid === undefined) return {};
  return {
    sid,
    ...(authTime === undefined
      ? {}
      : { authenticatedAt: new Date(authTime).toISOString() }),
  };
}

/** What a device hash covers before the account and the id, so it is no other hash's input. */
const DEVICE_HASH_LABEL = 'qauth-device-record/v1-rc.0';

/**
 * The hash an account's device record keeps of a device id: SHA-256, in
 * lowercase hex, of the id bound to the account. One browser that signs in
 * to two accounts leaves two unrelated hashes, so a read of the table cannot
 * tell which accounts share a browser.
 */
export function deviceHashOf(userId: string, deviceId: string): string {
  return createHash('sha256')
    .update([DEVICE_HASH_LABEL, userId, deviceId].join('\u0000'), 'utf8')
    .digest('hex');
}

/** The device a request already named: its cookie is on the reply, not yet in the request. */
const namedDevices = new WeakMap<FastifyRequest, string>();

/**
 * Know the browser an account was made in (#693), and set its device cookie
 * on `reply`: at a registration, which signs nobody in, and where a first
 * sign-in through an upstream provider creates the account. Without it the
 * person's first sign-in, from the same browser, would tell them of a new
 * device. Nothing is recorded in the security log: the account's own
 * `user.registered` is there. A failure is logged and changes nothing.
 *
 * Only for an account this request made: a password reset proves a mailbox,
 * and never vouches for the browser it ran in.
 */
export async function rememberRegisteredBrowser(
  request: FastifyRequest,
  reply: FastifyReply,
  account: { readonly realmId: string; readonly userId: string }
): Promise<void> {
  const fastify = request.server;
  const { realmId, userId } = account;
  try {
    const deviceId =
      (await readDeviceCookie(fastify, request, realmId)) ?? generateDeviceId();
    await setDeviceCookie(fastify, reply, realmId, deviceId);
    namedDevices.set(request, deviceId);
    await fastify.repositories.userDevices.recordSignIn({
      realmId,
      userId,
      deviceHash: deviceHashOf(userId, deviceId),
      at: Date.now(),
    });
  } catch (err) {
    request.log.warn(
      { err, realmId },
      'the browser of a registration was not recorded; its first sign-in is a new device'
    );
  }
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
  signIn: SignInDevice,
  mailer: Pick<EngineMailer, 'sendUncounted'>
): Promise<void> {
  const fastify = request.server;
  try {
    const presented =
      namedDevices.get(request) ??
      (await readDeviceCookie(fastify, request, signIn.realmId));
    const deviceId = presented ?? generateDeviceId();
    // The cookie first: a record committed for a cookie the signer then
    // failed to sign would name a device no browser holds. A cookie whose
    // record then fails names a device the account does not know yet, so
    // its next sign-in is a new device, as it should be.
    await setDeviceCookie(fastify, reply, signIn.realmId, deviceId);
    // The record and its event commit together: a device is never known
    // without the entry that said it was new.
    const device = await fastify.db.transaction(async (tx) => {
      const seen = await fastify.repositories.userDevices.recordSignIn(
        {
          realmId: signIn.realmId,
          userId: signIn.userId,
          deviceHash: deviceHashOf(signIn.userId, deviceId),
          at: Date.now(),
        },
        tx
      );
      if (seen === 'new') {
        await emitUserEvent(
          request,
          'urn:qauth:event:user.new_device_seen:v1-rc.0',
          {
            sid: signIn.sid,
            authenticatedAt: new Date(signIn.authTime).toISOString(),
          },
          {
            realmId: signIn.realmId,
            userId: signIn.userId,
            clientId: signIn.clientId ?? null,
            actor: 'user',
            tx,
          }
        );
      }
      return seen;
    });
    if (device === 'new') {
      // The label comes from fixed lists, so the mail repeats nothing the
      // browser sent.
      const label = deviceLabelOf(request.headers['user-agent']);
      await tellAccount(fastify, mailer, requestRealm(request), signIn.userId, {
        template: 'new_device',
        ...(label === UNKNOWN_DEVICE_LABEL ? {} : { device: label }),
      });
    }
  } catch (err) {
    request.log.warn(
      { err, realmId: signIn.realmId },
      'device recognition failed; the sign-in stands'
    );
  }
}
