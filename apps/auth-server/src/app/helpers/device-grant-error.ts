/**
 * The token endpoint's answers of the device authorization grant that no
 * other grant gives (RFC 8628 §3.5, #659): the device polls until the person
 * decides, and these say why it gets no token yet, or will get none.
 *
 * - `authorization_pending`: the person has not decided; poll again.
 * - `slow_down`: as `authorization_pending`, but the device polled before its
 *   interval had passed, which is now 5 seconds longer.
 * - `access_denied`: the person denied the request.
 * - `expired_token`: the device code expired; the device starts again.
 *
 * Each is a `400` OAuth error body (RFC 6749 §5.2) whose `error` is the
 * class's message, as `plugins/error-handler.ts` renders an OAuth error
 * class. Kept free of imports so the error registry can load it.
 */

/** The `error` values of {@link DeviceGrantError}. */
export type DeviceGrantErrorCode =
  | 'authorization_pending'
  | 'slow_down'
  | 'access_denied'
  | 'expired_token';

/** What a device is told for each {@link DeviceGrantErrorCode}. */
const DESCRIPTIONS: Readonly<Record<DeviceGrantErrorCode, string>> = {
  authorization_pending: 'The user has not yet approved or denied the request',
  slow_down:
    'Polling too fast: wait the interval, now 5 seconds longer, between requests',
  access_denied: 'The user denied the request',
  expired_token:
    'The device code expired: start a new device authorization request',
};

/** A device grant answer of the token endpoint (RFC 8628 §3.5). */
export class DeviceGrantError extends Error {
  readonly statusCode = 400;
  readonly errorDescription: string;

  constructor(code: DeviceGrantErrorCode = 'authorization_pending') {
    super(code);
    this.name = 'DeviceGrantError';
    this.errorDescription = DESCRIPTIONS[code];
  }
}
