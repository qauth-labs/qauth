import { createHash } from 'node:crypto';

import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    SESSION_COOKIE_TTL: 3600,
    SESSION_COOKIE_SECURE: false,
  },
}));

vi.mock('./user-events', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./user-events')>();
  const { checkedEmitUserEvent } = await import('../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

import { createFakeCookieSigner } from '../../testing/cookie-keys';
import {
  DEVICE_COOKIE_NAME,
  generateDeviceId,
  setDeviceCookie,
  signSessionCookie,
} from './session-cookie';
import {
  deviceHashOf,
  recognizeSignInDevice,
  rememberRegisteredBrowser,
  signedInSessionData,
} from './sign-in-device';
import { emitUserEvent } from './user-events';

const REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const OTHER_REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e02';
const ADDRESS = 'owner@example.com';
const REALM_ROW = { id: REALM, issuer: 'https://auth.example.com' };
const USER = '0190d7a2-1111-7000-8000-000000000001';
const SID = '0190d7a2-0000-7000-8000-00000000abcd';
const NEW_DEVICE_SEEN = 'urn:qauth:event:user.new_device_seen:v1-rc.0';
const AUTH_TIME = 1_790_000_000_123;
const SIGN_IN = { realmId: REALM, userId: USER, sid: SID, authTime: AUTH_TIME };

/**
 * A server with the cookie signer, the device records and a transaction that
 * hands its callback a marker, so a test sees what ran inside it.
 */
function harness(recorded: 'new' | 'known' = 'new') {
  const signer = createFakeCookieSigner();
  const tx = { marker: 'tx' };
  const recordSignIn = vi.fn(async () => recorded);
  const ownContactAddress = vi.fn(async (): Promise<string | null> => ADDRESS);
  const securityNotices = { inc: vi.fn() };
  const mailer = { sendUncounted: vi.fn() };
  const server = {
    signer,
    db: {
      transaction: vi.fn(async (run: (client: unknown) => unknown) => run(tx)),
    },
    repositories: {
      userDevices: { recordSignIn },
      users: { ownContactAddress },
    },
    metrics: { securityNotices },
    log: { error: vi.fn() },
  };
  const warn = vi.fn();
  const cookies: string[] = [];
  const reply = {
    header: (name: string, value: string) => {
      if (name === 'Set-Cookie') cookies.push(value);
      return reply;
    },
  };
  /** A request from a browser that presents `cookie`, if any. */
  const request = (cookie?: string, userAgent?: string) =>
    ({
      server,
      realm: REALM_ROW,
      headers: {
        ...(cookie === undefined ? {} : { cookie }),
        ...(userAgent === undefined ? {} : { 'user-agent': userAgent }),
      },
      log: { warn },
    }) as never;
  return {
    server,
    signer,
    tx,
    recordSignIn,
    ownContactAddress,
    securityNotices,
    mailer,
    warn,
    cookies,
    reply: reply as never,
    request,
  };
}

/** The value a `Set-Cookie` header sets. */
function valueOf(header: string): string {
  const pair = header.split(';')[0] ?? '';
  return pair.slice(pair.indexOf('=') + 1);
}

describe('device recognition at a sign-in (#689)', () => {
  beforeEach(() => {
    vi.mocked(emitUserEvent).mockClear();
  });

  it('records a browser with no device cookie as a new device, in one transaction with its event, and sets the cookie', async () => {
    const h = harness('new');

    await recognizeSignInDevice(h.request(), h.reply, SIGN_IN, h.mailer);

    expect(h.cookies).toHaveLength(1);
    expect(h.cookies[0]).toMatch(new RegExp(`^${DEVICE_COOKIE_NAME}=`));
    const deviceId = valueOf(h.cookies[0] ?? '').split('.')[1] ?? '';
    expect(deviceId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // The record keeps the id's hash, never the id.
    expect(h.recordSignIn).toHaveBeenCalledExactlyOnceWith(
      {
        realmId: REALM,
        userId: USER,
        deviceHash: createHash('sha256')
          .update(`qauth-device-record/v1-rc.0\u0000${USER}\u0000${deviceId}`)
          .digest('hex'),
        at: expect.any(Number),
      },
      h.tx
    );
    expect(emitUserEvent).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      NEW_DEVICE_SEEN,
      { sid: SID, authenticatedAt: '2026-09-21T14:13:20.123Z' },
      { realmId: REALM, userId: USER, clientId: null, actor: 'user', tx: h.tx }
    );
    expect(h.warn).not.toHaveBeenCalled();
  });

  it('knows a browser by its device cookie: the same id, no event, and the cookie set again', async () => {
    const h = harness('known');
    const deviceId = generateDeviceId();
    const set: string[] = [];
    await setDeviceCookie(
      h.server,
      { header: (_name: string, value: string) => set.push(value) } as never,
      REALM,
      deviceId
    );

    await recognizeSignInDevice(
      h.request(set[0]?.split(';')[0]),
      h.reply,
      {
        ...SIGN_IN,
        clientId: 'app',
      },
      h.mailer
    );

    expect(h.recordSignIn).toHaveBeenCalledWith(
      expect.objectContaining({ deviceHash: deviceHashOf(USER, deviceId) }),
      h.tx
    );
    expect(emitUserEvent).not.toHaveBeenCalled();
    expect(valueOf(h.cookies[0] ?? '').split('.')[1]).toBe(deviceId);
  });

  it('mails the account a new device once its record committed, naming the browser and system alone (#693)', async () => {
    const h = harness('new');
    const firefoxOnLinux =
      'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0 <b>evil</b>';

    await recognizeSignInDevice(
      h.request(undefined, firefoxOnLinux),
      h.reply,
      SIGN_IN,
      h.mailer
    );

    expect(h.ownContactAddress).toHaveBeenCalledExactlyOnceWith(REALM, USER);
    expect(h.mailer.sendUncounted).toHaveBeenCalledExactlyOnceWith(
      REALM_ROW,
      ADDRESS,
      {
        template: 'new_device',
        device: 'Firefox on Linux',
      }
    );
    expect(h.server.db.transaction.mock.invocationCallOrder[0]).toBeLessThan(
      h.mailer.sendUncounted.mock.invocationCallOrder[0] as number
    );
  });

  it('names no device it does not know, and mails nothing for a known one (#693)', async () => {
    const unknown = harness('new');
    await recognizeSignInDevice(
      unknown.request(undefined, 'curl/8'),
      unknown.reply,
      SIGN_IN,
      unknown.mailer
    );
    expect(unknown.mailer.sendUncounted).toHaveBeenCalledExactlyOnceWith(
      REALM_ROW,
      ADDRESS,
      {
        template: 'new_device',
      }
    );

    const known = harness('known');
    await recognizeSignInDevice(
      known.request(),
      known.reply,
      SIGN_IN,
      known.mailer
    );
    expect(known.mailer.sendUncounted).not.toHaveBeenCalled();
    expect(known.ownContactAddress).not.toHaveBeenCalled();
  });

  it('records a new device of an account with no contact address and mails nobody (#693)', async () => {
    const h = harness('new');
    h.ownContactAddress.mockResolvedValueOnce(null);

    await recognizeSignInDevice(h.request(), h.reply, SIGN_IN, h.mailer);

    expect(emitUserEvent).toHaveBeenCalledOnce();
    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
    expect(h.securityNotices.inc).toHaveBeenCalledExactlyOnceWith({
      notice: 'new_device',
      result: 'no_address',
    });
  });

  it('names the client of the sign-in on the new-device event', async () => {
    const h = harness('new');

    await recognizeSignInDevice(
      h.request(),
      h.reply,
      { ...SIGN_IN, clientId: 'app' },
      h.mailer
    );

    expect(vi.mocked(emitUserEvent).mock.calls[0]?.[3]).toMatchObject({
      clientId: 'app',
    });
  });

  it('takes a cookie of another realm, a tampered one or another cookie’s value for no device', async () => {
    const h = harness('new');
    const set: string[] = [];
    const capture = {
      header: (_name: string, value: string) => set.push(value),
    } as never;
    const foreignId = generateDeviceId();
    await setDeviceCookie(h.server, capture, OTHER_REALM, foreignId);
    const session = await signSessionCookie(h.server, {
      sid: SID,
      realmId: REALM,
    });
    const presented = [
      set[0]?.split(';')[0] ?? '',
      `${DEVICE_COOKIE_NAME}=forged.${generateDeviceId()}.mac`,
      `${DEVICE_COOKIE_NAME}=${session}`,
    ];

    for (const cookie of presented) {
      h.cookies.length = 0;
      await recognizeSignInDevice(
        h.request(cookie),
        h.reply,
        SIGN_IN,
        h.mailer
      );
      const fresh = valueOf(h.cookies[0] ?? '').split('.')[1];
      expect(fresh).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(fresh).not.toBe(foreignId);
    }
    expect(emitUserEvent).toHaveBeenCalledTimes(presented.length);
  });

  it('lets the sign-in stand when the records fail: logged, nothing recorded, nothing thrown', async () => {
    const h = harness('new');
    h.recordSignIn.mockRejectedValueOnce(new Error('database down'));

    await expect(
      recognizeSignInDevice(h.request(), h.reply, SIGN_IN, h.mailer)
    ).resolves.toBeUndefined();

    // The browser keeps an id the account does not know: its next sign-in
    // is a new device.
    expect(h.cookies).toHaveLength(1);
    expect(emitUserEvent).not.toHaveBeenCalled();
    expect(h.warn).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ realmId: REALM }),
      'device recognition failed; the sign-in stands'
    );
  });

  it('records nothing when the cookie cannot be signed', async () => {
    const h = harness('new');
    vi.spyOn(h.signer, 'getCookieSecrets').mockRejectedValue(
      new Error('signer down')
    );

    await expect(
      recognizeSignInDevice(h.request(), h.reply, SIGN_IN, h.mailer)
    ).resolves.toBeUndefined();

    expect(h.cookies).toEqual([]);
    expect(h.recordSignIn).not.toHaveBeenCalled();
    expect(emitUserEvent).not.toHaveBeenCalled();
    expect(h.warn).toHaveBeenCalledOnce();
  });

  it('knows the browser an account was registered in, with no event and no mail (#693)', async () => {
    const h = harness('new');

    await rememberRegisteredBrowser(h.request(), h.reply, {
      realmId: REALM,
      userId: USER,
    });

    expect(h.cookies).toHaveLength(1);
    const deviceId = valueOf(h.cookies[0] ?? '').split('.')[1] ?? '';
    expect(h.recordSignIn).toHaveBeenCalledExactlyOnceWith({
      realmId: REALM,
      userId: USER,
      deviceHash: deviceHashOf(USER, deviceId),
      at: expect.any(Number),
    });
    expect(emitUserEvent).not.toHaveBeenCalled();
    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
  });

  it('takes a sign-in the registering request finished for the same browser', async () => {
    const h = harness('known');
    const request = h.request();

    await rememberRegisteredBrowser(request, h.reply, {
      realmId: REALM,
      userId: USER,
    });
    await recognizeSignInDevice(request, h.reply, SIGN_IN, h.mailer);

    const [registered, signedIn] = h.recordSignIn.mock.calls as unknown as [
      [{ deviceHash: string }],
      [{ deviceHash: string }],
    ];
    expect(signedIn[0].deviceHash).toBe(registered[0].deviceHash);
  });

  it('lets a registration stand when its browser cannot be recorded', async () => {
    const h = harness('new');
    h.recordSignIn.mockRejectedValueOnce(new Error('database down'));

    await expect(
      rememberRegisteredBrowser(h.request(), h.reply, {
        realmId: REALM,
        userId: USER,
      })
    ).resolves.toBeUndefined();
    expect(h.warn).toHaveBeenCalledOnce();
  });

  it('hashes a device id bound to its account, so one browser leaves unrelated hashes in two', () => {
    const deviceId = generateDeviceId();
    const own = deviceHashOf(USER, deviceId);
    expect(own).toMatch(/^[0-9a-f]{64}$/);
    expect(deviceHashOf(USER, deviceId)).toBe(own);
    expect(
      deviceHashOf('0190d7a2-1111-7000-8000-000000000002', deviceId)
    ).not.toBe(own);
    expect(own).not.toBe(createHash('sha256').update(deviceId).digest('hex'));
  });
});

describe('signedInSessionData', () => {
  it('names the session and its auth_time to the millisecond, or nothing without a session', () => {
    expect(signedInSessionData(SID, AUTH_TIME)).toEqual({
      sid: SID,
      authenticatedAt: '2026-09-21T14:13:20.123Z',
    });
    expect(
      Date.parse(signedInSessionData(SID, AUTH_TIME).authenticatedAt ?? '')
    ).toBe(AUTH_TIME);
    expect(signedInSessionData(SID, undefined)).toEqual({ sid: SID });
    expect(signedInSessionData(undefined, AUTH_TIME)).toEqual({});
  });
});
