import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { createFakeCookieSigner } from '../../testing/cookie-keys';
import { DPOP_NONCE_HMAC_LABEL, realmDpopNonces } from './dpop-nonces';

/** The DPoP nonces of a realm (RFC 9449 §8, #716). */

const REALM = '00000000-0000-4000-8000-000000000001';
const OTHER_REALM = '00000000-0000-4000-8000-000000000002';

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-23T10:00:00Z'));
});

afterEach(() => {
  vi.useRealTimers();
});

describe('realmDpopNonces', () => {
  it('derives the nonces from the realm’s cookie key, and reads no cookie secret', async () => {
    const signer = createFakeCookieSigner();
    const nonces = realmDpopNonces({ signer }, REALM);

    // RFC 9449 §8.1: NQCHAR; here 43 base64url characters.
    expect(await nonces.current()).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(signer.getCookieDerivedKey).toHaveBeenCalledWith('local', {
      realmId: REALM,
      label: DPOP_NONCE_HMAC_LABEL,
    });
    expect(signer.getCookieSecrets).not.toHaveBeenCalled();
  });

  it('accepts a nonce another process of the realm handed out, for one to two minutes', async () => {
    const issuer = realmDpopNonces({ signer: createFakeCookieSigner() }, REALM);
    const verifier = realmDpopNonces(
      { signer: createFakeCookieSigner() },
      REALM
    );
    const nonce = await issuer.current();

    expect(await verifier.accepts(nonce)).toBe(true);
    vi.advanceTimersByTime(60_000);
    expect(await verifier.accepts(nonce)).toBe(true);
    vi.advanceTimersByTime(60_000);
    expect(await verifier.accepts(nonce)).toBe(false);
  });

  it('accepts no other realm’s nonce, and none that it never handed out', async () => {
    const signer = createFakeCookieSigner();
    const nonce = await realmDpopNonces({ signer }, OTHER_REALM).current();

    expect(await realmDpopNonces({ signer }, REALM).accepts(nonce)).toBe(false);
    expect(
      await realmDpopNonces({ signer }, REALM).accepts('eyJ7S_zG.eyJH0-Z')
    ).toBe(false);
  });

  it('gives new nonces once a rotation of the cookie key reaches the process', async () => {
    const signer = createFakeCookieSigner();
    const nonces = realmDpopNonces({ signer }, REALM);
    await nonces.current();
    signer.rotate(REALM);
    vi.advanceTimersByTime(60_000);

    const fresh = createFakeCookieSigner();
    expect(await nonces.current()).not.toBe(
      await realmDpopNonces({ signer: fresh }, REALM).current()
    );
  });

  it('throws when the signer cannot answer, so no nonce passes unchecked', async () => {
    const signer = createFakeCookieSigner();
    signer.getCookieDerivedKey.mockRejectedValueOnce(new Error('signer down'));
    await expect(
      realmDpopNonces({ signer }, REALM).accepts('x')
    ).rejects.toThrow('signer down');
  });
});
