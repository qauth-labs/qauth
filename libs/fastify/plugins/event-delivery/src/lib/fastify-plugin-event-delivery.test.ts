import { Registry } from '@prometheus-io/client';
import type { Signer } from '@qauth-labs/server-keys';
import { isSignerCallAllowed } from '@qauth-labs/server-keys';
import { describe, expect, it, vi } from 'vitest';

import { DELIVERY_METRIC_NAMES, registerDeliveryMetrics } from './metrics';
import { deliverySignerHandle } from './signer-handle';

describe('deliverySignerHandle', () => {
  function signer() {
    return {
      signWebhook: vi.fn(async () => 'v1,c2ln'),
      signJws: vi.fn(async () => 'h.p.s'),
      signHybrid: vi.fn(async () => ({
        token: 'hy.p.s',
        pqcSignature: 'ml',
        pqcAlg: 'ML-DSA-87',
        pqcHbsSignature: 'slh',
        pqcHbsAlg: 'SLH-DSA-SHA2-128f',
      })),
      decrypt: vi.fn(async () => Buffer.from('Bearer t')),
    };
  }

  describe('with hybrid signing on (ADR-022 §5, #1235)', () => {
    const NOW = 1_800_000_000_000;
    const NOW_S = NOW / 1000;

    function hybridHandle(fake = signer()) {
      const keepSignature = vi.fn(async () => undefined);
      const handle = deliverySignerHandle(fake as unknown as Signer, {
        hybridSigning: true,
        keepSignature,
        now: () => NOW,
      });
      return { fake, handle, keepSignature };
    }

    it('signs a SET with the event key set, and keeps its signatures 24 hours from the attempt', async () => {
      const { fake, handle, keepSignature } = hybridHandle();

      const signed = await handle.signEventToken({
        realmId: 'r',
        typ: 'secevent+jwt',
        claims: { jti: 'j' },
      });

      expect(fake.signHybrid).toHaveBeenCalledWith('delivery', {
        realmId: 'r',
        purpose: 'event_signing',
        typ: 'secevent+jwt',
        claims: { jti: 'j' },
      });
      expect(fake.signJws).not.toHaveBeenCalled();
      expect(signed).toEqual({
        token: 'hy.p.s',
        pqcSignature: 'ml',
        pqcAlg: 'ML-DSA-87',
        pqcHbsSignature: 'slh',
        pqcHbsAlg: 'SLH-DSA-SHA2-128f',
      });
      expect(keepSignature).toHaveBeenCalledWith({
        realmId: 'r',
        token: expect.objectContaining({ token: 'hy.p.s' }),
        exp: NOW_S + 86_400,
        ttlSeconds: 86_400,
      });
    });

    it("keeps a logout token's signatures until its exp, in the client's algorithm", async () => {
      const { fake, handle, keepSignature } = hybridHandle();

      await handle.signEventToken({
        realmId: 'r',
        typ: 'logout+jwt',
        algorithm: 'RS256',
        claims: { jti: 'l', exp: NOW_S + 120 },
      });

      expect(fake.signHybrid).toHaveBeenCalledWith('delivery', {
        realmId: 'r',
        purpose: 'token_signing',
        typ: 'logout+jwt',
        algorithm: 'RS256',
        claims: { jti: 'l', exp: NOW_S + 120 },
      });
      expect(keepSignature).toHaveBeenCalledWith(
        expect.objectContaining({ exp: NOW_S + 120, ttlSeconds: 120 })
      );
    });

    it('signs classical for a key with no set yet, and for a plain ML-DSA client', async () => {
      const fake = signer();
      fake.signHybrid.mockRejectedValueOnce(
        Object.assign(new Error('no set'), {
          code: 'SIGNER_REQUEST_REFUSED',
          reason: 'NO_HYBRID_SET',
        })
      );
      const { handle, keepSignature } = hybridHandle(fake);

      expect(
        await handle.signEventToken({
          realmId: 'r',
          typ: 'secevent+jwt',
          claims: { jti: 'j' },
        })
      ).toEqual({ token: 'h.p.s' });
      expect(
        await handle.signEventToken({
          realmId: 'r',
          typ: 'logout+jwt',
          algorithm: 'ML-DSA-65',
          claims: { jti: 'l', exp: NOW_S + 120 },
        })
      ).toEqual({ token: 'h.p.s' });
      expect(fake.signHybrid).toHaveBeenCalledTimes(1);
      expect(keepSignature).not.toHaveBeenCalled();
    });

    it('hands out no token whose signatures were not kept, nor one a refusal stopped', async () => {
      const { fake, handle, keepSignature } = hybridHandle();
      keepSignature.mockRejectedValueOnce(new Error('store down'));
      await expect(
        handle.signEventToken({
          realmId: 'r',
          typ: 'secevent+jwt',
          claims: { jti: 'j' },
        })
      ).rejects.toThrow('store down');

      fake.signHybrid.mockRejectedValueOnce(
        Object.assign(new Error('denied'), { code: 'SIGNER_ACCESS_DENIED' })
      );
      await expect(
        handle.signEventToken({
          realmId: 'r',
          typ: 'secevent+jwt',
          claims: { jti: 'j' },
        })
      ).rejects.toThrow('denied');
      expect(fake.signJws).not.toHaveBeenCalled();
    });

    it('refuses hybrid signing with nowhere to keep the signatures', () => {
      expect(() =>
        deliverySignerHandle(signer() as unknown as Signer, {
          hybridSigning: true,
        })
      ).toThrow(/keep the signatures/);
    });
  });

  it('signs a webhook message as the delivery caller', async () => {
    const fake = signer();
    const handle = deliverySignerHandle(fake as unknown as Signer);
    const body = new TextEncoder().encode('{"id":"x"}');

    expect(
      await handle.signWebhook({
        realmId: 'r',
        subscriptionId: 's',
        id: 'e',
        timestamp: 1,
        body,
      })
    ).toBe('v1,c2ln');
    expect(fake.signWebhook).toHaveBeenCalledWith('delivery', {
      realmId: 'r',
      subscriptionId: 's',
      id: 'e',
      timestamp: 1,
      body,
    });
  });

  it('signs a SET with the event key and a logout token with the ID token key, as the delivery caller', async () => {
    const fake = signer();
    const handle = deliverySignerHandle(fake as unknown as Signer);
    await handle.signEventToken({
      realmId: 'r',
      typ: 'secevent+jwt',
      claims: { jti: 'j' },
    });
    await handle.signEventToken({
      realmId: 'r',
      typ: 'logout+jwt',
      claims: { jti: 'l' },
    });
    await handle.signEventToken({
      realmId: 'r',
      typ: 'other+jwt',
      claims: { jti: 'o' },
    });
    expect(fake.signJws.mock.calls).toEqual([
      [
        'delivery',
        {
          realmId: 'r',
          purpose: 'event_signing',
          typ: 'secevent+jwt',
          claims: { jti: 'j' },
        },
      ],
      // OpenID Connect Back-Channel Logout 1.0 §2.4: the ID tokens' keys (#624).
      [
        'delivery',
        {
          realmId: 'r',
          purpose: 'token_signing',
          typ: 'logout+jwt',
          claims: { jti: 'l' },
        },
      ],
      // A type no purpose signs goes to event_signing, which refuses it.
      [
        'delivery',
        {
          realmId: 'r',
          purpose: 'event_signing',
          typ: 'other+jwt',
          claims: { jti: 'o' },
        },
      ],
    ]);
  });

  it('decrypts a stored destination secret as the delivery caller', async () => {
    const fake = signer();
    const handle = deliverySignerHandle(fake as unknown as Signer);
    const plain = await handle.decrypt({
      realmId: 'r',
      ciphertext: 'v1.k.i.c',
      context: 'ctx',
    });
    expect(new TextDecoder().decode(plain)).toBe('Bearer t');
    expect(fake.decrypt).toHaveBeenCalledWith('delivery', {
      realmId: 'r',
      ciphertext: 'v1.k.i.c',
      context: 'ctx',
    });
  });

  it('asks for nothing the signer policy refuses the delivery caller', () => {
    expect(isSignerCallAllowed('delivery', 'signWebhook')).toBe(true);
    expect(isSignerCallAllowed('delivery', 'signJws', 'secevent+jwt')).toBe(
      true
    );
    expect(isSignerCallAllowed('delivery', 'signJws', 'logout+jwt')).toBe(true);
    expect(
      isSignerCallAllowed('delivery', 'decrypt', 'delivery:ssf_streams.x:1')
    ).toBe(true);
    expect(
      isSignerCallAllowed('delivery', 'decrypt', 'another_table.secret:1')
    ).toBe(false);
    // What the handle never offers.
    expect(isSignerCallAllowed('delivery', 'signJws', 'at+jwt')).toBe(false);
    expect(isSignerCallAllowed('delivery', 'signJws', 'JWT')).toBe(false);
    expect(isSignerCallAllowed('delivery', 'signJws', 'oauth-id-jag+jwt')).toBe(
      false
    );
    expect(isSignerCallAllowed('delivery', 'encrypt')).toBe(false);
    expect(
      Object.keys(deliverySignerHandle(signer() as unknown as Signer)).sort()
    ).toEqual(['decrypt', 'signEventToken', 'signWebhook']);
  });
});

describe('registerDeliveryMetrics', () => {
  function setup(store: {
    pendingByKind: () => Promise<Record<string, number>>;
    deliveryLagSeconds: () => Promise<number>;
  }) {
    const registry = new Registry();
    const warn = vi.fn();
    const metrics = registerDeliveryMetrics(registry, {
      store,
      kinds: ['webhook', 'ssf'],
      now: () => 1_000,
      warn,
    });
    return { registry, metrics, warn };
  }

  it('reports pending deliveries per kind, 0 for a kind with none, the lag and the attempts', async () => {
    const { registry, metrics } = setup({
      pendingByKind: async () => ({ webhook: 3, retired: 1 }),
      deliveryLagSeconds: async () => 12.5,
    });
    metrics.attempt('webhook', 'retry');
    metrics.attempt('webhook', 'retry');
    metrics.attempt('webhook', 'failed');
    metrics.attempt('ssf', 'delivered');

    const text = await registry.metrics();
    expect(text).toContain(
      `${DELIVERY_METRIC_NAMES.pending}{kind="webhook"} 3`
    );
    expect(text).toContain(`${DELIVERY_METRIC_NAMES.pending}{kind="ssf"} 0`);
    expect(text).toContain(
      `${DELIVERY_METRIC_NAMES.pending}{kind="retired"} 1`
    );
    expect(text).toContain(`${DELIVERY_METRIC_NAMES.lag} 12.5`);
    expect(text).toContain(
      `${DELIVERY_METRIC_NAMES.attempts}{kind="webhook",result="retry"} 2`
    );
    expect(text).toContain(
      `${DELIVERY_METRIC_NAMES.attempts}{kind="webhook",result="failed"} 1`
    );
    expect(text).toContain(
      `${DELIVERY_METRIC_NAMES.attempts}{kind="ssf",result="delivered"} 1`
    );
  });

  it('reports NaN when the queue cannot be read, and says so', async () => {
    const { registry, warn } = setup({
      pendingByKind: async () => {
        throw new Error('down');
      },
      deliveryLagSeconds: async () => {
        throw new Error('down');
      },
    });
    const text = await registry.metrics();
    expect(text).toContain(
      `${DELIVERY_METRIC_NAMES.pending}{kind="webhook"} Nan`
    );
    expect(text).toContain(`${DELIVERY_METRIC_NAMES.lag} Nan`);
    expect(warn).toHaveBeenCalledTimes(2);
  });

  it('reports the deliveries held for an unavailable signer, 0 before the role starts (#495)', async () => {
    const registry = new Registry();
    const role: { held?: { count: number; oldestSeconds: number } } = {};
    registerDeliveryMetrics(registry, {
      store: {
        pendingByKind: async () => ({}),
        deliveryLagSeconds: async () => 0,
      },
      kinds: ['ssf'],
      now: () => 1_000,
      warn: vi.fn(),
      signerHeld: () => role.held,
    });
    let text = await registry.metrics();
    expect(text).toContain(`${DELIVERY_METRIC_NAMES.signerHeld} 0`);
    expect(text).toContain(`${DELIVERY_METRIC_NAMES.signerHeldOldest} 0`);

    role.held = { count: 2, oldestSeconds: 900 };
    text = await registry.metrics();
    expect(text).toContain(`${DELIVERY_METRIC_NAMES.signerHeld} 2`);
    expect(text).toContain(`${DELIVERY_METRIC_NAMES.signerHeldOldest} 900`);
  });
});
