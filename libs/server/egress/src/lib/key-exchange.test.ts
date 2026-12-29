import { PREFERRED_TLS_GROUPS } from '@qauth-labs/core-crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  type LocalFixtureTls,
  type LocalHttpsFixture,
  startLocalHttpsFixture,
} from '../testing/loopback-fixture';
import { createTestEgressClient } from './egress-client';
import { EGRESS_TLS_GROUPS } from './exchange';

/*
 * THE KEY EXCHANGE OF EGRESS (#1188), over real TLS to local servers through
 * the test client: the same exchange a fetch process runs, in this process.
 * Egress offers the hybrid post-quantum X25519MLKEM768 first and still
 * reaches a server without it, over a classical group; the client counts
 * each connection by the group it negotiated and logs a classical server by
 * host, never by URL.
 */

const fixtures: LocalHttpsFixture[] = [];

afterEach(async () => {
  vi.useRealTimers();
  while (fixtures.length > 0) await fixtures.pop()?.close();
});

/** A local HTTPS server with `tls` over Node's defaults. */
async function server(tls: LocalFixtureTls): Promise<LocalHttpsFixture> {
  const fixture = await startLocalHttpsFixture(undefined, tls);
  fixtures.push(fixture);
  return fixture;
}

function recordingLogger() {
  return { warn: vi.fn(), info: vi.fn() };
}

describe('egress TLS groups', () => {
  it('offer X25519MLKEM768 first, with key shares for it and X25519, then the classical groups', () => {
    expect(EGRESS_TLS_GROUPS).toBe('*X25519MLKEM768:*X25519:P-256:P-384:P-521');
    // A fetch process imports only Node's built-ins, so the list is written
    // out there: it must stay the one every other connection prefers.
    expect(EGRESS_TLS_GROUPS).toBe(PREFERRED_TLS_GROUPS);
  });

  it('negotiate X25519MLKEM768 with a server that offers both groups', async () => {
    const fixture = await server({ ecdhCurve: 'X25519MLKEM768:X25519' });
    const logger = recordingLogger();
    const egress = createTestEgressClient({ logger });

    const response = await egress.request({
      method: 'GET',
      url: `${fixture.origin}/jwks.json`,
      purpose: 'jwks',
      source: 'client',
    });

    expect(response.status).toBe(200);
    expect(egress.keyExchanges()).toEqual({ jwks: { X25519MLKEM768: 1 } });
    expect(logger.info).not.toHaveBeenCalled();
    expect(logger.warn).not.toHaveBeenCalled();
  });
});

describe('a classical-only server', () => {
  it('is still reached, and counted and logged by host once an hour', async () => {
    const fixture = await server({ ecdhCurve: 'X25519' });
    const logger = recordingLogger();
    const egress = createTestEgressClient({ logger });
    const call = () =>
      egress.request({
        method: 'POST',
        url: `${fixture.origin}/hooks/delivery?token=s3cr3t-in-the-url`,
        body: '{}',
        purpose: 'webhook',
        source: 'client',
      });
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-12-04T09:00:00Z'));

    expect((await call()).status).toBe(200);
    expect((await call()).status).toBe(200);

    expect(egress.keyExchanges()).toEqual({ webhook: { X25519: 2 } });
    expect(egress.counts()).toEqual({});
    expect(logger.warn).not.toHaveBeenCalled();
    expect(logger.info).toHaveBeenCalledTimes(1);
    expect(logger.info).toHaveBeenCalledWith(
      {
        purpose: 'webhook',
        source: 'client',
        host: 'localhost',
        keyExchange: 'X25519',
      },
      'egress TLS key exchange is classical only: the server offers no X25519MLKEM768'
    );
    expect(JSON.stringify(logger.info.mock.calls)).not.toMatch(
      /s3cr3t|hooks|token/
    );

    vi.setSystemTime(new Date('2026-12-04T10:00:01Z'));
    await call();
    expect(logger.info).toHaveBeenCalledTimes(2);
  });

  it('is counted under the curve a TLS 1.2 server picks', async () => {
    const fixture = await server({ ecdhCurve: 'P-256', maxVersion: 'TLSv1.2' });
    const egress = createTestEgressClient();

    await egress.request({
      method: 'GET',
      url: fixture.origin,
      purpose: 'oidc',
      source: 'client',
    });

    expect(egress.keyExchanges()).toEqual({ oidc: { prime256v1: 1 } });
  });
});
