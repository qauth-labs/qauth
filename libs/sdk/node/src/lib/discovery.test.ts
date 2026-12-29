import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  configurationUrl,
  DiscoveryCache,
  parseMetadata,
} from './discovery.js';
import type { LoginError } from './errors.js';
import { MAX_RESPONSE_BYTES } from './http.js';

/** The metadata discovery of #598: the issuer check, the endpoint rules and the bounded cache. */

const ISSUER = 'https://as.example.com';
const GOOD = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/oauth/authorize`,
  token_endpoint: `${ISSUER}/oauth/token`,
  jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  code_challenge_methods_supported: ['S256'],
};

afterEach(() => {
  vi.useRealTimers();
});

const codeOf = (fn: () => unknown) => {
  try {
    fn();
  } catch (error) {
    return (error as LoginError).code;
  }
  return undefined;
};

describe('configurationUrl', () => {
  it('appends the well-known path, dropping a trailing slash (openid-connect-discovery-1_0 §4.1)', () => {
    expect(configurationUrl(ISSUER)).toBe(
      `${ISSUER}/.well-known/openid-configuration`
    );
    expect(configurationUrl(`${ISSUER}/realms/acme/`)).toBe(
      `${ISSUER}/realms/acme/.well-known/openid-configuration`
    );
  });
});

describe('parseMetadata', () => {
  it('accepts the metadata of the configured issuer', () => {
    expect(parseMetadata(GOOD, ISSUER, true).token_endpoint).toBe(
      GOOD.token_endpoint
    );
  });

  it.each([
    ['another issuer', { issuer: 'https://attacker.example.com' }],
    ['the issuer with a trailing slash', { issuer: `${ISSUER}/` }],
    [
      'an http token endpoint',
      { token_endpoint: 'http://as.example.com/oauth/token' },
    ],
    [
      'a relative authorization endpoint',
      { authorization_endpoint: '/oauth/authorize' },
    ],
    [
      'an endpoint with credentials',
      { token_endpoint: 'https://u:p@as.example.com/token' },
    ],
    ['no jwks_uri for openid', { jwks_uri: undefined }],
    ['PKCE without S256', { code_challenge_methods_supported: ['plain'] }],
    [
      'a non-boolean iss flag',
      { authorization_response_iss_parameter_supported: 'yes' },
    ],
  ])('refuses %s', (_name, change) => {
    expect(
      codeOf(() => parseMetadata({ ...GOOD, ...change }, ISSUER, true))
    ).toBe('discovery_failed');
  });

  it('takes plain http endpoints only on this machine, for an http issuer on localhost', () => {
    const local = 'http://localhost:3000';
    const metadata = {
      issuer: local,
      authorization_endpoint: `${local}/oauth/authorize`,
      token_endpoint: 'http://127.0.0.1:3000/oauth/token',
      jwks_uri: `${local}/.well-known/jwks.json`,
    };
    expect(parseMetadata(metadata, local, true).token_endpoint).toBe(
      metadata.token_endpoint
    );
    expect(
      codeOf(() =>
        parseMetadata(
          { ...metadata, token_endpoint: 'http://tokens.example.net/token' },
          local,
          true
        )
      )
    ).toBe('discovery_failed');
  });

  it('refuses a body that is not an object', () => {
    expect(codeOf(() => parseMetadata([GOOD], ISSUER, true))).toBe(
      'discovery_failed'
    );
  });
});

describe('DiscoveryCache', () => {
  function counting(body: unknown = GOOD, status = 200) {
    const calls: string[] = [];
    const fetch = async (url: string) => {
      calls.push(url);
      return Response.json(body, { status });
    };
    return { calls, fetch };
  }

  it('fetches once for concurrent and later callers while fresh', async () => {
    const { calls, fetch } = counting();
    const cache = new DiscoveryCache(ISSUER, true, 3600, {
      fetch,
      timeoutMs: 1000,
    });
    await Promise.all([cache.get(), cache.get(), cache.get()]);
    await cache.get();
    expect(calls).toEqual([`${ISSUER}/.well-known/openid-configuration`]);
  });

  it('fetches again once its time is up, and uses nothing past it', async () => {
    const { calls, fetch } = counting();
    const cache = new DiscoveryCache(ISSUER, true, 60, {
      fetch,
      timeoutMs: 1000,
    });
    await cache.get();
    vi.setSystemTime(Date.now() + 61_000);
    await cache.get();
    expect(calls).toHaveLength(2);
  });

  it('caches no failure', async () => {
    let fail = true;
    const fetch = async () =>
      fail ? new Response('down', { status: 503 }) : Response.json(GOOD);
    const cache = new DiscoveryCache(ISSUER, true, 3600, {
      fetch,
      timeoutMs: 1000,
    });
    await expect(cache.get()).rejects.toMatchObject({
      code: 'discovery_failed',
    });
    fail = false;
    await expect(cache.get()).resolves.toMatchObject({ issuer: ISSUER });
  });

  it('refuses a document larger than the bound as a network error', async () => {
    const huge = { ...GOOD, padding: 'x'.repeat(MAX_RESPONSE_BYTES) };
    const { fetch } = counting(huge);
    const cache = new DiscoveryCache(ISSUER, true, 3600, {
      fetch,
      timeoutMs: 1000,
    });
    await expect(cache.get()).rejects.toMatchObject({ code: 'network_error' });
  });

  it('refuses a document that is not JSON', async () => {
    const fetch = async () => new Response('<html>', { status: 200 });
    const cache = new DiscoveryCache(ISSUER, true, 3600, {
      fetch,
      timeoutMs: 1000,
    });
    await expect(cache.get()).rejects.toMatchObject({
      code: 'discovery_failed',
    });
  });

  it('asks the transport not to follow redirects, and bounds its time', async () => {
    let seen: RequestInit | undefined;
    const fetch = async (_url: string, init?: RequestInit) => {
      seen = init;
      return Response.json(GOOD);
    };
    await new DiscoveryCache(ISSUER, true, 3600, {
      fetch,
      timeoutMs: 1000,
    }).get();
    expect(seen?.redirect).toBe('manual');
    expect(seen?.signal).toBeInstanceOf(AbortSignal);
  });
});
