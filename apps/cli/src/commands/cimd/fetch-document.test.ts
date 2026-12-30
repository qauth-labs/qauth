import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  CIMD_FETCH_TIMEOUT_MS,
  CIMD_MAX_DOCUMENT_BYTES,
  fetchCimdDocument,
  type FetchDependencies,
  type ResolvedAddress,
} from './fetch-document';
import { isPublicAddress } from './public-address';

/**
 * The CLI's own fetch of a client metadata document (#604): every address of
 * the host must be public, the connection goes to the address that was
 * checked, no redirect is followed, and the server's deadline and size limit
 * hold.
 */

const URL_OF_DOCUMENT = 'https://app.example.com/oauth/client.json';
const PUBLIC: ResolvedAddress = { address: '93.184.215.14', family: 4 };

function dependencies(
  addresses: readonly ResolvedAddress[] | Error,
  answer: Awaited<ReturnType<FetchDependencies['get']>> = {
    status: 200,
    body: '{}',
  }
) {
  const get = vi.fn<FetchDependencies['get']>(async () => answer);
  const resolve = vi.fn<FetchDependencies['resolve']>(async () => {
    if (addresses instanceof Error) throw addresses;
    return addresses;
  });
  return { resolve, get };
}

describe('isPublicAddress', () => {
  it.each([
    '93.184.215.14',
    '8.8.8.8',
    '2606:2800:21f:cb07:6820:80da:af6b:8b2c',
    '2a00:1450:4001:82a::200e',
  ])('takes %s', (address) => {
    expect(isPublicAddress(address)).toBe(true);
  });

  it.each([
    '0.0.0.0',
    '10.0.0.9',
    '100.64.0.1',
    '127.0.0.1',
    '169.254.169.254',
    '172.16.0.1',
    '192.0.0.8',
    '192.0.2.1',
    '192.168.1.1',
    '198.18.0.1',
    '198.51.100.1',
    '203.0.113.1',
    '224.0.0.1',
    '240.0.0.1',
    '255.255.255.255',
    '::',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:10.0.0.1',
    '64:ff9b::a00:1',
    'fc00::1',
    'fd00:ec2::254',
    'fe80::1',
    'ff02::1',
    '2001::1',
    '2001:db8::1',
    '2002:a00:1::1',
    '3fff::1',
    'app.example.com',
    '',
  ])('refuses %s', (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });
});

describe('fetchCimdDocument', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('fetches from the checked address and answers the JSON', async () => {
    const deps = dependencies([PUBLIC], {
      status: 200,
      body: '{"client_id":"x"}',
    });
    expect(await fetchCimdDocument(URL_OF_DOCUMENT, deps)).toEqual({
      ok: true,
      json: { client_id: 'x' },
    });
    expect(deps.resolve).toHaveBeenCalledWith('app.example.com');
    expect(deps.get).toHaveBeenCalledWith(
      new URL(URL_OF_DOCUMENT),
      PUBLIC,
      expect.objectContaining({ maxBytes: CIMD_MAX_DOCUMENT_BYTES })
    );
  });

  it.each([
    ['a private address', [{ address: '10.0.0.9', family: 4 }]],
    ['a loopback address', [{ address: '127.0.0.1', family: 4 }]],
    ['a link-local address', [{ address: '169.254.169.254', family: 4 }]],
    [
      'a public and a private address',
      [PUBLIC, { address: '192.168.0.10', family: 4 }],
    ],
    ['an IPv6 loopback', [{ address: '::1', family: 6 }]],
  ] as const)(
    'refuses a host with %s and sends nothing',
    async (_name, addresses) => {
      const deps = dependencies(addresses);
      expect(await fetchCimdDocument(URL_OF_DOCUMENT, deps)).toEqual({
        ok: false,
        problem: { kind: 'address' },
      });
      expect(deps.get).not.toHaveBeenCalled();
    }
  );

  it('resolves an IPv6 literal without its brackets', async () => {
    const deps = dependencies([{ address: '::1', family: 6 }]);
    await fetchCimdDocument('https://[::1]/client.json', deps);
    expect(deps.resolve).toHaveBeenCalledWith('::1');
  });

  it('answers a network problem for a name that does not resolve', async () => {
    const deps = dependencies(new Error('ENOTFOUND'));
    expect(await fetchCimdDocument(URL_OF_DOCUMENT, deps)).toEqual({
      ok: false,
      problem: { kind: 'network' },
    });
    expect(await fetchCimdDocument(URL_OF_DOCUMENT, dependencies([]))).toEqual({
      ok: false,
      problem: { kind: 'network' },
    });
  });

  it.each([
    [
      { status: 404, body: '' },
      { kind: 'status', status: 404 },
    ],
    [
      { status: 503, body: '' },
      { kind: 'status', status: 503 },
    ],
    [{ status: 200, body: '<html>' }, { kind: 'not_json' }],
    [{ problem: { kind: 'redirect' } }, { kind: 'redirect' }],
    [
      { problem: { kind: 'size', maxBytes: CIMD_MAX_DOCUMENT_BYTES } },
      { kind: 'size', maxBytes: CIMD_MAX_DOCUMENT_BYTES },
    ],
  ] as const)('turns %j into the problem %j', async (answer, problem) => {
    expect(
      await fetchCimdDocument(URL_OF_DOCUMENT, dependencies([PUBLIC], answer))
    ).toEqual({
      ok: false,
      problem,
    });
  });

  it('gives up at the deadline, from resolution to the last byte', async () => {
    vi.useFakeTimers();
    const deps: FetchDependencies = {
      resolve: async () => [PUBLIC],
      get: () => new Promise(() => undefined),
    };
    const fetched = fetchCimdDocument(URL_OF_DOCUMENT, deps);
    await vi.advanceTimersByTimeAsync(CIMD_FETCH_TIMEOUT_MS);
    expect(await fetched).toEqual({ ok: false, problem: { kind: 'timeout' } });
  });

  it.each(['https://127.0.0.1/client.json', 'https://[::1]/client.json'])(
    'refuses %s on the real resolver, without connecting',
    async (url) => {
      expect(await fetchCimdDocument(url)).toEqual({
        ok: false,
        problem: { kind: 'address' },
      });
    }
  );
});
