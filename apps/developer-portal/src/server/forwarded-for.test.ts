import { afterEach, describe, expect, it, vi } from 'vitest';

// Stands in for Start's getRequestIP(), which returns the srvx request's `ip`.
const { getRequestIP } = vi.hoisted(() => ({ getRequestIP: vi.fn() }));
vi.mock('@tanstack/react-start/server', () => ({ getRequestIP }));

import { withForwardedFor } from './forwarded-for';

/** The SDK's and the flow test's requests to the realm carry the visitor's address. */
describe('withForwardedFor', () => {
  afterEach(() => {
    vi.resetAllMocks();
  });

  /** The headers a token request leaves with, while `address` is served. */
  async function sentFor(address: string | undefined): Promise<Headers> {
    getRequestIP.mockReturnValue(address);
    const send = vi.fn(
      async (_input: string, _init?: RequestInit) => new Response('{}')
    );
    await withForwardedFor(send)('https://id.example/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'x-forwarded-for': 'x',
      },
      body: 'a=b',
    });
    expect(send.mock.calls[0]?.[1]).toMatchObject({
      method: 'POST',
      body: 'a=b',
    });
    return new Headers(send.mock.calls[0]?.[1]?.headers);
  }

  it('sends the one address, and keeps the request as it is', async () => {
    const headers = await sentFor('203.0.113.7');
    expect(headers.get('x-forwarded-for')).toBe('203.0.113.7');
    expect(headers.get('content-type')).toBe(
      'application/x-www-form-urlencoded'
    );
    expect((await sentFor('::ffff:203.0.113.7')).get('x-forwarded-for')).toBe(
      '203.0.113.7'
    );
  });

  it('adds no header when no visitor is served', async () => {
    expect((await sentFor(undefined)).get('x-forwarded-for')).toBe('x');
  });
});
