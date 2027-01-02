import type { AppAssertionRequest } from '@qauth-labs/plugin-sdk/credential-adapter';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { fakeAdapter, NOW, ORIGIN } from '../testing/fake-platform';
import { AdapterSetupError, createAdapterContext } from './adapter-context';

/** What an adapter is handed (#1657, #1716), and what it cannot do with it. */

function open(
  members: Parameters<typeof fakeAdapter>[0] = {},
  config: unknown = {}
) {
  const request = vi.fn(async () => ({
    status: 302,
    headers: { location: 'https://other.example/' },
    body: Buffer.from('moved'),
    url: 'https://code.example/',
    redirects: 0,
  }));
  const signAppAssertion = vi.fn(async () => 'header.claims.signature');
  const log = {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  };
  const opened = createAdapterContext(fakeAdapter(members), {
    identity: { upstreamId: '4711', config, signAppAssertion },
    egress: { request },
    realmName: 'main',
    log,
    now: () => NOW,
  });
  return { ...opened, request, signAppAssertion, log };
}

describe('the context of an adapter', () => {
  it('has the four members of the contract, and a config nobody changes', () => {
    const { context } = open();
    expect(Object.keys(context).sort()).toEqual([
      'config',
      'egress',
      'log',
      'signAppAssertion',
    ]);
    expect(context.config).toEqual({ origin: ORIGIN });
    for (const part of [context, context.config, context.egress, context.log])
      expect(Object.isFrozen(part)).toBe(true);
  });

  it.each([
    ['a config its schema refuses', {}, { origin: 'not a url' }],
    ['no origin', { origins: () => [] }, {}],
    ['an origin without TLS', { origins: () => ['http://code.example'] }, {}],
  ])('is not made for %s', (_, members, config) => {
    expect(() => open(members, config)).toThrow(AdapterSetupError);
  });

  it('says which member of a config is wrong, and never its value', () => {
    const configSchema = z.object({ origin: z.url(), region: z.literal('eu') });
    expect(() =>
      open({ configSchema } as never, { origin: 'hunter2', region: 'eu' })
    ).toThrow(/takes: origin$/);
  });
});

describe('the calls of an adapter', () => {
  it('go to the origins it names, as calls of the operator for the realm, and answer a redirect as it is', async () => {
    const { context, request } = open();
    const answer = await context.egress.request({
      method: 'POST',
      url: `${ORIGIN}/api/tokens?x=1`,
      headers: { authorization: 'Bearer a' },
      body: '{}',
    });
    expect(request).toHaveBeenCalledExactlyOnceWith({
      method: 'POST',
      url: `${ORIGIN}/api/tokens?x=1`,
      headers: { authorization: 'Bearer a' },
      body: '{}',
      purpose: 'credential-adapter',
      source: 'operator',
      realm: 'main',
      redirect: 'manual',
    });
    expect(answer).toEqual({
      status: 302,
      headers: { location: 'https://other.example/' },
      body: Buffer.from('moved'),
    });
  });

  it.each([
    'https://other.example/api',
    'https://code.example.other.example/api',
    'https://code.example:8443/api',
    'http://code.example/api',
    'https://code.example@other.example/api',
    '/api',
  ])('never go to %s', async (url) => {
    const { context, request } = open();
    await expect(
      context.egress.request({ method: 'GET', url })
    ).rejects.toThrow('one of the origins the adapter names');
    expect(request).not.toHaveBeenCalled();
  });

  it('use no other method than the contract names', async () => {
    const { context, request } = open();
    await expect(
      context.egress.request({ method: 'HEAD' as never, url: `${ORIGIN}/` })
    ).rejects.toThrow('egress method');
    expect(request).not.toHaveBeenCalled();
  });
});

describe('the assertions of an adapter', () => {
  it('say the identity and a short life, and nothing the adapter chose', async () => {
    const { context, signAppAssertion } = open();
    await context.signAppAssertion({ lifetimeSeconds: 60 });
    expect(signAppAssertion).toHaveBeenCalledExactlyOnceWith({
      iss: '4711',
      iat: NOW / 1000,
      exp: NOW / 1000 + 60,
    });
  });

  it.each<[string, object]>([
    ['another member', { lifetimeSeconds: 60, iss: 'another' }],
    ['a life of 601 seconds', { lifetimeSeconds: 601 }],
    ['no life', { lifetimeSeconds: 0 }],
    ['half a second', { lifetimeSeconds: 0.5 }],
    ['none', {}],
  ])('are not signed for %s', async (_, asked) => {
    const { context, signAppAssertion } = open();
    await expect(
      context.signAppAssertion(asked as AppAssertionRequest)
    ).rejects.toThrow(TypeError);
    expect(signAppAssertion).not.toHaveBeenCalled();
  });
});

describe('the log of an adapter', () => {
  it('holds no assertion it was given, and no value that looks like a secret', async () => {
    const { context, log } = open();
    const assertion = await context.signAppAssertion({ lifetimeSeconds: 60 });
    context.log.warn(
      {
        status: 403,
        sent: [`Bearer ${assertion}`],
        answer: { location: 'https://x-token:hunter2@code.example/acme/one' },
        error: new Error(`refused ${assertion}`),
      },
      `the host refused ${assertion}`
    );
    expect(log.warn).toHaveBeenCalledExactlyOnceWith(
      {
        credentialAdapter: {
          status: 403,
          sent: ['[Redacted]'],
          answer: { location: '[Redacted]' },
          error: { name: 'Error', message: '[Redacted]' },
        },
      },
      '[Redacted]'
    );
  });

  it('keeps plain fields under a key of its own, and cuts what is nested too deep', () => {
    const { context, log } = open();
    const loop: Record<string, unknown> = {};
    loop['loop'] = loop;
    context.log.info({ jti: 'mine', loop }, 'found the repository');
    const [fields, message] = log.info.mock.calls[0] ?? [];
    expect(Object.keys(fields)).toEqual(['credentialAdapter']);
    expect(fields.credentialAdapter.jti).toBe('mine');
    expect(JSON.stringify(fields)).toContain('[Redacted]');
    expect(message).toBe('found the repository');
  });
});
