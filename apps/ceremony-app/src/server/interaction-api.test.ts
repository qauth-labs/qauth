import { describe, expect, it, vi } from 'vitest';

import { createStepReader, parseInteractionApiUrl } from './interaction-api';

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const BASE = 'http://auth-server:3000';

const answer = (status: number, body?: unknown) =>
  vi.fn<typeof fetch>(async () =>
    body === undefined
      ? new Response(null, { status })
      : new Response(JSON.stringify(body), {
          status,
          headers: { 'content-type': 'application/json' },
        })
  );

describe('parseInteractionApiUrl', () => {
  it('takes an http or https origin', () => {
    expect(parseInteractionApiUrl('http://auth-server:3000')).toBe(
      'http://auth-server:3000'
    );
    expect(parseInteractionApiUrl(' https://realm.example/ ')).toBe(
      'https://realm.example'
    );
  });

  it('refuses a missing value, another scheme, credentials, a path, a query or a fragment', () => {
    expect(() => parseInteractionApiUrl(undefined)).toThrow(/is not set/);
    expect(() => parseInteractionApiUrl(' ')).toThrow(/is not set/);
    expect(() => parseInteractionApiUrl('auth-server:3000')).toThrow(
      /http or https/
    );
    expect(() => parseInteractionApiUrl('not a url')).toThrow(/not a URL/);
    expect(() => parseInteractionApiUrl('file:///etc/passwd')).toThrow(
      /http or https/
    );
    expect(() => parseInteractionApiUrl('http://user:pw@auth-server')).toThrow(
      /user name/
    );
    expect(() => parseInteractionApiUrl('http://auth-server/api')).toThrow(
      /origin/
    );
    expect(() => parseInteractionApiUrl('http://auth-server/?a=1')).toThrow(
      /origin/
    );
    expect(() => parseInteractionApiUrl('http://auth-server/#a')).toThrow(
      /origin/
    );
  });
});

describe('createStepReader', () => {
  it('reads the step at the contract path, with no cookie and no credential', async () => {
    const fetch = answer(200, { step: 'urn:qauth:ia:identifier:v1-rc.0' });
    const read = createStepReader({ baseUrl: BASE, fetch });
    const result = await read(ID);

    expect(result).toEqual({
      kind: 'step',
      interaction: { step: 'urn:qauth:ia:identifier:v1-rc.0' },
    });
    expect(fetch).toHaveBeenCalledOnce();
    const [url, init] = fetch.mock.calls[0] ?? [];
    expect(String(url)).toBe(`${BASE}/interaction/v1-rc.0/${ID}`);
    expect(init?.method ?? 'GET').toBe('GET');
    expect(init?.redirect).toBe('manual');
    const headers = new Headers(init?.headers);
    expect(headers.get('cookie')).toBeNull();
    expect(headers.get('authorization')).toBeNull();
  });

  it('reads an id that is not an interaction id as ended, without asking', async () => {
    const fetch = answer(200, { step: 'x' });
    const read = createStepReader({ baseUrl: BASE, fetch });
    for (const id of [
      '',
      'a'.repeat(42),
      'a'.repeat(44),
      `${'a'.repeat(42)}/`,
      '../../x',
    ]) {
      expect(await read(id)).toEqual({ kind: 'ended' });
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  it('reads 410 as ended', async () => {
    const read = createStepReader({
      baseUrl: BASE,
      fetch: answer(410, { code: 'x' }),
    });
    expect(await read(ID)).toEqual({ kind: 'ended' });
  });

  it('reads the declared problems as refused, with their code and trace id', async () => {
    for (const status of [421, 429, 500, 503]) {
      const read = createStepReader({
        baseUrl: BASE,
        fetch: answer(status, { code: 'some_code', trace_id: 'trace-9' }),
      });
      expect(await read(ID)).toEqual({
        kind: 'refused',
        status,
        code: 'some_code',
        apiTraceId: 'trace-9',
      });
    }
    const bare = createStepReader({
      baseUrl: BASE,
      fetch: answer(503, ['not', 'a', 'problem']),
    });
    expect(await bare(ID)).toEqual({ kind: 'refused', status: 503 });
  });

  it('reads anything the contract does not declare as unreachable', async () => {
    const cases: Array<[typeof fetch, string]> = [
      [answer(404, {}), 'undeclared status 404'],
      [answer(302), 'undeclared status 302'],
      [answer(200, { nope: true }), 'a 200 without a step'],
      [answer(200, ['step']), 'a 200 without a step'],
      [
        vi.fn<typeof fetch>(() =>
          Promise.reject(new TypeError('fetch failed'))
        ),
        'request failed (TypeError)',
      ],
    ];
    for (const [fetch, reason] of cases) {
      const read = createStepReader({ baseUrl: BASE, fetch });
      expect(await read(ID)).toEqual({ kind: 'unreachable', reason });
    }
  });

  it('gives up after its time limit', async () => {
    const hang = vi.fn<typeof fetch>(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () =>
            reject(init.signal?.reason)
          );
        })
    );
    const read = createStepReader({
      baseUrl: BASE,
      fetch: hang,
      timeoutMs: 20,
    });
    expect(await read(ID)).toEqual({
      kind: 'unreachable',
      reason: 'timed out',
    });
  });
});
