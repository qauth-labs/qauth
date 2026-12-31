import { gzipSync } from 'node:zlib';

import { describe, expect, it } from 'vitest';

import {
  NO_STATUS_LIST_FETCH,
  readStatusListResponse,
  type StatusListHttpResponse,
} from './status-list-fetch';
import {
  MAX_STATUS_LIST_TOKEN_BYTES,
  STATUS_LIST_TOKEN_MEDIA_TYPE,
} from './status-list-spec';

const FAILED = { outcome: 'failed' };

/** Read a response that is right but for what `overrides` changes. */
function read(
  body: string | Buffer,
  overrides: {
    readonly status?: number;
    readonly headers?: StatusListHttpResponse['headers'];
  } = {}
) {
  return readStatusListResponse({
    status: overrides.status ?? 200,
    headers: {
      'content-type': STATUS_LIST_TOKEN_MEDIA_TYPE,
      ...overrides.headers,
    },
    body: Buffer.from(body),
  });
}

describe('readStatusListResponse (#297)', () => {
  it('returns the token of a well-formed response', () => {
    expect(read('header.payload.signature\n')).toEqual({
      outcome: 'ok',
      token: 'header.payload.signature',
    });
  });

  it('accepts a media type in another case and with parameters', () => {
    expect(
      read('a.b.c', {
        headers: {
          'content-type': 'Application/StatusList+JWT; charset=utf-8',
        },
      }).outcome
    ).toBe('ok');
  });

  it.each([204, 206, 302, 304, 403, 404, 421, 500])(
    'refuses a %i, whatever its body',
    (status) => {
      expect(read('a.b.c', { status })).toEqual(FAILED);
    }
  );

  it.each([
    ['an HTML error page', 'text/html'],
    ['a JSON error body', 'application/json'],
    ['a plain JWT', 'application/jwt'],
    ['no content type', undefined],
  ])('refuses %s', (_label, contentType) => {
    // Without this the JWS parser is handed a captive-portal page and every
    // downstream failure is misreported as "unverifiable token".
    expect(read('a.b.c', { headers: { 'content-type': contentType } })).toEqual(
      FAILED
    );
  });

  it('refuses an empty body', () => {
    expect(read('   ')).toEqual(FAILED);
  });

  it('takes a body of the limit and refuses one over it', () => {
    expect(read(Buffer.alloc(MAX_STATUS_LIST_TOKEN_BYTES, 'x')).outcome).toBe(
      'ok'
    );
    expect(read(Buffer.alloc(MAX_STATUS_LIST_TOKEN_BYTES + 1, 'x'))).toEqual(
      FAILED
    );
  });

  it('decodes gzip', () => {
    // draft-14 §8.2: the response SHOULD use gzip Content-Encoding.
    expect(
      read(gzipSync('a.b.c'), { headers: { 'content-encoding': 'gzip' } })
    ).toEqual({ outcome: 'ok', token: 'a.b.c' });
  });

  it.each([
    [
      'inflates past the limit',
      gzipSync(Buffer.alloc(MAX_STATUS_LIST_TOKEN_BYTES + 1, 'x')),
      'gzip',
    ],
    ['is not the gzip it claims to be', Buffer.from('a.b.c'), 'gzip'],
    ['uses a coding that was not offered', Buffer.from('a.b.c'), 'br'],
    ['is gzip twice', gzipSync(gzipSync('a.b.c')), 'gzip, gzip'],
  ])('refuses a body that %s', (_label, body, coding) => {
    expect(read(body, { headers: { 'content-encoding': coding } })).toEqual(
      FAILED
    );
  });
});

describe('NO_STATUS_LIST_FETCH', () => {
  it('fetches nothing', async () => {
    expect(
      await NO_STATUS_LIST_FETCH({
        uri: 'https://issuer.example/lists/1',
        timeoutMs: 1_000,
      })
    ).toEqual(FAILED);
  });
});
