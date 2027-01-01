import { Writable } from 'node:stream';

import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';

import { answerRouteNotFound } from '../app/helpers/request-bounds';
import {
  buildLoggerOptions,
  censorLoggedQueryParameters,
  LOG_REDACT_CENSOR,
  LOG_REDACT_PATHS,
  LOG_REDACTED_QUERY_PARAMETERS,
  percentEncodingTolerantPattern,
  redactLoggedUrl,
  serializeErrorForLog,
  serializeRequestForLog,
} from './logger';

type EnvSubset = Parameters<typeof buildLoggerOptions>[0];
type LoggerOptions = Exclude<
  ReturnType<typeof buildLoggerOptions>,
  boolean | undefined
>;

const baseEnv: EnvSubset = {
  LOG_LEVEL: 'info',
  LOG_PRETTY: false,
  NODE_ENV: 'test',
};

describe('buildLoggerOptions', () => {
  it('honours LOG_LEVEL', () => {
    const options = buildLoggerOptions({
      ...baseEnv,
      LOG_LEVEL: 'warn',
    }) as LoggerOptions;
    expect(options.level).toBe('warn');
  });

  it('does not configure pino-pretty in production even when LOG_PRETTY is on', () => {
    const options = buildLoggerOptions({
      ...baseEnv,
      LOG_PRETTY: true,
      NODE_ENV: 'production',
    }) as LoggerOptions;
    expect(options.stream).toBeUndefined();
  });

  it('writes through pino-pretty in development when LOG_PRETTY is on', () => {
    const options = buildLoggerOptions({
      ...baseEnv,
      LOG_PRETTY: true,
      NODE_ENV: 'development',
    }) as LoggerOptions;
    expect(options.stream).toEqual(
      expect.objectContaining({ write: expect.any(Function) })
    );
    // A pino transport would need files beside the bundle (#1549).
    expect(options).not.toHaveProperty('transport');
  });

  it('exposes a stable set of redaction paths covering core secret fields', () => {
    expect(LOG_REDACT_PATHS).toContain('req.headers.authorization');
    expect(LOG_REDACT_PATHS).toContain('req.headers.cookie');
    expect(LOG_REDACT_PATHS).toContain('password');
    expect(LOG_REDACT_PATHS).toContain('client_secret');
    expect(LOG_REDACT_PATHS).toContain('refresh_token');
    expect(LOG_REDACT_PATHS).toContain('code_verifier');
    expect(LOG_REDACT_PATHS).toContain('otp');
    expect(LOG_REDACT_PATHS).toContain('*.otp');
    expect(LOG_REDACT_PATHS).toContain('captcha_token');
    expect(LOG_REDACT_PATHS).toContain('*.captcha_token');
    expect(LOG_REDACT_PATHS).toContain('recovery_code');
    expect(LOG_REDACT_PATHS).toContain('*.recovery_code');
    expect(LOG_REDACT_PATHS).toContain('codes');
    expect(LOG_REDACT_PATHS).toContain('*.codes');
  });

  // #647, ADR-017 Decision 6: a round of the authorization challenge
  // endpoint carries its auth_session and one answer field in the form body.
  it.each([
    'auth_session',
    'password',
    'new_password',
    'otp',
    'captcha_token',
    'webauthn_response',
  ])('lists %s, at the top and one level down', (name) => {
    expect(LOG_REDACT_PATHS).toContain(name);
    expect(LOG_REDACT_PATHS).toContain(`*.${name}`);
  });

  it('logs no auth_session handle and no answer field of a first-party round (#647)', async () => {
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });
    const app = Fastify({
      logger: { ...(buildLoggerOptions(baseEnv) as LoggerOptions), stream },
    });
    app.post('/oauth/authorize-challenge', async () => ({}));
    const round = {
      auth_session: 'Qm9vbGVhbi1ub3QtYS1yZWFsLWhhbmRsZS0yNTYtYmk',
      password: 'correct-horse-battery',
      new_password: 'staple-new-password',
      otp: '48291377',
      captcha_token: 'pow-solution-1234',
      webauthn_response:
        '{"id":"cred-id-leak","response":{"signature":"sig-leak"}}',
    };
    // As a handler would log it whole, and as an error line logs the body.
    app.log.info(round, 'a round');
    app.log.warn({ body: round }, 'a refused round');
    // A client that puts the handle in the URL, as no client should: the
    // request and response lines carry the URL.
    const answer = await app.inject({
      method: 'POST',
      url: `/oauth/authorize-challenge?auth_session=${round.auth_session}`,
      payload: {},
    });
    await app.close();

    expect(answer.statusCode).toBe(200);

    const serialized = captured.join('');
    for (const value of Object.values(round)) {
      expect(serialized).not.toContain(value);
    }
    for (const leak of ['cred-id-leak', 'sig-leak']) {
      expect(serialized).not.toContain(leak);
    }
    expect(serialized).toContain(
      `/oauth/authorize-challenge?auth_session=${LOG_REDACT_CENSOR}`
    );
  });

  it('redacts passwords, tokens, secrets, authorization headers and cookies in log output', async () => {
    // Use Fastify's own logger (pino) so we exercise the real redaction config
    // end to end and capture the serialised JSON output.
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });

    const loggerOptions = buildLoggerOptions(baseEnv) as LoggerOptions;
    const app = Fastify({ logger: { ...loggerOptions, stream } });

    app.log.info(
      {
        password: 'hunter2',
        client_secret: 'super-secret',
        access_token: 'eyJhbGciOi...',
        refresh_token: 'rt-leak',
        code_verifier: 'pkce-verifier',
        otp: '480213',
        nested: {
          password: 'nested-secret',
          token: 'nested-token',
          otp: '731904',
        },
        req: {
          headers: {
            authorization: 'Bearer leaked-jwt',
            cookie: 'session=leaked',
          },
        },
      },
      'sensitive payload'
    );

    await app.close();

    const serialized = captured.join('');

    for (const secret of [
      'hunter2',
      'super-secret',
      'eyJhbGciOi...',
      'rt-leak',
      'pkce-verifier',
      '480213',
      '731904',
      'nested-secret',
      'nested-token',
      'Bearer leaked-jwt',
      'session=leaked',
    ]) {
      expect(serialized).not.toContain(secret);
    }

    expect(serialized).toContain('[Redacted]');
  });

  it('(OID4VP 1.0 §14.2) redacts the same-device response_code from the request log line', async () => {
    // A real request through Fastify's own request/response logging, so what is
    // asserted is the `req` serializer as the server actually uses it — not a
    // hand-built object. The code is what the wallet's browser brings back to
    // `/interaction/v1-rc.0/wallet/return`; the line must still carry the path.
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });

    const loggerOptions = buildLoggerOptions(baseEnv) as LoggerOptions;
    const app = Fastify({ logger: { ...loggerOptions, stream } });
    app.get('/interaction/v1-rc.0/wallet/return', async () => ({ ok: true }));

    const code = 'gLDFeWTVs5PTZcgEjhwwPpTmxIkXIv0CpyHiURdO_-A';
    await app.inject({
      method: 'GET',
      url: `/interaction/v1-rc.0/wallet/return?response_code=${code}&next=1`,
      headers: { 'accept-version': '1.0.0' },
    });
    await app.close();

    const serialized = captured.join('');
    const requestLine = captured.find((line) => line.includes('"req"'));

    expect(serialized).not.toContain(code);
    expect(serialized).toContain(
      `/interaction/v1-rc.0/wallet/return?response_code=${LOG_REDACT_CENSOR}&next=1`
    );

    // Everything Fastify's default serializer carried is still there.
    const parsed = JSON.parse(requestLine ?? '{}') as {
      req?: Record<string, unknown>;
    };
    expect(parsed.req).toMatchObject({
      method: 'GET',
      url: `/interaction/v1-rc.0/wallet/return?response_code=${LOG_REDACT_CENSOR}&next=1`,
      version: '1.0.0',
      remoteAddress: '127.0.0.1',
    });
    expect(parsed.req).toHaveProperty('host');
    // ...and nothing that was not: the six fields of the pino-http shape Fastify
    // inlined (`remotePort` is undefined under `inject`, so JSON drops it).
    for (const key of Object.keys(parsed.req ?? {})) {
      expect([
        'method',
        'url',
        'version',
        'host',
        'remoteAddress',
        'remotePort',
      ]).toContain(key);
    }
  });

  it('(OID4VP 1.0 §14.2) censors a percent-encoded spelling of the name that the route would still accept', async () => {
    // The premise, proven on the real parser rather than assumed: Fastify
    // percent-decodes the query KEY, so `response%5Fcode=` reaches the handler
    // as `request.query.response_code` and the return route would burn and
    // redeem that code like any other. A wallet or in-app browser that
    // re-encodes the redirect_uri QAuth issued must therefore not be a way to
    // log every live code in the clear.
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });

    const loggerOptions = buildLoggerOptions(baseEnv) as LoggerOptions;
    const app = Fastify({ logger: { ...loggerOptions, stream } });
    app.get('/interaction/v1-rc.0/wallet/return', async (request) => ({
      query: request.query as Record<string, unknown>,
    }));

    const code = 'M2vYt0a7pQxWJ1nR8sKd4LcE9bFgHiUoZ6yT3jN5wA0';
    const response = await app.inject({
      method: 'GET',
      url: `/interaction/v1-rc.0/wallet/return?response%5Fcode=${code}`,
    });
    await app.close();

    expect(response.json()).toEqual({ query: { response_code: code } });

    const serialized = captured.join('');
    expect(serialized).not.toContain(code);
    // The name keeps the spelling the client used; only the value goes.
    expect(serialized).toContain(
      `/interaction/v1-rc.0/wallet/return?response%5Fcode=${LOG_REDACT_CENSOR}`
    );
  });

  it('logs no verification token from the mailed link, on the request line or the unknown-route line', async () => {
    // The verification mail links to `/auth/verify?token=<64 hex>`. Fastify's
    // request and response lines carry the URL, and so does the line the
    // not-found handler writes for a link pasted onto a wrong path.
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });

    const loggerOptions = buildLoggerOptions(baseEnv) as LoggerOptions;
    const app = Fastify({ logger: { ...loggerOptions, stream } });
    app.get('/auth/verify', async () => 'page');
    app.setNotFoundHandler(answerRouteNotFound);

    const token = '0123456789abcdef'.repeat(4);
    const page = await app.inject({
      method: 'GET',
      url: `/auth/verify?token=${token}`,
    });
    const missing = await app.inject({
      method: 'GET',
      url: `/auth/verifyy?token=${token}`,
    });
    await app.close();

    expect(page.statusCode).toBe(200);
    expect(missing.statusCode).toBe(404);
    const serialized = captured.join('');
    expect(serialized).not.toContain(token);
    expect(serialized).toContain(`/auth/verify?token=${LOG_REDACT_CENSOR}`);
    expect(serialized).toContain(
      `/auth/verifyy?token=${LOG_REDACT_CENSOR} not found`
    );
  });
});

describe('the interaction id and the flow cookie in the log (#592)', () => {
  it('logs neither on the request line, the error line or the unknown-route line', async () => {
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });

    const loggerOptions = buildLoggerOptions(baseEnv) as LoggerOptions;
    const app = Fastify({ logger: { ...loggerOptions, stream } });
    app.get('/interaction/v1-rc.0/:id', async (request) => {
      request.log.info({ req: request }, 'read');
      throw new Error('boom');
    });
    app.setNotFoundHandler(answerRouteNotFound);

    const id = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
    const secret = 'Zmxvdy1jb29raWUtc2VjcmV0LW9mLTMyLWJ5dGVzLXg';
    const cookie = `__Host-qauth_flow=${secret}`;
    const read = await app.inject({
      method: 'GET',
      url: `/interaction/v1-rc.0/${id}`,
      headers: { cookie },
    });
    const missing = await app.inject({
      method: 'GET',
      url: `/interaction/v1-rc.0/${id}/nowhere`,
      headers: { cookie },
    });
    await app.close();

    expect(read.statusCode).toBe(500);
    expect(missing.statusCode).toBe(404);
    const serialized = captured.join('');
    expect(serialized).toContain(`/interaction/v1-rc.0/${LOG_REDACT_CENSOR}`);
    expect(serialized).not.toContain(id);
    expect(serialized).not.toContain(secret);
  });
});

/**
 * The interaction-id check read the rest of the URL again for every Interaction
 * API prefix in it, so a request line that repeats `/ui/interaction/wallet`
 * cost the square of its length: about 60 ms for 16 KB, on every request, in
 * the request-line serializer, before the realm resolver or any rate limit.
 * About ten such requests a second stalled the process. The check now reads
 * the URL about once; the bounds below are far above that and far below what
 * the quadratic check took.
 */
describe('redactLoggedUrl on a URL that repeats an Interaction API prefix', () => {
  /** The milliseconds `run` takes. */
  function timed(run: () => void): number {
    const startedAt = performance.now();
    run();
    return performance.now() - startedAt;
  }

  /** A target of about `bytes` bytes made of `unit` repeated. */
  const repeated = (unit: string, bytes: number) =>
    unit.repeat(Math.floor(bytes / unit.length));

  it.each([
    ['the reserved wallet prefix', '/ui/interaction/wallet'],
    [
      'the reserved wallet prefix, after empty segments',
      `/ui/interaction/${'/'.repeat(30)}wallet`,
    ],
    ['the document path', '/interaction/v1-rc.0/openapi.json'],
    ['the wallet prefix encoded', '%2Fui%2Finteraction%2Fwallet'],
    ['the wallet prefix encoded twice', '%252Fui%252Finteraction%252Fwallet'],
  ])('checks a 64 KB target of %s in linear time', (_shape, unit) => {
    const url = repeated(unit, 64 * 1024);
    let logged = '';
    // The quadratic check took 0.6 to 2.4 s for each of these, the linear
    // one a few milliseconds.
    expect(timed(() => (logged = redactLoggedUrl(url)))).toBeLessThan(250);
    // Neither is an id, so the URL stays readable.
    expect(logged).toBe(url);
    // Behind a query separator, the same.
    expect(timed(() => redactLoggedUrl(`/x?next=${url}`))).toBeLessThan(250);
  });

  it('still censors the id behind the last of many reserved prefixes', () => {
    const id = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
    const url = `${repeated('/ui/interaction/wallet', 16 * 1024)}/ui/interaction/${id}`;
    expect(redactLoggedUrl(url)).not.toContain(id);
  });

  it('logs a 16 KB request line of repeated prefixes about as fast as a plain one', async () => {
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });
    const loggerOptions = buildLoggerOptions(baseEnv) as LoggerOptions;
    const app = Fastify({ logger: { ...loggerOptions, stream } });
    app.setNotFoundHandler(answerRouteNotFound);
    // Warm the app up, so the bounds below measure the request line alone.
    await app.inject({ method: 'GET', url: '/ui/interaction/wallet' });

    /** The milliseconds a GET of `url` takes, and its status. */
    const get = async (url: string) => {
      const startedAt = performance.now();
      const { statusCode } = await app.inject({ method: 'GET', url });
      return { statusCode, elapsed: performance.now() - startedAt };
    };
    const url = repeated('/ui/interaction/wallet', 16 * 1024);
    const plain = await get(`/${'a'.repeat(url.length - 1)}`);
    const prefixed = await get(url);
    await app.close();

    expect(prefixed.statusCode).toBe(404);
    // The request line, the completion line and the unknown-route line each
    // censor the URL: about 180 ms with the quadratic check, against a few
    // for a plain URL of the same length. Measured against that URL, so a
    // slow machine slows both.
    expect(prefixed.elapsed).toBeLessThan(3 * plain.elapsed + 40);
    expect(captured.join('')).toContain(
      '/ui/interaction/wallet/ui/interaction/wallet'
    );
  });
});

describe('percentEncodingTolerantPattern', () => {
  it('admits each character plain or percent-encoded, in either hex case', () => {
    const pattern = new RegExp(`^${percentEncodingTolerantPattern('a_b')}$`);

    for (const spelling of ['a_b', 'a%5Fb', 'a%5fb', '%61_b', '%61%5F%62']) {
      expect(pattern.test(spelling)).toBe(true);
    }
    // Case-sensitive on the character (`%41` is `A`), tolerant on the hex
    // digits only; a different character or a malformed escape is not the name.
    for (const spelling of ['%41_b', 'A_b', 'a-b', 'a%5Gb', 'a%5b', 'a_b_']) {
      expect(pattern.test(spelling)).toBe(false);
    }
  });

  it('spells the underscore as the alternation the review asked for', () => {
    expect(percentEncodingTolerantPattern('_')).toBe('(?:_|%5[Ff])');
    expect(percentEncodingTolerantPattern('.')).toBe('(?:\\.|%2[Ee])');
  });

  it('refuses a name outside the RFC 3986 unreserved set at build time', () => {
    for (const name of ['', 'a b', 'a&b', 'a=b', 'a%5Fb', 'ç']) {
      expect(() => percentEncodingTolerantPattern(name)).toThrow(TypeError);
    }
  });
});

describe('redactLoggedUrl', () => {
  it('lists the bearer values that ride in a query string, login_hint (#628), the end-session hints (#675), the mailed pass (#637), the user code of verification_uri_complete (#660) and the search query (#607)', () => {
    expect(LOG_REDACTED_QUERY_PARAMETERS).toEqual([
      'code',
      'id_token',
      'access_token',
      'response_code',
      'token',
      'login_hint',
      'id_token_hint',
      'logout_hint',
      'pass',
      'auth_session',
      'user_code',
      'q',
      'attributeValue',
      'authorization_details',
    ]);
  });

  it('censors the attribute value an admin filters accounts by, in every spelling', async () => {
    for (const name of [
      'attributeValue',
      'attribute%56alue',
      '%61ttributeValue',
    ]) {
      expect(
        redactLoggedUrl(
          `/admin/v1-rc.0/realms/r/users?attribute=email&${name}=ada%40example.com&limit=5`
        ),
        name
      ).toBe(
        `/admin/v1-rc.0/realms/r/users?attribute=email&${name}=${LOG_REDACT_CENSOR}&limit=5`
      );
    }
  });

  it('censors the handle of a wallet request object, and only the handle', () => {
    const handle = 'cmVxdWVzdC1vYmplY3QtaGFuZGxlLW9mLTMyLWJ5dGU';
    expect(redactLoggedUrl(`/oid4vp/request/${handle}`)).toBe(
      `/oid4vp/request/${LOG_REDACT_CENSOR}`
    );
    expect(redactLoggedUrl(`/oid4vp/request/${handle}/?x=1`)).toBe(
      `/oid4vp/request/${LOG_REDACT_CENSOR}/?x=1`
    );
    // As a wallet deep link carries it, inside a query value.
    expect(
      redactLoggedUrl(
        `/x?request_uri=https%3A%2F%2Fa.example%2Foid4vp%2frequest%2F${handle}`
      )
    ).toBe(
      `/x?request_uri=https%3A%2F%2Fa.example%2Foid4vp%2frequest%2F${LOG_REDACT_CENSOR}`
    );
    for (const url of [
      `/oid4vp/%72equest/${handle}`,
      `/oid4vp/request/%2E/${handle}`,
      `/oid4vp/request/x/../${handle}`,
      `/oid4vp/request/${handle}/nowhere`,
    ]) {
      expect(redactLoggedUrl(url), url).toBe(LOG_REDACT_CENSOR);
    }
    expect(redactLoggedUrl('/oid4vp/response')).toBe('/oid4vp/response');
  });

  it('censors the search query, a token pasted into it included, and leaves its limit (#607)', () => {
    const token = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2ln';
    expect(
      redactLoggedUrl(`/developer/v1-rc.1/search?q=${token}&limit=5`)
    ).toBe(`/developer/v1-rc.1/search?q=${LOG_REDACT_CENSOR}&limit=5`);
    expect(
      redactLoggedUrl(
        '/admin/v1-rc.0/realms/r/search?limit=5&%71=ada%40example.com'
      )
    ).toBe(`/admin/v1-rc.0/realms/r/search?limit=5&%71=${LOG_REDACT_CENSOR}`);
  });

  // #671: the response members of the presets the boot loaded, which their
  // form_post bounce carries in the callback's URL. The core names none.
  it('censors from then on the names the boot adds, in every spelling, and nothing else', () => {
    const member = encodeURIComponent(JSON.stringify({ name: 'Ada' }));
    const url = `/upstream/example_idp/callback?code=abc&state=s&preset_member=${member}`;
    expect(redactLoggedUrl(url)).toContain('Ada');

    censorLoggedQueryParameters(['preset_member', 'code']);

    expect(redactLoggedUrl(url)).toBe(
      `/upstream/example_idp/callback?code=${LOG_REDACT_CENSOR}&state=s&preset_member=${LOG_REDACT_CENSOR}`
    );
    expect(redactLoggedUrl(`/x?preset%5Fmember=${member}&y=1`)).toBe(
      `/x?preset%5Fmember=${LOG_REDACT_CENSOR}&y=1`
    );
    // The fixed list is unchanged: the added names are the boot's.
    expect(LOG_REDACTED_QUERY_PARAMETERS).not.toContain('preset_member');
  });

  it('refuses a name it cannot spell tolerantly, and adds none of the names it was given', () => {
    expect(() => censorLoggedQueryParameters(['other_member', 'a b'])).toThrow(
      TypeError
    );
    expect(redactLoggedUrl('/x?other_member=v')).toBe('/x?other_member=v');
  });

  it('censors the mailed pass a notice link carries (#637)', () => {
    const pass = 'p'.repeat(43);
    expect(redactLoggedUrl(`/auth/pass?pass=${pass}`)).not.toContain(pass);
  });

  it('censors the id_token_hint and logout_hint of an end-session request (#675)', () => {
    expect(
      redactLoggedUrl(
        '/oauth/end-session?id_token_hint=eyJh.eyJz.c2ln&logout_hint=alice%40example.com&state=s'
      )
    ).toBe(
      `/oauth/end-session?id_token_hint=${LOG_REDACT_CENSOR}&logout_hint=${LOG_REDACT_CENSOR}&state=s`
    );
  });

  it('censors what an agent wrote in an authorization request (#1695)', () => {
    expect(
      redactLoggedUrl(
        '/oauth/authorize?client_id=c&authorization%5Fdetails=%5B%7B%22purpose%22%3A%22x%22%7D%5D&state=s'
      )
    ).toBe(
      `/oauth/authorize?client_id=c&authorization%5Fdetails=${LOG_REDACT_CENSOR}&state=s`
    );
  });

  it('censors the login_hint of an authorization request (#628)', () => {
    expect(
      redactLoggedUrl(
        '/oauth/authorize?client_id=c&login_hint=alice%40example.com&state=s'
      )
    ).toBe(
      `/oauth/authorize?client_id=c&login_hint=${LOG_REDACT_CENSOR}&state=s`
    );
  });

  it('censors the interaction id of the ceremony page path (#628)', () => {
    const id = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
    expect(redactLoggedUrl(`/ui/interaction/${id}`)).toBe(
      `/ui/interaction/${LOG_REDACT_CENSOR}`
    );
    expect(redactLoggedUrl(`/ui/interaction/${id}?x=1`)).toBe(
      `/ui/interaction/${LOG_REDACT_CENSOR}?x=1`
    );
    expect(redactLoggedUrl(`/ui/x?next=%2Fui%2Finteraction%2F${id}`)).toBe(
      `/ui/x?next=%2Fui%2Finteraction%2F${LOG_REDACT_CENSOR}`
    );
    for (const url of [
      `/ui/interaction/%2E/${id}`,
      `/ui/%69nteraction/${id}`,
    ]) {
      expect(redactLoggedUrl(url), url).not.toContain(id);
    }
  });

  it('censors an id_token or access_token a form_post bounce carried into a callback URL (#599)', () => {
    expect(
      redactLoggedUrl(
        '/upstream/oidc_corp/callback?state=xyz&id_token=eyJh.eyJz.c2ln&access_token=at-1'
      )
    ).toBe(
      `/upstream/oidc_corp/callback?state=xyz&id_token=${LOG_REDACT_CENSOR}&access_token=${LOG_REDACT_CENSOR}`
    );
    expect(
      redactLoggedUrl('/upstream/oidc_corp/callback?access%5Ftoken=at-2')
    ).toBe(`/upstream/oidc_corp/callback?access%5Ftoken=${LOG_REDACT_CENSOR}`);
  });

  it("censors an upstream provider's code at an AuthMethod callback, and leaves other names alone (#599)", () => {
    expect(
      redactLoggedUrl(
        '/upstream/oidc_corp/callback?code=SplxlOBeZQQYbYS6WxSbIA&state=xyz'
      )
    ).toBe(`/upstream/oidc_corp/callback?code=${LOG_REDACT_CENSOR}&state=xyz`);
    expect(
      redactLoggedUrl('/upstream/oidc_corp/callback?state=xyz&%63ode=abc')
    ).toBe(
      `/upstream/oidc_corp/callback?state=xyz&%63ode=${LOG_REDACT_CENSOR}`
    );
    expect(
      redactLoggedUrl('/device?user_code=WDJB-MJHT&code_challenge=abc')
    ).toBe(`/device?user_code=${LOG_REDACT_CENSOR}&code_challenge=abc`);
  });

  it('censors the verification token of a mailed link, on any path (#490)', () => {
    const token = 'a1'.repeat(32);
    expect(redactLoggedUrl(`/auth/verify?token=${token}`)).toBe(
      `/auth/verify?token=${LOG_REDACT_CENSOR}`
    );
    expect(redactLoggedUrl(`/auth/verify?lang=en&%74oken=${token}&x=1`)).toBe(
      `/auth/verify?lang=en&%74oken=${LOG_REDACT_CENSOR}&x=1`
    );
    expect(redactLoggedUrl(`/auth/verify/?a=1&%74oken=${token}&b=2`)).toBe(
      `/auth/verify/?a=1&%74oken=${LOG_REDACT_CENSOR}&b=2`
    );
    // Only the parameter named `token`, not one that ends or starts with it.
    for (const url of [
      '/r?id_token_type=abc',
      '/r?token_type_hint=refresh_token',
      '/r?x_token=keep',
      '/r?state=token',
    ]) {
      expect(redactLoggedUrl(url)).toBe(url);
    }
  });

  it('censors the value and keeps the rest of the URL byte-for-byte', () => {
    expect(
      redactLoggedUrl(
        '/interaction/v1-rc.0/wallet/return?response_code=abc-_XYZ'
      )
    ).toBe(
      `/interaction/v1-rc.0/wallet/return?response_code=${LOG_REDACT_CENSOR}`
    );
    expect(redactLoggedUrl('/r?a=1&response_code=abc&b=%2F')).toBe(
      `/r?a=1&response_code=${LOG_REDACT_CENSOR}&b=%2F`
    );
  });

  it('censors the value behind a percent-encoded spelling of the name, keeping that spelling', () => {
    // What Fastify's querystring parser decodes to `response_code`, in the
    // spellings a re-encoding client is likeliest to produce and one it is
    // not, so the tolerance is per character rather than a special case for
    // the underscore.
    for (const name of [
      'response%5Fcode',
      'response%5fcode',
      '%72esponse_code',
      '%72%65%73%70%6F%6E%73%65%5F%63%6F%64%65',
      'response_%63ode',
    ]) {
      expect(
        redactLoggedUrl(`/interaction/v1-rc.0/wallet/return?${name}=abc-_XYZ`)
      ).toBe(`/interaction/v1-rc.0/wallet/return?${name}=${LOG_REDACT_CENSOR}`);
      expect(redactLoggedUrl(`/r?a=1&${name}=abc&b=%2F`)).toBe(
        `/r?a=1&${name}=${LOG_REDACT_CENSOR}&b=%2F`
      );
    }
  });

  it('does not treat an encoded separator as the separator', () => {
    // `%3D` and `%26` are decoded AFTER the split, so `response_code%3Dabc`
    // is a parameter NAMED `response_code=abc` with no value, and
    // `x%26response_code=abc` is a parameter named `x&response_code`. Neither
    // carries a code under our name, and neither is rewritten.
    for (const url of ['/r?response_code%3Dabc', '/r?x%26response_code=abc']) {
      expect(redactLoggedUrl(url)).toBe(url);
    }
  });

  it('censors every occurrence, including a repeated parameter', () => {
    expect(redactLoggedUrl('/r?response_code=one&response_code=two')).toBe(
      `/r?response_code=${LOG_REDACT_CENSOR}&response_code=${LOG_REDACT_CENSOR}`
    );
  });

  it('censors an empty value without eating the following parameter', () => {
    expect(redactLoggedUrl('/r?response_code=&next=1')).toBe(
      `/r?response_code=${LOG_REDACT_CENSOR}&next=1`
    );
  });

  it('censors the interaction id of an Interaction API path, and only the id (#592)', () => {
    const id = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
    expect(redactLoggedUrl(`/interaction/v1-rc.0/${id}`)).toBe(
      `/interaction/v1-rc.0/${LOG_REDACT_CENSOR}`
    );
    expect(redactLoggedUrl(`/interaction/v1-rc.0/${id}/answer?x=1`)).toBe(
      `/interaction/v1-rc.0/${LOG_REDACT_CENSOR}/answer?x=1`
    );
    expect(redactLoggedUrl(`/interaction/v1/${id}/personal`)).toBe(
      `/interaction/v1/${LOG_REDACT_CENSOR}/personal`
    );
    // Quoted inside a query value, and a junk id that no route would accept.
    expect(redactLoggedUrl(`/ui/x?next=/interaction/v1-rc.0/${id}&y=2`)).toBe(
      `/ui/x?next=/interaction/v1-rc.0/${LOG_REDACT_CENSOR}&y=2`
    );
    expect(redactLoggedUrl('/interaction/v1-rc.0/not-an-id/cancel')).toBe(
      `/interaction/v1-rc.0/${LOG_REDACT_CENSOR}/cancel`
    );
    // Percent-encoded, as a `return_to` value carries it, in either case.
    expect(
      redactLoggedUrl(
        `/ui/x?return_to=%2Finteraction%2Fv1-rc.0%2F${id}%2Fanswer&y=2`
      )
    ).toBe(
      `/ui/x?return_to=%2Finteraction%2Fv1-rc.0%2F${LOG_REDACT_CENSOR}%2Fanswer&y=2`
    );
    expect(redactLoggedUrl(`/x?r=%2finteraction%2fv1-rc.0%2f${id}`)).toBe(
      `/x?r=%2finteraction%2fv1-rc.0%2f${LOG_REDACT_CENSOR}`
    );
    // Spellings the censor does not know: the whole URL is censored.
    for (const url of [
      `/%69nteraction/v1-rc.0/${id}/answer`,
      `/interaction/v1-rc%2E0/${id}`,
      `/interaction/v1-rc.0/%2E/${id}/personal`,
      `/interaction/v1-rc.0/x/../${id}`,
      `/interaction/v1-rc.0/${id}/nowhere`,
    ]) {
      expect(redactLoggedUrl(url), url).toBe(LOG_REDACT_CENSOR);
    }
    // Empty and dot segments before the id.
    for (const spacer of ['/', './', '/./', '././/']) {
      const redacted = redactLoggedUrl(
        `/interaction/v1-rc.0/${spacer}${id}/personal`
      );
      expect(redacted, spacer).not.toContain(id);
      expect(redacted, spacer).toContain(LOG_REDACT_CENSOR);
    }
    // The document and the reserved wallet prefix are not ids.
    for (const url of [
      '/interaction/v1-rc.0/openapi.json',
      '/interaction/v1-rc.0/openapi.json?x=1',
      '/interaction/v1-rc.0/wallet/return',
      '/interaction/v1-rc.0/',
      '/x?r=%2Finteraction%2Fv1-rc.0%2Fopenapi.json',
    ]) {
      expect(redactLoggedUrl(url)).toBe(url);
    }
  });

  it('censors an unknown spelling of an interaction path even when another escape is malformed (#592)', () => {
    const id = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
    // One malformed escape anywhere must not turn the decoded check off, and
    // a path encoded twice inside a query value is read as the router would
    // read it once the value is followed.
    for (const url of [
      `/%69nteraction/v1-rc.0/${id}?x=%zz`,
      `/interaction/v1-rc%2E0/${id}?x=%zz`,
      `/%69nteraction/v1-rc.0/${id}/%zz`,
      `/%69nteraction/v1-rc.0/${id}/answer?x=%`,
      `/ui/x?return_to=%252Finteraction%252Fv1-rc.0%252F${id}%252Fanswer&y=2`,
      `/ui/x?return_to=%252finteraction%252fv1-rc.0%252f${id}&y=%zz`,
    ]) {
      expect(redactLoggedUrl(url), url).toBe(LOG_REDACT_CENSOR);
    }
  });

  it('keeps a URL with a malformed escape intact when it names no interaction id', () => {
    const id = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
    for (const url of [
      '/oauth/authorize?client_id=notes-app&redirect_uri=https%3A%2F%2Fnotes.example.com%2Fcb&x=%zz',
      '/ui/x?return_to=%252Foauth%252Fauthorize&y=%',
      '/interaction/v1-rc.0/openapi.json?x=%zz',
    ]) {
      expect(redactLoggedUrl(url), url).toBe(url);
    }
    // A known spelling keeps its shape: only the id is censored.
    expect(redactLoggedUrl(`/interaction/v1-rc.0/${id}/answer?x=%zz`)).toBe(
      `/interaction/v1-rc.0/${LOG_REDACT_CENSOR}/answer?x=%zz`
    );
  });

  it('leaves a URL without the parameter untouched', () => {
    for (const url of [
      '/health',
      '/oauth/authorize?client_id=abc&state=response_code',
      '/r?x_response_code=notours',
      '/r?response_code_extra=notours',
      '/r?RESPONSE_CODE=casesensitive',
      '/interaction/v1-rc.0/wallet/return',
    ]) {
      expect(redactLoggedUrl(url)).toBe(url);
    }
  });
});

describe('serializeRequestForLog', () => {
  it('reproduces the six fields of the default serializer and nothing else', () => {
    const serialized = serializeRequestForLog({
      method: 'GET',
      url: '/interaction/v1-rc.0/wallet/return?response_code=secret',
      headers: { 'accept-version': '2.0.0', cookie: 'session=leaked' },
      host: 'auth.example.com',
      ip: '10.0.0.1',
      socket: { remotePort: 4242 },
    } as unknown as Parameters<typeof serializeRequestForLog>[0]);

    expect(serialized).toEqual({
      method: 'GET',
      url: `/interaction/v1-rc.0/wallet/return?response_code=${LOG_REDACT_CENSOR}`,
      version: '2.0.0',
      host: 'auth.example.com',
      remoteAddress: '10.0.0.1',
      remotePort: 4242,
    });
    expect(Object.keys(serialized)).toEqual([
      'method',
      'url',
      'version',
      'host',
      'remoteAddress',
      'remotePort',
    ]);
  });

  it('survives a hand-built partial req object, as the default serializer does', () => {
    expect(() =>
      serializeRequestForLog(
        {} as unknown as Parameters<typeof serializeRequestForLog>[0]
      )
    ).not.toThrow();
    expect(
      serializeRequestForLog({
        headers: {},
      } as unknown as Parameters<typeof serializeRequestForLog>[0])
    ).toEqual({
      method: undefined,
      url: undefined,
      version: undefined,
      host: undefined,
      remoteAddress: undefined,
      remotePort: undefined,
    });
  });
});

describe('serializeErrorForLog', () => {
  // drizzle-orm's `DrizzleQueryError`, as the repositories receive it: the
  // bound parameters of the failed INSERT are the row, and the row holds the
  // address and the hash of the password that was just typed.
  const passwordHash =
    '$argon2id$v=19$m=65536,t=3,p=4$Tlcen8p7z7XTlWlnICq83g$Ec9GOVoMVkM4mcHmuvAwOP4Zmkble2Y4LXaCEg1wjyM';
  const email = 'forgetful@example.test';
  const query =
    'insert into "user_credentials" ("id", "user_id") values (default, $1) returning "id"';
  const params = [
    '01a1204c-0000-7000-8000-000000000000',
    email,
    JSON.stringify({ password_hash: passwordHash }),
  ];

  function failedQuery(): Error & { query: string; params: unknown[] } {
    const pgError = Object.assign(
      new Error(
        'duplicate key value violates unique constraint "idx_user_credentials_realm_provider_sub_unique"'
      ),
      {
        code: '23505',
        constraint: 'idx_user_credentials_realm_provider_sub_unique',
      }
    );
    return Object.assign(
      new Error(`Failed query: ${query}\nparams: ${String(params)}`),
      {
        query,
        params,
        cause: pgError,
      }
    );
  }

  async function logThroughFastify(err: unknown): Promise<string> {
    const captured: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        captured.push(chunk.toString());
        cb();
      },
    });
    const loggerOptions = buildLoggerOptions(baseEnv) as LoggerOptions;
    const app = Fastify({ logger: { ...loggerOptions, stream } });
    app.log.warn({ err }, 'Error occurred');
    await app.close();
    return captured.join('');
  }

  it('keeps the bound parameters of a failed query out of the line when it is the cause of a 409', async () => {
    const serialized = await logThroughFastify(
      new UniqueConstraintError(
        'idx_user_credentials_realm_provider_sub_unique',
        failedQuery()
      )
    );

    expect(serialized).not.toContain('$argon2id$');
    expect(serialized).not.toContain(email);
    expect(serialized).not.toContain('params:');

    // What pino's own serializer carries is still there: the type, the cause
    // chain in `message` and `stack`, and the error's own fields.
    const parsed = JSON.parse(serialized) as { err: Record<string, unknown> };
    expect(parsed.err).toMatchObject({
      type: 'UniqueConstraintError',
      message: `Unique constraint violated: idx_user_credentials_realm_provider_sub_unique: Failed query: ${query}: duplicate key value violates unique constraint "idx_user_credentials_realm_provider_sub_unique"`,
      constraint: 'idx_user_credentials_realm_provider_sub_unique',
      code: 'ALREADY_EXISTS',
      statusCode: 409,
    });
    expect(parsed.err['stack']).toContain(
      'UniqueConstraintError: Unique constraint violated'
    );
    expect(parsed.err['stack']).toContain(
      `caused by: Error: Failed query: ${query}\n    at `
    );
    expect(parsed.err['stack']).toContain(
      'caused by: Error: duplicate key value'
    );
    expect(parsed.err).not.toHaveProperty('cause');
  });

  it('keeps them out when the failed query itself reaches the log (a 500)', async () => {
    const serialized = await logThroughFastify(failedQuery());

    expect(serialized).not.toContain('$argon2id$');
    expect(serialized).not.toContain(email);

    const parsed = JSON.parse(serialized) as { err: Record<string, unknown> };
    expect(parsed.err).toMatchObject({
      type: 'Error',
      message: `Failed query: ${query}: duplicate key value violates unique constraint "idx_user_credentials_realm_provider_sub_unique"`,
      query,
    });
    expect(parsed.err).not.toHaveProperty('params');
  });

  it('keeps the raw request bytes of a parser error out of the line', async () => {
    // Node's HTTP parser attaches what it could not parse, the request as
    // sent, cookies and credentials included.
    const rawPacket = Buffer.from(
      'GET / HTTP/1.1\r\nCookie: __Host-qauth_session=s3cr3t-session\r\nAuthorization: Bearer s3cr3t-token\r\nX: \x00\r\n'
    );
    const parserError = Object.assign(
      new Error('Parse Error: Invalid header value char'),
      {
        code: 'HPE_INVALID_HEADER_TOKEN',
        bytesParsed: 42,
        rawPacket,
      }
    );

    const serialized = await logThroughFastify(parserError);

    expect(serialized).not.toContain('s3cr3t');
    expect(serialized).not.toContain('rawPacket');
    expect(serializeErrorForLog(parserError)).toMatchObject({
      code: 'HPE_INVALID_HEADER_TOKEN',
      bytesParsed: 42,
    });
    expect(serializeErrorForLog(parserError)).not.toHaveProperty('rawPacket');
  });

  it('serializes an ordinary error as pino does', () => {
    const cause = new Error('inner');
    const error = Object.assign(new Error('outer', { cause }), {
      code: 'E_OUTER',
    });

    expect(serializeErrorForLog(error)).toEqual({
      type: 'Error',
      message: 'outer: inner',
      stack: `${error.stack}\ncaused by: ${cause.stack}`,
      code: 'E_OUTER',
    });
  });

  it('strips a failed query nested in an AggregateError or an error-valued field', async () => {
    const aggregate = new AggregateError(
      [failedQuery()],
      'several inserts failed'
    );
    const wrapped = Object.assign(new Error('wrapper'), {
      original: failedQuery(),
    });

    for (const err of [aggregate, wrapped]) {
      const serialized = await logThroughFastify(err);
      expect(serialized).not.toContain('$argon2id$');
      expect(serialized).not.toContain(email);
    }

    const serializedAggregate = serializeErrorForLog(aggregate);
    expect(serializedAggregate).not.toHaveProperty('errors');
    expect(serializedAggregate['aggregateErrors']).toEqual([
      expect.objectContaining({
        query,
        message: expect.stringContaining('Failed query'),
      }),
    ]);
    expect(serializeErrorForLog(wrapped)['original']).toMatchObject({ query });
  });

  describe('a Redis error (#592)', () => {
    // The shapes ioredis 5 builds: every error a command replies with gets
    // `command = { name, args }` (DataHandler#returnError), and the
    // `EXECABORT` of a MULTI gets `previousErrors`, the errors of the
    // commands that failed to queue (transaction.js).
    class ReplyError extends Error {
      override name = 'ReplyError';
    }
    const record = JSON.stringify({
      personal: { accounts: ['alice@example.com'] },
      request: {
        login_hint: 'alice@example.com',
        state: 'af0ifjsldkj',
        nonce: 'n-0S6_WzA2Mj',
      },
      transaction: { sid: '44444444-4444-4444-8444-444444444444' },
    });
    const key = 'interaction:22222222-2222-4222-8222-222222222222:abc';

    function failedSet(): ReplyError & {
      command: { name: string; args: unknown[] };
    } {
      return Object.assign(
        new ReplyError('OOM command not allowed when used memory > maxmemory.'),
        {
          command: {
            name: 'set',
            args: [key, record, 'PXAT', 1_900_000_000_000, 'XX'],
          },
        }
      );
    }

    it('keeps the name of the failed command and drops its arguments', async () => {
      const serialized = await logThroughFastify(failedSet());

      expect(serialized).not.toContain('alice@example.com');
      expect(serialized).not.toContain('af0ifjsldkj');
      expect(serialized).not.toContain(key);
      expect(serializeErrorForLog(failedSet())).toEqual({
        type: 'ReplyError',
        message: 'OOM command not allowed when used memory > maxmemory.',
        stack: expect.stringContaining('ReplyError: OOM command not allowed'),
        name: 'ReplyError',
        command: { name: 'set' },
      });
    });

    it('serializes the previous errors of an EXECABORT the same way', async () => {
      const execAbort = Object.assign(
        new ReplyError(
          'EXECABORT Transaction discarded because of previous errors.'
        ),
        {
          command: { name: 'exec', args: [] },
          previousErrors: [failedSet(), failedSet()],
        }
      );

      const serialized = await logThroughFastify(execAbort);

      expect(serialized).not.toContain('alice@example.com');
      expect(serialized).not.toContain('n-0S6_WzA2Mj');
      expect(serialized).not.toContain('44444444-4444-4444-8444-444444444444');
      const parsed = JSON.parse(serialized) as { err: Record<string, unknown> };
      expect(parsed.err).toMatchObject({
        type: 'ReplyError',
        message: 'EXECABORT Transaction discarded because of previous errors.',
        command: { name: 'exec' },
        previousErrors: [
          {
            type: 'ReplyError',
            command: { name: 'set' },
            message: expect.stringContaining('OOM'),
          },
          {
            type: 'ReplyError',
            command: { name: 'set' },
            message: expect.stringContaining('OOM'),
          },
        ],
      });
    });

    it('leaves out a command of any other shape, and keeps a list of plain values', () => {
      const serialized = serializeErrorForLog(
        Object.assign(new Error('spawn failed'), {
          command: `redis-cli SET ${key} ${record}`,
          hosts: ['redis-1', 'redis-2'],
        })
      );

      expect(serialized).not.toHaveProperty('command');
      expect(serialized['hosts']).toEqual(['redis-1', 'redis-2']);
    });
  });

  it('ends a cycle through error-valued fields', () => {
    const a = Object.assign(new Error('a'), { peer: undefined as unknown });
    const b = Object.assign(new Error('b'), { peer: a });
    a.peer = b;

    expect(serializeErrorForLog(a)).toMatchObject({
      message: 'a',
      peer: { message: 'b' },
    });
  });

  it('ends a cyclic cause chain and passes a non-error through', () => {
    const a = new Error('a');
    const b = new Error('b', { cause: a });
    a.cause = b;

    expect(serializeErrorForLog(a)).toMatchObject({ message: 'a: b' });
    expect(serializeErrorForLog('not an error' as unknown as Error)).toBe(
      'not an error'
    );
    expect(serializeErrorForLog(undefined as unknown as Error)).toBeUndefined();
  });
});
