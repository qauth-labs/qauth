import { decodeJwt, decodeProtectedHeader, jwtVerify } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  ADMIN_AUDIENCE,
  ADMIN_URL,
  CLIENT_ID,
  createFakeAdminServer,
  type FakeAdminServer,
  ISSUER,
  OPERATOR_REALM_ID,
  TOKEN_ENDPOINT,
  WORKLOAD_TOKEN,
} from '../testing/fake-admin-server';
import type { AdminAuth } from './auth';
import { createAdminClient } from './client';
import { type DpopKey, generateDpopKey } from './dpop';
import { AdminConfigurationError, AdminTokenError } from './errors';

let server: FakeAdminServer;

beforeEach(async () => {
  server = await createFakeAdminServer();
  server.realms = [{ id: OPERATOR_REALM_ID, name: 'operator' }];
});

afterEach(() => {
  vi.useRealTimers();
});

const keyAuth = (
  overrides: Partial<Extract<AdminAuth, { method: 'private_key_jwt' }>> = {}
) =>
  ({
    method: 'private_key_jwt',
    issuer: ISSUER,
    clientId: CLIENT_ID,
    privateKey: server.clientPrivateJwk,
    scopes: ['qauth:admin:read'],
    ...overrides,
  }) as const;

const clientWith = (auth: AdminAuth) =>
  createAdminClient({ baseUrl: ADMIN_URL, auth, fetch: server.fetch });

const listRealms = (client: ReturnType<typeof clientWith>) =>
  client.realms.list({ path: { realmId: OPERATOR_REALM_ID } });

const tokenCalls = () =>
  server.calls.filter((call) => call.url === TOKEN_ENDPOINT);

describe('private_key_jwt', () => {
  it('gets a DPoP-bound admin token with a client assertion and a proof', async () => {
    const result = await listRealms(clientWith(keyAuth()));
    expect(result.data.items).toHaveLength(1);

    const [request] = tokenCalls();
    const form = new URLSearchParams(request?.body);
    expect(Object.fromEntries(form)).toMatchObject({
      grant_type: 'client_credentials',
      client_id: CLIENT_ID,
      client_assertion_type:
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      scope: 'qauth:admin:read',
      resource: ADMIN_AUDIENCE,
    });
    expect(form.has('client_secret')).toBe(false);

    const assertion = form.get('client_assertion') as string;
    const { payload, protectedHeader } = await jwtVerify(
      assertion,
      server.clientPublicKey,
      {
        audience: ISSUER,
      }
    );
    expect(protectedHeader).toEqual({
      alg: 'ES256',
      typ: 'client-authentication+jwt',
      kid: 'svc-ci-import-key-1',
    });
    expect(payload).toMatchObject({
      iss: CLIENT_ID,
      sub: CLIENT_ID,
      aud: ISSUER,
    });
    expect(
      (payload.exp as number) - (payload.iat as number)
    ).toBeLessThanOrEqual(60);
    expect(payload.jti).toMatch(/^[0-9a-f-]{36}$/);

    // The token request's proof: no `ath`, the token endpoint's URL.
    const proof = decodeJwt(request?.headers.get('dpop') as string);
    expect(proof).toMatchObject({ htm: 'POST', htu: TOKEN_ENDPOINT });
    expect(proof).not.toHaveProperty('ath');
    // Discovery and the token request never follow a redirect.
    expect(server.calls.every((call) => call.redirect === 'manual')).toBe(true);
  });

  it('keeps the token while it is fresh, and shares one request between concurrent calls', async () => {
    const client = clientWith(keyAuth());
    await Promise.all([
      listRealms(client),
      listRealms(client),
      listRealms(client),
    ]);
    await listRealms(client);
    expect(tokenCalls()).toHaveLength(1);
  });

  it('asks again shortly before the token expires, with a new assertion', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    server.tokenLifetime = 120;
    const client = clientWith(keyAuth());
    await listRealms(client);
    vi.setSystemTime(Date.now() + 85_000);
    await listRealms(client);
    expect(tokenCalls()).toHaveLength(1);
    vi.setSystemTime(Date.now() + 10_000);
    await listRealms(client);
    expect(tokenCalls()).toHaveLength(2);
    const [first, second] = tokenCalls().map(
      (call) =>
        decodeJwt(
          new URLSearchParams(call.body).get('client_assertion') as string
        ).jti
    );
    expect(first).not.toBe(second);
  });

  it('sends the request again with the nonce the token endpoint asks for, and a new assertion', async () => {
    server.tokenNonce = 'token-endpoint-nonce-1';
    await listRealms(clientWith(keyAuth()));
    const [refused, accepted] = tokenCalls();
    expect(decodeJwt(accepted?.headers.get('dpop') as string)['nonce']).toBe(
      'token-endpoint-nonce-1'
    );
    const jtiOf = (call: typeof refused) =>
      decodeJwt(
        new URLSearchParams(call?.body).get('client_assertion') as string
      ).jti;
    expect(jtiOf(refused)).not.toBe(jtiOf(accepted));
    expect(tokenCalls()).toHaveLength(2);
  });

  it('throws a typed error when the token endpoint refuses, with no credential in it', async () => {
    const other = await createFakeAdminServer();
    // A key the endpoint does not know: its description echoes the assertion.
    const error = await listRealms(
      clientWith(keyAuth({ privateKey: other.clientPrivateJwk }))
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AdminTokenError);
    expect(error).toMatchObject({
      code: 'token_refused',
      status: 401,
      error: 'invalid_client',
    });
    const assertion = new URLSearchParams(tokenCalls()[0]?.body).get(
      'client_assertion'
    ) as string;
    expect((error as AdminTokenError).errorDescription).toBe(
      'client authentication failed for [redacted]'
    );
    expect(
      JSON.stringify(error) + String(error) + (error as Error).stack
    ).not.toContain(assertion);
  });

  it('refuses a token that is not DPoP-bound', async () => {
    server.tokenType = 'Bearer';
    await expect(listRealms(clientWith(keyAuth()))).rejects.toMatchObject({
      name: 'AdminTokenError',
      code: 'invalid_token_response',
    });
    expect(server.calls.some((call) => call.url.startsWith(ADMIN_URL))).toBe(
      false
    );
  });

  it('refuses a discovery document that names another issuer or an http token endpoint', async () => {
    server.override = (call) =>
      call.url.endsWith('/openid-configuration')
        ? Response.json({
            issuer: 'https://evil.example.com',
            token_endpoint: TOKEN_ENDPOINT,
          })
        : undefined;
    await expect(listRealms(clientWith(keyAuth()))).rejects.toMatchObject({
      code: 'discovery_failed',
    });
    server.override = (call) =>
      call.url.endsWith('/openid-configuration')
        ? Response.json({
            issuer: ISSUER,
            token_endpoint: 'http://auth.example.com/oauth/token',
          })
        : undefined;
    await expect(listRealms(clientWith(keyAuth()))).rejects.toMatchObject({
      code: 'discovery_failed',
    });
    expect(tokenCalls()).toHaveLength(0);
  });

  it('never follows a redirect of the discovery document', async () => {
    server.override = (call) =>
      call.url.endsWith('/openid-configuration')
        ? new Response(null, {
            status: 302,
            headers: { location: 'https://evil.example.com/' },
          })
        : undefined;
    await expect(listRealms(clientWith(keyAuth()))).rejects.toMatchObject({
      code: 'discovery_failed',
    });
  });

  it('refuses none, an HMAC algorithm or a public key before anything is sent', () => {
    for (const algorithm of ['none', 'HS256']) {
      expect(() => clientWith(keyAuth({ algorithm }))).toThrow(
        expect.objectContaining({ code: 'unsupported_alg' })
      );
    }
    const { kty, crv, x, y, alg } = server.clientPrivateJwk;
    const publicJwk = { kty, crv, x, y, alg };
    expect(() => clientWith(keyAuth({ privateKey: publicJwk }))).toThrow(
      AdminConfigurationError
    );
    expect(server.calls).toHaveLength(0);
  });
});

describe('workload_token', () => {
  const workloadAuth = (
    workloadToken: string | (() => string | Promise<string>)
  ) =>
    ({
      method: 'workload_token',
      issuer: ISSUER,
      workloadToken,
      scopes: ['qauth:admin:read', 'qauth:admin:security'],
    }) as const;

  it('exchanges the workload token for an admin token (RFC 8693), with a proof', async () => {
    await listRealms(clientWith(workloadAuth(WORKLOAD_TOKEN)));
    const [request] = tokenCalls();
    expect(Object.fromEntries(new URLSearchParams(request?.body))).toEqual({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: WORKLOAD_TOKEN,
      subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
      resource: ADMIN_AUDIENCE,
      scope: 'qauth:admin:read qauth:admin:security',
    });
    expect(
      decodeProtectedHeader(request?.headers.get('dpop') as string).typ
    ).toBe('dpop+jwt');
  });

  it('exchanges a workload token given as a string once, and says so when the admin token is due', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    server.tokenLifetime = 60;
    const client = clientWith(workloadAuth(WORKLOAD_TOKEN));
    await listRealms(client);
    // Past the renewal point but before expiry, the token it holds still serves.
    vi.setSystemTime(Date.now() + 45_000);
    await listRealms(client);
    vi.setSystemTime(Date.now() + 20_000);
    await expect(listRealms(client)).rejects.toMatchObject({
      code: 'workload_token_spent',
    });
    expect(tokenCalls()).toHaveLength(1);
  });

  it('sends a string workload token again when the token endpoint asks for a nonce', async () => {
    server.tokenNonce = 'token-endpoint-nonce-1';
    await listRealms(clientWith(workloadAuth(WORKLOAD_TOKEN)));
    const [refused, accepted] = tokenCalls();
    expect(new URLSearchParams(refused?.body).get('subject_token')).toBe(
      WORKLOAD_TOKEN
    );
    expect(new URLSearchParams(accepted?.body).get('subject_token')).toBe(
      WORKLOAD_TOKEN
    );
    expect(decodeJwt(accepted?.headers.get('dpop') as string)['nonce']).toBe(
      'token-endpoint-nonce-1'
    );
  });

  it('keeps a string workload token the endpoint issued no token for', async () => {
    let failed = false;
    server.override = (call) => {
      if (call.url !== TOKEN_ENDPOINT || failed) return undefined;
      failed = true;
      return new Response('', { status: 503 });
    };
    const client = clientWith(workloadAuth(WORKLOAD_TOKEN));
    await expect(listRealms(client)).rejects.toMatchObject({
      code: 'token_refused',
      status: 503,
    });
    await expect(listRealms(client)).resolves.toMatchObject({
      kind: 'done',
      status: 200,
    });
    expect(tokenCalls()).toHaveLength(2);
  });

  it('ends a caller’s wait for the admin token at its abort, and asks for the token once for the others', async () => {
    let release: (token: string) => void = () => undefined;
    const source = vi.fn(
      () =>
        new Promise<string>((resolve) => {
          release = resolve;
        })
    );
    const client = clientWith(workloadAuth(source));
    const controller = new AbortController();
    const aborted = client.realms.list(
      { path: { realmId: OPERATOR_REALM_ID } },
      { signal: controller.signal }
    );
    const waiting = listRealms(client);
    await vi.waitFor(() => expect(source).toHaveBeenCalledTimes(1));
    controller.abort(new Error('stopped'));
    await expect(aborted).rejects.toThrow('stopped');
    release(WORKLOAD_TOKEN);
    await expect(waiting).resolves.toMatchObject({ kind: 'done', status: 200 });
    expect(source).toHaveBeenCalledTimes(1);
  });

  it('gives up on a workload token function that does not answer within timeoutMs, and asks again next time', async () => {
    let asked = 0;
    const source = () => {
      asked += 1;
      return asked === 1
        ? new Promise<string>(() => undefined)
        : WORKLOAD_TOKEN;
    };
    const client = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: workloadAuth(source),
      fetch: server.fetch,
      timeoutMs: 50,
    });
    await expect(listRealms(client)).rejects.toMatchObject({
      name: 'AdminTokenError',
      code: 'workload_token_timeout',
    });
    await expect(listRealms(client)).resolves.toMatchObject({
      kind: 'done',
      status: 200,
    });
    expect(asked).toBe(2);
  });

  it('asks the function for a fresh workload token each time', async () => {
    const source = vi.fn(() => WORKLOAD_TOKEN);
    await listRealms(clientWith(workloadAuth(source)));
    expect(source).toHaveBeenCalledTimes(1);
  });

  it('keeps the workload token out of the error the token endpoint gives', async () => {
    const client = clientWith(workloadAuth(() => WORKLOAD_TOKEN));
    vi.useFakeTimers({ toFake: ['Date'] });
    server.tokenLifetime = 1;
    await listRealms(client);
    vi.setSystemTime(Date.now() + 5_000);
    // The second exchange of the same workload token is refused; the description echoes it.
    const error = await listRealms(client).catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: 'token_refused',
      error: 'invalid_grant',
    });
    expect(JSON.stringify(error) + String(error)).not.toContain(WORKLOAD_TOKEN);
  });
});

describe('access_token (#677)', () => {
  /** A token the fake server issued, bound to `key`, as a session would hold one. */
  async function heldToken(key: DpopKey): Promise<string> {
    await listRealms(
      createAdminClient({
        baseUrl: ADMIN_URL,
        auth: keyAuth(),
        fetch: server.fetch,
        dpopKey: key,
      })
    );
    const token = server.issued.at(-1);
    if (token === undefined) throw new Error('no token issued');
    return token;
  }

  it('sends the token it is given with a proof of the given key, and asks no token endpoint', async () => {
    const key = await generateDpopKey('ES256');
    const token = await heldToken(key);
    server.calls.length = 0;
    const client = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: { method: 'access_token', accessToken: token },
      dpopKey: key,
      fetch: server.fetch,
    });
    const listed = await listRealms(client);
    expect(listed.kind).toBe('done');
    expect(tokenCalls()).toEqual([]);
    const [call] = server.calls;
    expect(call?.headers.get('authorization')).toBe(`DPoP ${token}`);
    const proof = call?.headers.get('dpop') as string;
    expect(decodeProtectedHeader(proof).jwk).toEqual(key.publicJwk);
    expect(decodeJwt(proof)['ath']).toEqual(expect.any(String));
  });

  it('asks a function before each request, and once more after the token expired', async () => {
    const key = await generateDpopKey('ES256');
    const first = await heldToken(key);
    const second = await heldToken(key);
    let calls = 0;
    const client = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: {
        method: 'access_token',
        accessToken: async () => {
          calls += 1;
          return calls === 1 ? first : second;
        },
      },
      dpopKey: key,
      fetch: server.fetch,
    });
    server.calls.length = 0;
    // Only the first token runs out: the second is issued after.
    server.override = (call) => {
      if (call.headers.get('authorization') !== `DPoP ${first}`)
        return undefined;
      return new Response(
        JSON.stringify({
          code: 'access_token_expired',
          title: 'expired',
          status: 401,
        }),
        { status: 401, headers: { 'content-type': 'application/problem+json' } }
      );
    };
    await listRealms(client);
    expect(calls).toBe(2);
    expect(
      server.calls.map((call) => call.headers.get('authorization'))
    ).toEqual([`DPoP ${first}`, `DPoP ${second}`]);
  });

  it('needs the key its token is bound to: the client makes none of its own', () => {
    expect(() =>
      createAdminClient({
        baseUrl: ADMIN_URL,
        auth: { method: 'access_token', accessToken: 'a-token' },
        fetch: server.fetch,
      })
    ).toThrow(expect.objectContaining({ code: 'invalid_config' }));
  });

  it('refuses an empty token, and a function that answers none', async () => {
    const key = await generateDpopKey('ES256');
    expect(() =>
      createAdminClient({
        baseUrl: ADMIN_URL,
        auth: { method: 'access_token', accessToken: '' },
        dpopKey: key,
        fetch: server.fetch,
      })
    ).toThrow(AdminConfigurationError);
    const client = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: { method: 'access_token', accessToken: async () => '' },
      dpopKey: key,
      fetch: server.fetch,
    });
    server.calls.length = 0;
    await expect(listRealms(client)).rejects.toMatchObject({
      code: 'access_token_missing',
    });
    expect(server.calls).toEqual([]);
  });

  it('stops waiting for a function that does not answer within timeoutMs', async () => {
    const key = await generateDpopKey('ES256');
    const client = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: {
        method: 'access_token',
        accessToken: () => new Promise<string>(() => undefined),
      },
      dpopKey: key,
      fetch: server.fetch,
      timeoutMs: 20,
    });
    await expect(listRealms(client)).rejects.toBeInstanceOf(AdminTokenError);
    await expect(listRealms(client)).rejects.toMatchObject({
      code: 'access_token_timeout',
    });
  });
});

describe('the configuration', () => {
  it('needs least-privilege scopes of the admin API', () => {
    for (const scopes of [[], ['openid'], undefined]) {
      expect(() =>
        clientWith({ ...keyAuth(), scopes: scopes as never })
      ).toThrow(expect.objectContaining({ code: 'invalid_config' }));
    }
  });

  it('refuses a base URL or an issuer that is not https, but for a loopback host', () => {
    expect(() =>
      createAdminClient({
        baseUrl: 'http://admin.example.com',
        auth: keyAuth(),
        fetch: server.fetch,
      })
    ).toThrow(expect.objectContaining({ code: 'insecure_url' }));
    expect(() =>
      clientWith(keyAuth({ issuer: 'http://auth.example.com' }))
    ).toThrow(expect.objectContaining({ code: 'insecure_url' }));
    expect(() =>
      createAdminClient({
        baseUrl: 'http://127.0.0.1:4100',
        auth: keyAuth(),
        fetch: server.fetch,
      })
    ).not.toThrow();
    for (const baseUrl of [
      'https://admin.example.com/?x=1',
      'https://user:pw@admin.example.com',
      '',
    ]) {
      expect(() =>
        createAdminClient({ baseUrl, auth: keyAuth(), fetch: server.fetch })
      ).toThrow(AdminConfigurationError);
    }
  });

  it('refuses an unknown method and an empty workload token', () => {
    expect(() => clientWith({ method: 'client_secret' } as never)).toThrow(
      AdminConfigurationError
    );
    expect(() =>
      clientWith({
        method: 'workload_token',
        issuer: ISSUER,
        workloadToken: '',
        scopes: ['qauth:admin:read'],
      })
    ).toThrow(AdminConfigurationError);
  });
});
