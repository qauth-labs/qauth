import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('./config', () => ({
  env: {
    AUTH_SERVER_URL: 'http://auth-server:3001',
  },
}));

// Outside a request the real helpers throw; the tests drive them explicitly.
const { mockGetRequestIP, mockGetRequestHeader } = vi.hoisted(() => ({
  mockGetRequestIP: vi.fn(),
  mockGetRequestHeader: vi.fn(),
}));
vi.mock('@tanstack/react-start/server', () => ({
  getRequestIP: mockGetRequestIP,
  getRequestHeader: mockGetRequestHeader,
}));

import { authServerClient } from './auth-server-client';

function mockFetch(status: number, body: unknown, contentType = 'application/json') {
  global.fetch = vi.fn().mockResolvedValue(
    new Response(body === null ? null : JSON.stringify(body), {
      status,
      headers: { 'content-type': contentType },
    })
  );
}

/**
 * An RFC 9457 problem document, as every auth-server route but the OAuth
 * protocol endpoints answers an error (#513). Fastify appends the charset.
 */
function mockProblem(status: number, code: string, extra: Record<string, unknown> = {}) {
  mockFetch(
    status,
    {
      type: `https://docs.qauth.dev/reference/problem-types/#${code.replaceAll('_', '-')}`,
      title: 'Problem title',
      status,
      detail: 'Problem detail',
      instance: '/some/path',
      code,
      trace_id: 'req-1',
      ...extra,
    },
    'application/problem+json; charset=utf-8'
  );
}

/** An OAuth error body (RFC 6749 §5.2), as userinfo answers an error. */
function mockOAuthError(status: number, error: string, description?: string) {
  mockFetch(status, { error, ...(description ? { error_description: description } : {}) });
}

/** An answer whose body is not JSON, as a proxy in front of the auth-server may send. */
function mockText(status: number, text: string) {
  global.fetch = vi
    .fn()
    .mockResolvedValue(new Response(text, { status, headers: { 'content-type': 'text/html' } }));
}

afterEach(() => {
  vi.restoreAllMocks();
});

// The portal calls the auth-server server-to-server: without forwarding the
// caller's address, every developer shares the portal's IP, and one caller can
// fill the per-IP limits and the ip: lockout for all of them. It forwards
// exactly one address, the client address srvx resolved for the request (the
// TCP peer unless PORTAL_TRUST_PROXY lists it; see trust-proxy.test.ts).
describe('client address forwarding (X-Forwarded-For)', () => {
  function sentHeaders(): Record<string, string> {
    const [, init] = (global.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls[0] as [
      string,
      RequestInit,
    ];
    return (init.headers ?? {}) as Record<string, string>;
  }

  function receivedForwardedFor(value: string | undefined) {
    mockGetRequestHeader.mockImplementation((name: string) =>
      name.toLowerCase() === 'x-forwarded-for' ? value : undefined
    );
  }

  it('sends the TCP peer of the request being served', async () => {
    mockGetRequestIP.mockReturnValue('203.0.113.9');
    receivedForwardedFor(undefined);
    mockFetch(202, { message: 'accepted' });

    await authServerClient.register('dev@example.com', 'pw');

    expect(sentHeaders()['X-Forwarded-For']).toBe('203.0.113.9');
    // No option that would make h3 read the X-Forwarded-For header itself.
    expect(mockGetRequestIP).toHaveBeenCalledWith();
  });

  it('sends only the peer when the request carried its own X-Forwarded-For', async () => {
    mockGetRequestIP.mockReturnValue('198.51.100.20');
    receivedForwardedFor('203.0.113.9, 192.0.2.1');
    mockFetch(202, { message: 'accepted' });

    await authServerClient.register('dev@example.com', 'pw');

    expect(sentHeaders()['X-Forwarded-For']).toBe('198.51.100.20');
  });

  it('sends an IPv4-mapped peer in plain IPv4 form', async () => {
    mockGetRequestIP.mockReturnValue('::ffff:203.0.113.9');
    receivedForwardedFor(undefined);
    mockFetch(202, { message: 'accepted' });

    await authServerClient.register('dev@example.com', 'pw');

    expect(sentHeaders()['X-Forwarded-For']).toBe('203.0.113.9');
  });

  it('sends an IPv6 peer unchanged', async () => {
    mockGetRequestIP.mockReturnValue('2001:db8::7');
    receivedForwardedFor(undefined);
    mockFetch(202, { message: 'accepted' });

    await authServerClient.register('dev@example.com', 'pw');

    expect(sentHeaders()['X-Forwarded-For']).toBe('2001:db8::7');
  });

  it('sends no header when the request has no peer address', async () => {
    mockGetRequestIP.mockReturnValue(undefined);
    receivedForwardedFor('203.0.113.9');
    mockFetch(202, { message: 'accepted' });

    await authServerClient.register('dev@example.com', 'pw');

    expect(sentHeaders()['X-Forwarded-For']).toBeUndefined();
  });

  it.each(['not-an-ip', '203.0.113.9:5678', '::ffff:not-an-ip'])(
    'sends no header when the client address is not an IP address (%s)',
    async (client) => {
      mockGetRequestIP.mockReturnValue(client);
      receivedForwardedFor(undefined);
      mockFetch(202, { message: 'accepted' });

      await authServerClient.register('dev@example.com', 'pw');

      expect(sentHeaders()['X-Forwarded-For']).toBeUndefined();
    }
  );

  it('sends the peer on DELETE calls too', async () => {
    mockGetRequestIP.mockReturnValue('203.0.113.9');
    receivedForwardedFor('198.51.100.1');
    mockFetch(204, null);

    const result = await authServerClient.deleteClient('t', 'id');

    expect(result.ok).toBe(true);
    expect(sentHeaders()['X-Forwarded-For']).toBe('203.0.113.9');
    expect(sentHeaders()['Authorization']).toBe('Bearer t');
  });

  it('sends no header outside a request context', async () => {
    mockGetRequestIP.mockImplementation(() => {
      throw new Error('no request context');
    });
    mockFetch(202, { message: 'accepted' });

    await authServerClient.register('dev@example.com', 'pw');

    expect(sentHeaders()['X-Forwarded-For']).toBeUndefined();
  });
});

describe('authServerClient.register', () => {
  it('returns ok result on 202 with the generic message', async () => {
    const data = {
      message: 'Registration received. Check your inbox for an email with the next step.',
    };
    mockFetch(202, data);
    const result = await authServerClient.register('test@example.com', 'Password1!');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.data).toEqual(data);
  });

  it('returns WEAK_PASSWORD error', async () => {
    // The feedback arrives as `errors` under `/password`; the portal shows it
    // as the details of the field.
    mockProblem(422, 'weak_password', {
      errors: [
        { pointer: '/password', message: 'Too short' },
        { pointer: '/password', message: 'Add a symbol' },
      ],
    });
    const result = await authServerClient.register('test@example.com', 'pw');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('WEAK_PASSWORD');
      expect(result.error.status).toBe(422);
      expect(result.error.details).toEqual(['Too short', 'Add a symbol']);
    }
  });

  it('returns VALIDATION_ERROR with the message of each field error as details', async () => {
    mockProblem(400, 'validation_error', {
      errors: [{ pointer: '/email', message: 'Invalid email address' }],
    });
    const result = await authServerClient.register('not-an-address', 'Password1!');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('VALIDATION_ERROR');
      expect(result.error.status).toBe(400);
      expect(result.error.details).toEqual(['Invalid email address']);
    }
  });

  it('maps an already_exists conflict to a generic CONFLICT, never EMAIL_TAKEN', async () => {
    // Registration no longer answers 409 (ANT-2026-SPEMY9GU); a conflict from
    // another route must not be read as "this address is registered".
    mockProblem(409, 'already_exists');
    const result = await authServerClient.register('test@example.com', 'Password1!');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('CONFLICT');
      expect(result.error.status).toBe(409);
    }
  });

  it('returns RATE_LIMITED on 429', async () => {
    mockProblem(429, 'too_many_requests');
    const result = await authServerClient.register('test@example.com', 'Password1!');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('RATE_LIMITED');
  });

  it('returns NETWORK_ERROR when fetch throws', async () => {
    global.fetch = vi.fn().mockRejectedValue(new Error('ECONNREFUSED'));
    const result = await authServerClient.register('test@example.com', 'Password1!');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('NETWORK_ERROR');
      expect(result.error.status).toBe(0);
    }
  });
});

describe('error mapping', () => {
  it('classifies a code it does not know by the status', async () => {
    // The auth-server may add codes in a minor release (ADR-018 §5).
    mockProblem(401, 'some_future_code');
    const result = await authServerClient.userinfo('some-token');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('UNAUTHENTICATED');
      expect(result.error.status).toBe(401);
    }
  });
});

describe('authServerClient.verifyEmail', () => {
  const validToken = 'a'.repeat(64);

  it('POSTs the token and password in a JSON body — never a GET with the token in the URL', async () => {
    mockFetch(200, { message: 'Email verified successfully', email: 'test@example.com' });
    await authServerClient.verifyEmail(validToken, 'registrant-pw');

    const [url, init] = (global.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls[0] as [
      string,
      RequestInit,
    ];
    expect(url.endsWith('/auth/verify')).toBe(true);
    expect(url).not.toContain(validToken);
    expect(init.method).toBe('POST');
    expect(JSON.parse(String(init.body))).toEqual({ token: validToken, password: 'registrant-pw' });
  });

  it('returns ok result on 200', async () => {
    mockFetch(200, { message: 'Email verified successfully', email: 'test@example.com' });
    const result = await authServerClient.verifyEmail(validToken, 'registrant-pw');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.data.email).toBe('test@example.com');
  });

  it('returns INVALID_TOKEN on 400 with code', async () => {
    mockProblem(400, 'invalid_verification_token');
    const result = await authServerClient.verifyEmail(validToken, 'registrant-pw');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('INVALID_TOKEN');
      expect(result.error.status).toBe(400);
    }
  });

  it('returns INVALID_CREDENTIALS for a wrong password', async () => {
    mockProblem(401, 'invalid_credentials');
    const result = await authServerClient.verifyEmail(validToken, 'wrong-pw');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('INVALID_CREDENTIALS');
  });

  it('returns EMAIL_ALREADY_VERIFIED on 409', async () => {
    mockProblem(409, 'email_already_verified');
    const result = await authServerClient.verifyEmail(validToken, 'registrant-pw');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('EMAIL_ALREADY_VERIFIED');
      expect(result.error.status).toBe(409);
    }
  });
});

describe('authServerClient.resendVerification', () => {
  it('returns ok result on 200', async () => {
    mockFetch(200, { message: 'If the email exists, a verification link has been sent.' });
    const result = await authServerClient.resendVerification('test@example.com');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.data.message).toBeTruthy();
  });

  it('returns RATE_LIMITED on 429', async () => {
    mockProblem(429, 'too_many_requests');
    const result = await authServerClient.resendVerification('test@example.com');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('RATE_LIMITED');
  });
});

describe('authServerClient.userinfo', () => {
  it('calls the userinfo endpoint the auth-server serves, with the bearer token', async () => {
    mockFetch(200, { sub: 'user-id' });

    await authServerClient.userinfo('valid-access-token');

    const [url, init] = (global.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls[0] as [
      string,
      RequestInit,
    ];
    expect(url).toBe('http://auth-server:3001/oauth/userinfo');
    expect(init.method).toBe('GET');
    expect((init.headers as Record<string, string>)['Authorization']).toBe(
      'Bearer valid-access-token'
    );
  });

  it('returns ok result with user claims', async () => {
    mockFetch(200, { sub: 'user-id', email: 'test@example.com', email_verified: true });
    const result = await authServerClient.userinfo('valid-access-token');
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.data.sub).toBe('user-id');
      expect(result.data.email).toBe('test@example.com');
    }
  });

  // Userinfo is an OAuth protocol endpoint: it answers the RFC 6750 §3.1 body,
  // not a problem document. Its `invalid_token` is the ACCESS token.
  it('maps an OAuth invalid_token to UNAUTHENTICATED', async () => {
    mockOAuthError(401, 'invalid_token', 'The access token has expired');
    const result = await authServerClient.userinfo('expired-token');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('UNAUTHENTICATED');
      expect(result.error.status).toBe(401);
    }
  });

  it('maps an OAuth invalid_token without a description to UNAUTHENTICATED', async () => {
    mockOAuthError(401, 'invalid_token');
    const result = await authServerClient.userinfo('expired-token');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('UNAUTHENTICATED');
      expect(result.error.message).not.toBe('');
    }
  });

  it('classifies an OAuth error it does not map by the status', async () => {
    mockOAuthError(503, 'temporarily_unavailable');
    const result = await authServerClient.userinfo('valid-access-token');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('UNKNOWN');
      expect(result.error.status).toBe(503);
    }
  });
});

/** A client as the developer API answers it (#524): RFC 7591 names, RFC 3339 times. */
const sampleClient = {
  id: 'row-1',
  client_id: 'client-uuid',
  client_name: 'My App',
  description: null,
  redirect_uris: ['https://app.example.com/cb'],
  scopes: ['openid'],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  token_endpoint_auth_method: 'client_secret_post',
  enabled: true,
  suspended: false,
  requirePkce: true,
  environment: 'development',
  staticApiKeysAllowed: true,
  createdAt: '2025-06-15T15:06:40.000Z',
  updatedAt: '2025-06-15T15:06:40.000Z',
  lastUsedAt: null,
};

/** The same client as the portal's pages read it. */
const sampleView = {
  id: 'row-1',
  clientId: 'client-uuid',
  name: 'My App',
  description: null,
  redirectUris: ['https://app.example.com/cb'],
  scopes: ['openid'],
  grantTypes: ['authorization_code', 'refresh_token'],
  responseTypes: ['code'],
  tokenEndpointAuthMethod: 'client_secret_post',
  enabled: true,
  suspended: false,
  requirePkce: true,
  environment: 'development',
  staticApiKeysAllowed: true,
  createdAt: 1_750_000_000_000,
  updatedAt: 1_750_000_000_000,
  lastUsedAt: null,
};

/** Answer each fetch in turn, with the headers given. */
function mockFetches(
  ...answers: Array<{ status: number; body: unknown; headers?: Record<string, string> }>
) {
  const fetchMock = vi.fn();
  for (const answer of answers) {
    fetchMock.mockResolvedValueOnce(
      new Response(answer.body === null ? null : JSON.stringify(answer.body), {
        status: answer.status,
        headers: { 'content-type': 'application/json', ...answer.headers },
      })
    );
  }
  global.fetch = fetchMock;
  return fetchMock;
}

/** The URL and init of the n-th fetch. */
function fetchCall(n = 0): [string, RequestInit] {
  return (global.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls[n] as [
    string,
    RequestInit,
  ];
}

describe('authServerClient.listClients', () => {
  it('reads the developer API, one page at a time, and maps each client', async () => {
    const fetchMock = mockFetches(
      { status: 200, body: { items: [sampleClient], nextCursor: 'page-2' } },
      { status: 200, body: { items: [{ ...sampleClient, id: 'row-2' }], nextCursor: null } }
    );

    const result = await authServerClient.listClients('at');

    expect(result).toEqual({
      ok: true,
      data: { clients: [sampleView, { ...sampleView, id: 'row-2' }] },
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchCall(0)[0]).toBe('http://auth-server:3001/developer/v1-rc.0/clients?limit=200');
    expect(fetchCall(1)[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients?limit=200&cursor=page-2'
    );
    expect(fetchCall(0)[1].headers).toMatchObject({ Authorization: 'Bearer at' });
  });

  it('stops at a list that never ends rather than following it forever', async () => {
    global.fetch = vi.fn(
      async () =>
        new Response(JSON.stringify({ items: [], nextCursor: 'again' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
    );
    const result = await authServerClient.listClients('at');
    expect(result.ok).toBe(false);
    expect((global.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.length).toBe(50);
  });

  it('maps 401 to UNAUTHENTICATED', async () => {
    mockProblem(401, 'invalid_access_token');
    const result = await authServerClient.listClients('bad');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('UNAUTHENTICATED');
      expect(result.error.status).toBe(401);
    }
  });

  it('maps a request that presented no credentials (unauthorized) to UNAUTHENTICATED', async () => {
    mockProblem(401, 'unauthorized');
    const result = await authServerClient.listClients('');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('UNAUTHENTICATED');
  });

  it('maps an expired access token to UNAUTHENTICATED', async () => {
    mockProblem(401, 'access_token_expired');
    const result = await authServerClient.listClients('expired');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('UNAUTHENTICATED');
  });

  it('maps a cursor the list did not issue to VALIDATION_ERROR', async () => {
    mockProblem(400, 'invalid_cursor');
    const result = await authServerClient.listClients('at');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('VALIDATION_ERROR');
  });

  it('classifies a body that is not JSON by the status', async () => {
    mockText(401, '<html>401 Authorization Required</html>');
    const result = await authServerClient.listClients('bad');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('UNAUTHENTICATED');
      expect(result.error.status).toBe(401);
    }
  });

  it('classifies a body that is not JSON and has no mapped status as UNKNOWN', async () => {
    mockText(502, '<html>502 Bad Gateway</html>');
    const result = await authServerClient.listClients('at');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('UNKNOWN');
      expect(result.error.status).toBe(502);
    }
  });
});

describe('authServerClient.getClient', () => {
  it('returns the client with its ETag on 200', async () => {
    mockFetches({ status: 200, body: sampleClient, headers: { etag: '"v1"' } });
    const result = await authServerClient.getClient('at', 'row-1');
    expect(result).toEqual({ ok: true, data: { ...sampleView, etag: '"v1"' } });
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/clients/row-1');
  });

  it('maps 404 to NOT_FOUND (not owned / missing)', async () => {
    mockProblem(404, 'not_found');
    const result = await authServerClient.getClient('at', 'missing');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('NOT_FOUND');
  });
});

describe('authServerClient.createClient', () => {
  it('sends the developer API names and returns the client with a one-time secret on 201', async () => {
    mockFetches({ status: 201, body: { ...sampleClient, client_secret: 'a'.repeat(64) } });
    const result = await authServerClient.createClient('at', {
      name: 'My App',
      redirectUris: ['https://app.example.com/cb'],
      tokenEndpointAuthMethod: 'client_secret_post',
    });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.data.clientSecret).toHaveLength(64);
    const [url, init] = fetchCall();
    expect(url).toBe('http://auth-server:3001/developer/v1-rc.0/clients');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body as string)).toEqual({
      client_name: 'My App',
      redirect_uris: ['https://app.example.com/cb'],
      token_endpoint_auth_method: 'client_secret_post',
    });
  });

  it('maps a bad_request to VALIDATION_ERROR', async () => {
    mockProblem(400, 'bad_request');
    const result = await authServerClient.createClient('at', { name: 'x' });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('VALIDATION_ERROR');
      expect(result.error.status).toBe(400);
    }
  });

  it.each(['validation_error', 'invalid_redirect_uri', 'invalid_client_metadata', 'invalid_scope'])(
    'maps %s to VALIDATION_ERROR',
    async (code) => {
      mockProblem(400, code);
      const result = await authServerClient.createClient('at', { name: 'x' });
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.error.code).toBe('VALIDATION_ERROR');
    }
  );

  it('maps 429 to RATE_LIMITED', async () => {
    mockProblem(429, 'too_many_requests');
    const result = await authServerClient.createClient('at', { name: 'x' });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('RATE_LIMITED');
  });
});

describe('authServerClient.updateClient', () => {
  it('sends a JSON Merge Patch with the If-Match it was given', async () => {
    mockFetches({
      status: 200,
      body: { ...sampleClient, client_name: 'Renamed' },
      headers: { etag: '"v2"' },
    });
    const result = await authServerClient.updateClient(
      'at',
      'row-1',
      { name: 'Renamed', description: null },
      '"v1"'
    );
    expect(result).toEqual({
      ok: true,
      data: { ...sampleView, name: 'Renamed', etag: '"v2"' },
    });
    const [url, init] = fetchCall();
    expect(url).toBe('http://auth-server:3001/developer/v1-rc.0/clients/row-1');
    expect(init.method).toBe('PATCH');
    expect(init.headers).toMatchObject({
      'Content-Type': 'application/merge-patch+json',
      'If-Match': '"v1"',
    });
    expect(JSON.parse(init.body as string)).toEqual({ client_name: 'Renamed', description: null });
  });

  it('reads the current version first when it was given none', async () => {
    const fetchMock = mockFetches(
      { status: 200, body: sampleClient, headers: { etag: '"v7"' } },
      { status: 200, body: { ...sampleClient, enabled: false }, headers: { etag: '"v8"' } }
    );
    const result = await authServerClient.updateClient('at', 'row-1', { enabled: false });
    expect(result.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchCall(0)[1].method).toBe('GET');
    expect(fetchCall(1)[1].headers).toMatchObject({ 'If-Match': '"v7"' });
  });

  it('maps a client changed since it was read (412) to CONFLICT', async () => {
    mockProblem(412, 'precondition_failed');
    const result = await authServerClient.updateClient('at', 'row-1', { name: 'x' }, '"old"');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('CONFLICT');
      expect(result.error.status).toBe(412);
    }
  });
});

describe('authServerClient.deleteClient', () => {
  it('returns ok with null data on 204 without parsing a body', async () => {
    const jsonSpy = vi.fn(() => Promise.reject(new Error('no body')));
    global.fetch = vi
      .fn()
      .mockResolvedValue({ ok: true, status: 204, json: jsonSpy } as unknown as Response);
    const result = await authServerClient.deleteClient('at', 'row-1');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.data).toBeNull();
    expect(jsonSpy).not.toHaveBeenCalled();
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/clients/row-1');
  });

  it('maps 404 to NOT_FOUND', async () => {
    mockProblem(404, 'not_found');
    const result = await authServerClient.deleteClient('at', 'missing');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('NOT_FOUND');
      expect(result.error.status).toBe(404);
    }
  });

  it('maps a refused access token to UNAUTHENTICATED', async () => {
    mockProblem(401, 'invalid_access_token');
    const result = await authServerClient.deleteClient('expired', 'row-1');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('UNAUTHENTICATED');
  });

  it('classifies a body that is not JSON by the status', async () => {
    mockText(429, 'Too Many Requests');
    const result = await authServerClient.deleteClient('at', 'row-1');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('RATE_LIMITED');
      expect(result.error.status).toBe(429);
    }
  });
});

describe('authServerClient client secrets (#606)', () => {
  const wireSecret = {
    id: 'secret-1',
    label: 'Secret 2026-12-14',
    createdAt: '2026-12-14T09:00:00.000Z',
    lastUsedAt: null,
  };

  it('lists the secrets, one page at a time, and maps each', async () => {
    mockFetches({ status: 200, body: { items: [wireSecret], nextCursor: null } });
    const result = await authServerClient.listClientSecrets('at', 'row-1');
    expect(result).toEqual({
      ok: true,
      data: {
        secrets: [
          {
            id: 'secret-1',
            label: 'Secret 2026-12-14',
            createdAt: Date.parse('2026-12-14T09:00:00.000Z'),
            lastUsedAt: null,
          },
        ],
      },
    });
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/secrets?limit=200'
    );
  });

  it('adds one with its label and carries the one-time value', async () => {
    mockFetches({ status: 201, body: { ...wireSecret, client_secret: 'b'.repeat(64) } });
    const result = await authServerClient.addClientSecret('at', 'row-1', { label: 'Rotation' });
    expect(result.ok && result.data.clientSecret).toBe('b'.repeat(64));
    expect(result.ok && result.data.id).toBe('secret-1');
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/clients/row-1/secrets');
    expect(fetchCall()[1].method).toBe('POST');
    expect(JSON.parse(fetchCall()[1].body as string)).toEqual({ label: 'Rotation' });
  });

  it('adds one with no label as an empty object, which the server names', async () => {
    mockFetches({ status: 201, body: { ...wireSecret, client_secret: 'b'.repeat(64) } });
    await authServerClient.addClientSecret('at', 'row-1', {});
    expect(JSON.parse(fetchCall()[1].body as string)).toEqual({});
  });

  it('refuses an answer that carries no value: the developer would hold a secret they never saw', async () => {
    mockFetches({ status: 201, body: wireSecret });
    const result = await authServerClient.addClientSecret('at', 'row-1', {});
    expect(result.ok).toBe(false);
  });

  it('maps the third secret, a 409, to CONFLICT', async () => {
    mockProblem(409, 'conflict');
    const result = await authServerClient.addClientSecret('at', 'row-1', {});
    expect(!result.ok && result.error.code).toBe('CONFLICT');
  });

  it('retires one at its path', async () => {
    mockFetches({ status: 204, body: null });
    const result = await authServerClient.retireClientSecret('at', 'row-1', 'secret/1');
    expect(result.ok).toBe(true);
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/secrets/secret%2F1'
    );
    expect(fetchCall()[1].method).toBe('DELETE');
  });
});

describe("authServerClient a client's sessions and refresh families (#625)", () => {
  const user = { id: '0190a000-0000-7000-8000-000000000001', displayName: 'Ada Lovelace' };

  it('reads one page of refresh families from a cursor, and maps each', async () => {
    mockFetches({
      status: 200,
      body: {
        items: [
          {
            familyId: 'family-1',
            user,
            scopes: ['openid'],
            createdAt: '2026-12-14T09:00:00.000Z',
            lastUsedAt: null,
            expiresAt: '2026-12-21T09:00:00.000Z',
          },
        ],
        nextCursor: 'next',
      },
    });
    const result = await authServerClient.listClientRefreshFamilies('at', 'row-1', 'c/1');
    expect(result).toEqual({
      ok: true,
      data: {
        items: [
          {
            familyId: 'family-1',
            user,
            scopes: ['openid'],
            createdAt: Date.parse('2026-12-14T09:00:00.000Z'),
            lastUsedAt: null,
            expiresAt: Date.parse('2026-12-21T09:00:00.000Z'),
          },
        ],
        nextCursor: 'next',
      },
    });
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/refresh-families?limit=50&cursor=c%2F1'
    );
  });

  it('reads the first page of sessions, and maps each', async () => {
    mockFetches({
      status: 200,
      body: {
        items: [
          {
            sessionId: 'session-1',
            user,
            signedInAt: '2026-12-14T09:00:00.000Z',
            firstSeenAt: '2026-12-14T09:01:00.000Z',
            expiresAt: '2026-12-15T09:00:00.000Z',
          },
        ],
        nextCursor: null,
      },
    });
    const result = await authServerClient.listClientSessions('at', 'row-1');
    expect(result.ok && result.data.items[0]).toEqual({
      sessionId: 'session-1',
      user,
      signedInAt: Date.parse('2026-12-14T09:00:00.000Z'),
      firstSeenAt: Date.parse('2026-12-14T09:01:00.000Z'),
      expiresAt: Date.parse('2026-12-15T09:00:00.000Z'),
    });
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/sessions?limit=50'
    );
  });

  it('revokes a family and ends a session at their paths', async () => {
    mockFetches({ status: 204, body: null });
    expect((await authServerClient.revokeClientRefreshFamily('at', 'row-1', 'f/1')).ok).toBe(true);
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/refresh-families/f%2F1'
    );
    expect(fetchCall()[1].method).toBe('DELETE');

    mockFetches({ status: 204, body: null });
    expect((await authServerClient.endClientSession('at', 'row-1', 's/1')).ok).toBe(true);
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/sessions/s%2F1'
    );
    expect(fetchCall()[1].method).toBe('DELETE');
  });

  it('revokes all with the confirmation as typed, and maps a refused one to VALIDATION_ERROR', async () => {
    mockFetches({ status: 200, body: { revokedRefreshTokens: 3, endedSessions: 2 } });
    const result = await authServerClient.revokeAllClientAccess('at', 'row-1', 'app-1');
    expect(result).toEqual({ ok: true, data: { revokedRefreshTokens: 3, endedSessions: 2 } });
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/sessions/revoke-all'
    );
    expect(fetchCall()[1].method).toBe('POST');
    expect(JSON.parse(fetchCall()[1].body as string)).toEqual({ confirm: 'app-1' });

    mockProblem(400, 'bad_request');
    const refused = await authServerClient.revokeAllClientAccess('at', 'row-1', 'App');
    expect(!refused.ok && refused.error.code).toBe('VALIDATION_ERROR');
  });
});

describe('authServerClient consents (#524)', () => {
  it('lists the developer API consents and maps them, naming each client by its display data (#915)', async () => {
    const client = {
      kind: 'cimd',
      verifiedDomain: {
        host: 'agent.example.com',
        registrableDomain: 'example.com',
        sharedHosting: false,
      },
      declaredName: 'Agent',
      newClient: false,
    };
    mockFetches({
      status: 200,
      body: {
        items: [
          {
            id: 'c-1',
            client_id: 'https://agent.example.com/client.json',
            client_name: '‮Agent',
            scopes: ['openid'],
            grantedAt: '2025-06-15T15:06:40.000Z',
            client,
          },
        ],
        nextCursor: null,
      },
    });
    const result = await authServerClient.listConsents('at');
    // The raw `client_name` is not mapped: a page can only name the client by `client`.
    expect(result).toEqual({
      ok: true,
      data: {
        consents: [
          {
            id: 'c-1',
            clientId: 'https://agent.example.com/client.json',
            client,
            scopes: ['openid'],
            grantedAt: 1_750_000_000_000,
          },
        ],
      },
    });
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/consents?limit=200');
  });

  it('describes a client the answer does not describe as unverified, with no name', async () => {
    mockFetches({
      status: 200,
      body: {
        items: [
          {
            id: 'c-1',
            client_id: 'app-1',
            client_name: 'notes.example.com',
            scopes: ['openid'],
            grantedAt: '2025-06-15T15:06:40.000Z',
          },
        ],
        nextCursor: null,
      },
    });
    const result = await authServerClient.listConsents('at');
    expect(result.ok && result.data.consents[0]?.client).toEqual({
      kind: 'unverified',
      newClient: false,
    });
  });

  it('revokes one at its developer API path', async () => {
    mockFetches({ status: 204, body: null });
    const result = await authServerClient.revokeConsent('at', 'c-1');
    expect(result.ok).toBe(true);
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/consents/c-1');
    expect(fetchCall()[1].method).toBe('DELETE');
  });
});

describe('authServerClient CIMD validator (#604)', () => {
  it('posts the URL to the developer API with the token, and reads the findings', async () => {
    const answer = {
      verdict: 'refused',
      findings: [
        {
          code: 'url_not_https',
          severity: 'error',
          field: 'url',
          message: 'The URL does not use https.',
          hint: 'Serve the document over https.',
        },
      ],
    };
    mockFetches({ status: 200, body: answer });

    const result = await authServerClient.validateCimd('at', 'http://app.example.com/c.json');

    expect(result).toEqual({ ok: true, data: answer });
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/cimd/validate');
    expect(fetchCall()[1].method).toBe('POST');
    expect(fetchCall()[1].headers).toMatchObject({
      Authorization: 'Bearer at',
      'Content-Type': 'application/json',
    });
    expect(JSON.parse(fetchCall()[1].body as string)).toEqual({
      url: 'http://app.example.com/c.json',
    });
  });
});

describe('authServerClient search and token inspector (#607)', () => {
  const TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';

  it('searches with the query in the URL, and reads the three groups', async () => {
    const answer = {
      clients: [{ id: 'row-1', client_id: 'app-1', name: 'App', enabled: true }],
      sessions: [],
      tokens: [{ jti: 'jti-1', client_id: 'app-1', revoked: true }],
    };
    mockFetches({ status: 200, body: answer });

    const result = await authServerClient.searchRealm('at', 'a b&c', 7);

    expect(result).toEqual({ ok: true, data: answer });
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/search?q=a+b%26c&limit=7'
    );
    expect(fetchCall()[1].method).toBe('GET');
    expect(fetchCall()[1].headers).toMatchObject({ Authorization: 'Bearer at' });
  });

  it('leaves out the limit when none is given, and treats a group the answer lacks as empty', async () => {
    mockFetches({ status: 200, body: { clients: [] } });

    const result = await authServerClient.searchRealm('at', 'app');

    expect(result).toEqual({ ok: true, data: { clients: [], sessions: [], tokens: [] } });
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/search?q=app');
  });

  it('maps a refused query to VALIDATION_ERROR', async () => {
    mockProblem(400, 'bad_request');

    const result = await authServerClient.searchRealm('at', 'app');

    expect(result).toMatchObject({ ok: false, error: { code: 'VALIDATION_ERROR', status: 400 } });
  });

  it('posts the token in the body only, with the portal token as Bearer', async () => {
    const inspection = {
      issuedByRealm: true,
      tokenType: 'access_token',
      key: { kid: 'k1', algorithm: 'ES384', purpose: 'token_signing', state: 'active' },
      subject: 'user-1',
      client_id: 'app-1',
      audience: ['https://api.example.com'],
      scopes: ['openid'],
      jti: 'jti-1',
      sid: null,
      treeId: null,
      issuedAt: '2026-12-01T10:00:00.000Z',
      expiresAt: '2026-12-01T10:15:00.000Z',
      expired: true,
      revocation: { token: false, session: null, key: false },
    };
    mockFetches({ status: 200, body: inspection });

    const result = await authServerClient.inspectToken('at', TOKEN);

    expect(result).toEqual({ ok: true, data: inspection });
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/tokens/inspect');
    expect(fetchCall()[0]).not.toContain(TOKEN);
    expect(fetchCall()[1].method).toBe('POST');
    expect(fetchCall()[1].headers).toMatchObject({
      Authorization: 'Bearer at',
      'Content-Type': 'application/json',
    });
    expect(JSON.parse(fetchCall()[1].body as string)).toEqual({ token: TOKEN });
  });

  it('maps the one 404 to NOT_FOUND and a 429 to RATE_LIMITED, with no token in either error', async () => {
    mockProblem(404, 'not_found');
    const notIssued = await authServerClient.inspectToken('at', TOKEN);
    expect(notIssued).toMatchObject({ ok: false, error: { code: 'NOT_FOUND', status: 404 } });

    mockProblem(429, 'too_many_requests');
    const limited = await authServerClient.inspectToken('at', TOKEN);
    expect(limited).toMatchObject({ ok: false, error: { code: 'RATE_LIMITED', status: 429 } });

    expect(JSON.stringify([notIssued, limited])).not.toContain(TOKEN);
  });

  it('keeps the token out of the error of a call that could not be made', async () => {
    global.fetch = vi.fn().mockRejectedValueOnce(new TypeError('fetch failed'));

    const result = await authServerClient.inspectToken('at', TOKEN);

    expect(result).toMatchObject({ ok: false, error: { code: 'NETWORK_ERROR' } });
    expect(JSON.stringify(result)).not.toContain(TOKEN);
  });
});

describe('authServerClient resource servers (#605)', () => {
  const wire = {
    id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0b01',
    resource: 'https://mcp.example.com/notes',
    name: 'Notes',
    scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' }, sensitive: false }],
    status: 'pending',
    createdAt: '2025-06-15T15:06:40.000Z',
    updatedAt: '2025-06-15T15:06:40.000Z',
  };
  const mapped = {
    id: wire.id,
    resource: wire.resource,
    name: 'Notes',
    scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' }, sensitive: false }],
    status: 'pending',
    createdAt: 1750000000000,
    updatedAt: 1750000000000,
  };

  it('lists the developer’s own, one page at a time, mapping the times', async () => {
    mockFetches(
      { status: 200, body: { items: [wire], nextCursor: 'page-2' } },
      { status: 200, body: { items: [{ ...wire, name: null }], nextCursor: null } }
    );
    const result = await authServerClient.listResourceServers('at');
    expect(result).toEqual({
      ok: true,
      data: { resourceServers: [mapped, { ...mapped, name: null }] },
    });
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/resource-servers?limit=200'
    );
    expect(fetchCall(1)[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/resource-servers?limit=200&cursor=page-2'
    );
    expect(fetchCall()[1].headers).toMatchObject({ Authorization: 'Bearer at' });
  });

  it('reads one by its id, and answers another developer’s as not found', async () => {
    mockFetches({ status: 200, body: wire });
    await expect(authServerClient.getResourceServer('at', 'a/b')).resolves.toEqual({
      ok: true,
      data: mapped,
    });
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/resource-servers/a%2Fb');

    mockFetches({
      status: 404,
      body: { type: 'about:blank', title: 'Not Found', status: 404, code: 'not_found' },
      headers: { 'content-type': 'application/problem+json' },
    });
    const missing = await authServerClient.getResourceServer('at', wire.id);
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.error.code).toBe('NOT_FOUND');
  });

  it('registers one with what the form gives, and reads a duplicate as a conflict', async () => {
    const input = {
      resource: wire.resource,
      name: 'Notes',
      scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
    };
    mockFetches({ status: 201, body: wire });
    await expect(authServerClient.createResourceServer('at', input)).resolves.toEqual({
      ok: true,
      data: mapped,
    });
    expect(fetchCall()[0]).toBe('http://auth-server:3001/developer/v1-rc.0/resource-servers');
    expect(fetchCall()[1].method).toBe('POST');
    expect(JSON.parse(fetchCall()[1].body as string)).toEqual(input);

    mockFetches({
      status: 409,
      body: { type: 'about:blank', title: 'Conflict', status: 409, code: 'already_exists' },
      headers: { 'content-type': 'application/problem+json' },
    });
    const duplicate = await authServerClient.createResourceServer('at', input);
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code).toBe('CONFLICT');
  });
});

describe('authServerClient API keys (#524)', () => {
  const wireKey = {
    id: 'key-1',
    clientId: 'row-1',
    name: 'ci',
    prefix: 'qauth_abc',
    last4: 'wxyz',
    createdAt: '2025-06-15T15:06:40.000Z',
    lastUsedAt: null,
    revokedAt: '2025-06-15T15:06:40.000Z',
  };

  it('lists, mints and revokes under the client, mapping the times', async () => {
    mockFetches({ status: 200, body: { items: [wireKey], nextCursor: null } });
    const listed = await authServerClient.listApiKeys('at', 'row-1');
    expect(listed).toEqual({
      ok: true,
      data: {
        apiKeys: [{ ...wireKey, createdAt: 1_750_000_000_000, revokedAt: 1_750_000_000_000 }],
      },
    });
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/api-keys?limit=200'
    );

    mockFetches({ status: 201, body: { ...wireKey, revokedAt: null, key: 'qauth_abc_secret' } });
    const minted = await authServerClient.createApiKey('at', 'row-1', { name: 'ci' });
    expect(minted.ok).toBe(true);
    if (minted.ok) expect(minted.data.key).toBe('qauth_abc_secret');

    mockFetches({ status: 200, body: wireKey });
    const revoked = await authServerClient.revokeApiKey('at', 'row-1', 'key-1');
    expect(revoked.ok).toBe(true);
    expect(fetchCall()[0]).toBe(
      'http://auth-server:3001/developer/v1-rc.0/clients/row-1/api-keys/key-1'
    );
  });
});

describe('authServerClient.createApiKey', () => {
  it('maps the environment gate (403 forbidden) to FORBIDDEN', async () => {
    // ADR-008 §6: static API keys are minted for development clients only.
    mockProblem(403, 'forbidden');
    const result = await authServerClient.createApiKey('at', 'client-uuid', { name: 'ci' });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('FORBIDDEN');
      expect(result.error.status).toBe(403);
    }
  });
});
