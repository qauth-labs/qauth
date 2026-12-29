import { inspect } from 'node:util';

import {
  base64url,
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
} from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  ADMIN_URL,
  CLIENT_ID,
  createFakeAdminServer,
  type FakeAdminServer,
  ISSUER,
  OPERATOR_REALM_ID,
  problem,
  TOKEN_ENDPOINT,
} from '../testing/fake-admin-server';
import {
  type AdminClient,
  createAdminClient,
  isSecurityOperation,
} from './client';
import { generateDpopKey } from './dpop';
import { AdminApiError, AdminResponseError, ApprovalError } from './errors';
import { pages, paginate } from './pagination';

let server: FakeAdminServer;
let client: AdminClient;

const REALM = { realmId: OPERATOR_REALM_ID };
const IMPORT = {
  mode: 'apply',
  planDigest: 'sha256:plan-digest-1',
  file: { realm: { name: 'acme' } },
} as const;

const applyImport = (
  target: AdminClient = client,
  reason = 'CI applies realms/acme.json'
) =>
  target.realms.imports.apply(
    {
      path: REALM,
      headers: { 'if-match': '"sha256:plan-digest-1"' },
      body: IMPORT as never,
    },
    { reason }
  );

beforeEach(async () => {
  server = await createFakeAdminServer();
  server.realms = Array.from({ length: 5 }, (_, index) => ({
    id: `0190f3a0-0000-7000-8000-00000000010${index}`,
    name: `realm-${index}`,
  }));
  client = createAdminClient({
    baseUrl: ADMIN_URL,
    auth: {
      method: 'private_key_jwt',
      issuer: ISSUER,
      clientId: CLIENT_ID,
      privateKey: server.clientPrivateJwk,
      scopes: ['qauth:admin:read', 'qauth:admin:security'],
    },
    fetch: server.fetch,
  });
});

const adminCalls = () =>
  server.calls.filter((call) => call.url.startsWith(ADMIN_URL));

describe('a call', () => {
  it('lists realms with a DPoP-bound token and a proof of the same key', async () => {
    const result = await client.realms.list({
      path: REALM,
      query: { limit: 2 },
    });
    expect(result).toMatchObject({ kind: 'done', status: 200 });
    expect(result.data.items.map((realm) => realm.name)).toEqual([
      'realm-0',
      'realm-1',
    ]);

    const [call] = adminCalls();
    expect(call?.url).toBe(
      `${ADMIN_URL}/admin/v1-rc.0/realms/${OPERATOR_REALM_ID}/realms?limit=2`
    );
    const token = server.issued[0] as string;
    expect(call?.headers.get('authorization')).toBe(`DPoP ${token}`);
    const proof = call?.headers.get('dpop') as string;
    const claims = decodeJwt(proof);
    // `htu` has no query (RFC 9449 §4.2); `ath` is the token's hash.
    expect(claims).toMatchObject({
      htm: 'GET',
      htu: `${ADMIN_URL}/admin/v1-rc.0/realms/${OPERATOR_REALM_ID}/realms`,
    });
    const digest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(token)
    );
    expect(claims['ath']).toBe(base64url.encode(new Uint8Array(digest)));
    // The token request and the call prove the same key.
    const tokenProof = server.calls
      .find((c) => c.url === TOKEN_ENDPOINT)
      ?.headers.get('dpop');
    expect(decodeProtectedHeader(tokenProof as string).jwk).toEqual(
      decodeProtectedHeader(proof).jwk
    );
    expect(call?.redirect).toBe('manual');
  });

  it('makes a fresh proof for every call', async () => {
    await client.realms.list({ path: REALM });
    await client.realms.list({ path: REALM });
    const [first, second] = adminCalls().map(
      (call) => decodeJwt(call.headers.get('dpop') as string).jti
    );
    expect(first).not.toBe(second);
  });

  it('uses the DPoP key it is given', async () => {
    const dpopKey = await generateDpopKey('EdDSA');
    const own = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: {
        method: 'private_key_jwt',
        issuer: ISSUER,
        clientId: CLIENT_ID,
        privateKey: server.clientPrivateJwk,
        scopes: ['qauth:admin:read'],
      },
      fetch: server.fetch,
      dpopKey,
    });
    await own.realms.list({ path: REALM });
    const jwk = decodeProtectedHeader(
      adminCalls()[0]?.headers.get('dpop') as string
    ).jwk;
    expect(await calculateJwkThumbprint(jwk as never)).toBe(dpopKey.thumbprint);
  });

  it('refuses a path parameter that would move the request, before anything is sent', async () => {
    for (const realmId of [
      '..',
      '.',
      '',
      'not-a-uuid',
      `${OPERATOR_REALM_ID}/../x`,
    ]) {
      await expect(client.realms.list({ path: { realmId } })).rejects.toThrow(
        TypeError
      );
    }
    expect(server.calls).toHaveLength(0);
  });

  it('gets a new token once when the listener says the token expired', async () => {
    await client.realms.list({ path: REALM });
    server.expireTokens();
    await client.realms.list({ path: REALM });
    expect(server.issued).toHaveLength(2);
    expect(
      adminCalls().map((call) => call.headers.get('authorization'))
    ).toEqual([
      `DPoP ${server.issued[0]}`,
      `DPoP ${server.issued[0]}`,
      `DPoP ${server.issued[1]}`,
    ]);
  });

  it('sends the call again once with the nonce the listener asks for', async () => {
    server.adminNonce = 'admin-nonce-1';
    await client.realms.list({ path: REALM });
    const proofs = adminCalls().map((call) =>
      decodeJwt(call.headers.get('dpop') as string)
    );
    expect(proofs).toHaveLength(2);
    expect(proofs[1]?.['nonce']).toBe('admin-nonce-1');
  });
});

describe('the errors', () => {
  it('throws a typed error with the problem code and the trace id', async () => {
    server.override = (call) =>
      call.url.startsWith(ADMIN_URL)
        ? new Response(
            JSON.stringify({
              type: 'https://docs.qauth.dev/reference/problem-types/#validation-failed',
              title: 'Validation failed',
              status: 422,
              detail: 'The request does not match the schema',
              code: 'validation_failed',
              trace_id: 'req-7f3a',
              errors: [
                { pointer: '/query/limit', message: 'must be at most 200' },
              ],
            }),
            {
              status: 422,
              headers: { 'content-type': 'application/problem+json' },
            }
          )
        : undefined;
    const error = await client.realms
      .list({ path: REALM, query: { limit: 500 } })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AdminApiError);
    expect(error).toMatchObject({
      operationId: 'realms.list',
      status: 422,
      code: 'validation_failed',
      traceId: 'req-7f3a',
      errors: [{ pointer: '/query/limit', message: 'must be at most 200' }],
    });
    expect(String(error)).toContain('trace req-7f3a');
  });

  it('takes the trace id from the request id header when the body is no problem', async () => {
    server.override = (call) =>
      call.url.startsWith(ADMIN_URL)
        ? new Response('<html>bad gateway</html>', {
            status: 502,
            headers: {
              'content-type': 'text/html',
              'x-request-id': 'req-proxy-1',
            },
          })
        : undefined;
    await expect(client.realms.list({ path: REALM })).rejects.toMatchObject({
      name: 'AdminApiError',
      status: 502,
      code: undefined,
      traceId: 'req-proxy-1',
    });
  });

  it('never follows a redirect, and refuses a body that is not JSON', async () => {
    server.override = (call) =>
      call.url.startsWith(ADMIN_URL)
        ? new Response(null, {
            status: 307,
            headers: { location: 'https://evil.example.com/' },
          })
        : undefined;
    await expect(client.realms.list({ path: REALM })).rejects.toBeInstanceOf(
      AdminResponseError
    );
    server.override = (call) =>
      call.url.startsWith(ADMIN_URL)
        ? new Response('ok', {
            status: 200,
            headers: { 'content-type': 'text/plain' },
          })
        : undefined;
    await expect(client.realms.list({ path: REALM })).rejects.toBeInstanceOf(
      AdminResponseError
    );
  });

  it('carries no token and no proof, whatever the server echoes', async () => {
    // A server that echoes the credentials it was sent into its problem.
    server.override = (call) =>
      call.url.startsWith(ADMIN_URL)
        ? problem(
            403,
            'forbidden',
            `refused ${call.headers.get('authorization')} with proof ${call.headers.get('dpop')}`
          )
        : undefined;
    const error = await client.realms
      .list({ path: REALM })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AdminApiError);
    const token = server.issued[0] as string;
    const proof = adminCalls()[0]?.headers.get('dpop') as string;
    const assertion = new URLSearchParams(
      server.calls.find((call) => call.url === TOKEN_ENDPOINT)?.body
    ).get('client_assertion') as string;
    const views = [
      (error as Error).message,
      String(error),
      JSON.stringify(error),
      inspect(error, { depth: 10 }),
      (error as Error).stack ?? '',
    ].join('\n');
    for (const secret of [
      token,
      proof,
      assertion,
      server.clientPrivateJwk.d as string,
    ]) {
      expect(views).not.toContain(secret);
    }
    expect((error as AdminApiError).detail).toBe(
      'refused DPoP [redacted] with proof [redacted]'
    );
  });

  it('escapes control characters a server puts into its text', async () => {
    server.override = (call) =>
      call.url.startsWith(ADMIN_URL)
        ? problem(400, 'bad_request', 'line\nforged: yes')
        : undefined;
    const error = (await client.realms
      .list({ path: REALM })
      .catch((caught: unknown) => caught)) as Error;
    expect(error.message).not.toContain('\n');
    expect(error.message).toContain('line\\u{a}forged: yes');
  });

  it('never writes to the console', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map(
      (method) => vi.spyOn(console, method).mockImplementation(() => undefined)
    );
    try {
      await client.realms.list({ path: REALM });
      server.override = () => problem(500, 'internal_error', 'boom');
      await client.realms.list({ path: REALM }).catch(() => undefined);
      for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });
});

describe('pagination', () => {
  it('walks every page until the cursor is null', async () => {
    const seen = [];
    for await (const page of pages(client.realms.list, {
      path: REALM,
      query: { limit: 2 },
    })) {
      seen.push(page.items.map((realm) => realm.name));
    }
    expect(seen).toEqual([
      ['realm-0', 'realm-1'],
      ['realm-2', 'realm-3'],
      ['realm-4'],
    ]);
    expect(
      adminCalls().map((call) => new URL(call.url).searchParams.get('cursor'))
    ).toEqual([null, '2', '4']);
  });

  it('yields every item', async () => {
    const names = [];
    for await (const realm of paginate(client.realms.list, {
      path: REALM,
      query: { limit: 3 },
    })) {
      names.push(realm.name);
    }
    expect(names).toEqual([
      'realm-0',
      'realm-1',
      'realm-2',
      'realm-3',
      'realm-4',
    ]);
  });

  it('reads on past an empty page that names a cursor, as a filtered list answers one', async () => {
    server.override = (call) => {
      if (!call.url.startsWith(ADMIN_URL)) return undefined;
      return new URL(call.url).searchParams.get('cursor') === null
        ? Response.json({ items: [], nextCursor: 'c-1' })
        : Response.json({
            items: [{ id: OPERATOR_REALM_ID, name: 'operator' }],
            nextCursor: null,
          });
    };
    const names = [];
    for await (const realm of paginate(client.realms.list, { path: REALM }))
      names.push(realm.name);
    expect(names).toEqual(['operator']);
    expect(adminCalls()).toHaveLength(2);
  });

  it('ends a walk over the client’s stream at its first empty page', async () => {
    server.override = (call) => {
      if (!call.url.startsWith(ADMIN_URL)) return undefined;
      return new URL(call.url).searchParams.get('cursor') === null
        ? Response.json({ items: [{ id: 'event-1' }], nextCursor: 'e-1' })
        : Response.json({ items: [], nextCursor: 'e-2' });
    };
    const cursors = [];
    for await (const page of pages(client.events.list, { path: REALM })) {
      cursors.push(page.nextCursor);
    }
    expect(cursors).toEqual(['e-1', 'e-2']);
    expect(adminCalls()).toHaveLength(2);
  });

  it('refuses a cursor that would never end', async () => {
    server.override = (call) =>
      call.url.startsWith(ADMIN_URL)
        ? Response.json({
            items: [{ id: OPERATOR_REALM_ID, name: 'x' }],
            nextCursor: 'same',
          })
        : undefined;
    const walk = async () => {
      for await (const _page of pages(client.realms.list, { path: REALM })) {
        // Only the walk matters.
      }
    };
    await expect(walk()).rejects.toThrow(/never end/);
    expect(adminCalls()).toHaveLength(2);
  });
});

describe('a security operation', () => {
  it('answers pendingApproval, and runs once a human approved it', async () => {
    const first = await applyImport();
    expect(first.kind).toBe('pendingApproval');
    if (first.kind !== 'pendingApproval') return;
    expect(first.operationId).toBe('realms.imports.apply');
    expect(first.approval).toMatchObject({
      status: 'pending',
      operation: 'realms.imports.apply',
      approvalUrl: expect.stringContaining('/approvals/'),
    });
    expect(server.applied).toHaveLength(0);

    // The approval filed is for exactly this request.
    const filed = adminCalls().find((call) => call.url.endsWith('/approvals'));
    expect(JSON.parse(filed?.body as string)).toEqual({
      operation: 'realms.imports.apply',
      body: IMPORT,
      reason: 'CI applies realms/acme.json',
    });

    // A human approves it after a few reads.
    let reads = 0;
    server.override = (call) => {
      if (call.method === 'GET' && call.url.includes('/approvals/')) {
        reads += 1;
        if (reads === 3) server.decide(first.approval.id, 'approved');
      }
      return undefined;
    };
    const approved = await client.waitForApproval(first.approval.id, {
      realmId: OPERATOR_REALM_ID,
      intervalMs: 5,
      timeoutMs: 5_000,
    });
    expect(approved.status).toBe('approved');
    expect(reads).toBe(3);

    const done = await first.retry();
    expect(done).toMatchObject({
      kind: 'done',
      status: 200,
      data: { applied: true },
      etag: '"realm-v2"',
    });
    expect(server.applied).toEqual([IMPORT]);
    const applyCalls = adminCalls().filter((call) =>
      call.url.endsWith('/imports/apply')
    );
    expect(applyCalls.at(-1)?.headers.get('qauth-approval')).toBe(
      first.approval.id
    );
    expect(applyCalls.at(-1)?.headers.get('if-match')).toBe(
      '"sha256:plan-digest-1"'
    );
  });

  it('answers pendingApproval again when retried before the approval', async () => {
    const first = await applyImport();
    if (first.kind !== 'pendingApproval')
      throw new Error('expected a pending approval');
    const again = await first.retry();
    expect(again).toMatchObject({
      kind: 'pendingApproval',
      approval: { id: first.approval.id },
    });
    expect(server.approvals.size).toBe(1);
  });

  it('rejects with a typed error when the approval was declined', async () => {
    const first = await applyImport();
    if (first.kind !== 'pendingApproval')
      throw new Error('expected a pending approval');
    server.decide(first.approval.id, 'denied');
    await expect(
      client.waitForApproval(first.approval.id, {
        realmId: OPERATOR_REALM_ID,
        intervalMs: 5,
      })
    ).rejects.toMatchObject({
      name: 'ApprovalError',
      reason: 'denied',
      approvalId: first.approval.id,
    });
    await expect(first.retry()).rejects.toMatchObject({ reason: 'denied' });
  });

  it('says an approved approval does not fit a changed request', async () => {
    const first = await applyImport();
    if (first.kind !== 'pendingApproval')
      throw new Error('expected a pending approval');
    server.decide(first.approval.id, 'approved');
    const changed = await client.realms.imports
      .apply(
        {
          path: REALM,
          headers: { 'if-match': '"sha256:plan-digest-1"' },
          body: { ...IMPORT, planDigest: 'sha256:other' } as never,
        },
        { approval: first.approval.id }
      )
      .catch((caught: unknown) => caught);
    expect(changed).toBeInstanceOf(ApprovalError);
    expect(changed).toMatchObject({ reason: 'mismatch' });
    expect(server.applied).toHaveLength(0);
  });

  it('throws the refusal of a call that is not about an approval', async () => {
    const readOnly = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: {
        method: 'private_key_jwt',
        issuer: ISSUER,
        clientId: CLIENT_ID,
        privateKey: server.clientPrivateJwk,
        scopes: ['qauth:admin:read'],
      },
      fetch: server.fetch,
    });
    await expect(applyImport(readOnly)).rejects.toMatchObject({
      name: 'AdminApiError',
      status: 403,
      code: 'insufficient_scope',
    });
    expect(server.approvals.size).toBe(0);
  });
});

describe('waitForApproval', () => {
  it('rejects with a typed error when no human decides before the timeout', async () => {
    const first = await applyImport();
    if (first.kind !== 'pendingApproval')
      throw new Error('expected a pending approval');
    const started = Date.now();
    const error = await client
      .waitForApproval(first.approval.id, {
        realmId: OPERATOR_REALM_ID,
        timeoutMs: 60,
        intervalMs: 10,
      })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApprovalError);
    expect(error).toMatchObject({
      reason: 'timeout',
      approvalId: first.approval.id,
      realmId: OPERATOR_REALM_ID,
    });
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(server.applied).toHaveLength(0);
  });

  it('ends a read that outlasts the wait at the timeout', async () => {
    const first = await applyImport();
    if (first.kind !== 'pendingApproval')
      throw new Error('expected a pending approval');
    // Its approval reads never answer: only the deadline ends the wait.
    const stalled = createAdminClient({
      baseUrl: ADMIN_URL,
      auth: {
        method: 'private_key_jwt',
        issuer: ISSUER,
        clientId: CLIENT_ID,
        privateKey: server.clientPrivateJwk,
        scopes: ['qauth:admin:read', 'qauth:admin:security'],
      },
      fetch: (url, init) =>
        url.includes('/approvals/') && (init.method ?? 'GET') === 'GET'
          ? new Promise((_, reject) => {
              init.signal?.addEventListener(
                'abort',
                () => reject(init.signal?.reason),
                {
                  once: true,
                }
              );
            })
          : server.fetch(url, init),
    });
    const started = Date.now();
    await expect(
      stalled.waitForApproval(first.approval.id, {
        realmId: OPERATOR_REALM_ID,
        timeoutMs: 80,
        intervalMs: 10,
      })
    ).rejects.toMatchObject({ name: 'ApprovalError', reason: 'timeout' });
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it('stops when its signal aborts', async () => {
    const first = await applyImport();
    if (first.kind !== 'pendingApproval')
      throw new Error('expected a pending approval');
    const controller = new AbortController();
    const waiting = client.waitForApproval(first.approval.id, {
      realmId: OPERATOR_REALM_ID,
      intervalMs: 1_000,
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(new Error('stopped')), 20);
    await expect(waiting).rejects.toThrow('stopped');
  });

  it('refuses options that cannot work', async () => {
    await expect(
      client.waitForApproval('x', { realmId: OPERATOR_REALM_ID, timeoutMs: -1 })
    ).rejects.toMatchObject({ code: 'invalid_config' });
  });
});

describe('isSecurityOperation', () => {
  it('says which operations wait for a human approval', () => {
    expect(isSecurityOperation('clients.create')).toBe(true);
    expect(isSecurityOperation('approvals.create')).toBe(true);
    expect(isSecurityOperation('realms.get')).toBe(false);
    expect(isSecurityOperation('serverInfo.get')).toBe(false);
  });

  it('is false for an id that is no operation, inherited names included', () => {
    for (const id of [
      'nothing.here',
      '',
      'toString',
      '__proto__',
      'constructor',
    ]) {
      expect(isSecurityOperation(id), id).toBe(false);
    }
  });
});
