import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { Runtime } from '../runtime';

/**
 * TEST SUPPORT — a fake operator realm and admin API behind a fake `fetch`,
 * and a runtime that captures what the CLI prints, for the unit tests. The
 * integration suite (`apps/auth-server/src/app/cli-realm-file.integration.test.ts`)
 * runs the CLI against the real server.
 */

export const ISSUER = 'https://auth.example.test';
export const ADMIN_URL = 'https://admin.example.test';
export const CLIENT_ID = 'ci-realm-import';
export const REALM_ID = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';

/** One request the fake server received. */
export interface ReceivedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly body: string | undefined;
}

/** A handler of the fake server: the answer to one request. */
export type Handler = (
  request: ReceivedRequest
) => Response | Promise<Response>;

/** A JSON answer. */
export const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

/** A problem document answer. */
export const problem = (status: number, code: string, detail: string) =>
  new Response(
    JSON.stringify({ status, code, detail, title: code, trace_id: 'req-test' }),
    {
      status,
      headers: { 'content-type': 'application/problem+json' },
    }
  );

/** A fake server: `routes` by `METHOD path`, the operator realm's discovery and token endpoint built in. */
export function fakeServer(routes: Record<string, Handler>) {
  const received: ReceivedRequest[] = [];
  const all: Record<string, Handler> = {
    [`GET ${ISSUER}/.well-known/openid-configuration`]: () =>
      json(200, { issuer: ISSUER, token_endpoint: `${ISSUER}/oauth/token` }),
    [`POST ${ISSUER}/oauth/token`]: () =>
      json(200, {
        access_token: 'admin-token',
        token_type: 'DPoP',
        expires_in: 900,
      }),
    ...Object.fromEntries(
      Object.entries(routes).map(([route, handler]) => {
        const [method, path = ''] = route.split(' ');
        return [
          `${method} ${path.startsWith('/') ? `${ADMIN_URL}${path}` : path}`,
          handler,
        ];
      })
    ),
  };
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const headers = Object.fromEntries(
      Object.entries((init?.headers ?? {}) as Record<string, string>).map(
        ([name, value]) => [name.toLowerCase(), value]
      )
    );
    const request: ReceivedRequest = {
      method: init?.method ?? 'GET',
      url,
      headers,
      body: typeof init?.body === 'string' ? init.body : undefined,
    };
    received.push(request);
    const handler = all[`${request.method} ${url}`];
    if (handler === undefined)
      return problem(404, 'not_found', `no route ${request.method} ${url}`);
    return handler(request);
  }) as typeof globalThis.fetch;
  return { fetch, received };
}

/**
 * A runtime with `fetch`, the remote settings in its environment, and its
 * output captured; standard output counts as a terminal unless `terminal` is
 * false.
 */
export function testRuntime(
  fetch: typeof globalThis.fetch,
  env: Record<string, string | undefined> = {},
  { terminal = true }: { terminal?: boolean } = {}
) {
  const out: string[] = [];
  const err: string[] = [];
  let clock = Date.parse('2026-12-04T10:00:00Z');
  const runtime: Runtime = {
    env: { QAUTH_ADMIN_URL: ADMIN_URL, QAUTH_ISSUER: ISSUER, ...env },
    fetch,
    stdout: (text) => out.push(text),
    stderr: (text) => err.push(text),
    stdoutIsTerminal: terminal,
    now: () => clock,
    sleep: async (ms) => {
      clock += ms;
    },
  };
  return {
    runtime,
    stdout: () => out.join(''),
    stderr: () => err.join(''),
  };
}

/** A service account key file: an ES256 private JWK, mode 0600, and its public half. */
export function serviceAccountKeyFile(kid = 'ci-2026') {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  const dir = mkdtempSync(join(tmpdir(), 'qauth-cli-'));
  const path = join(dir, 'key.json');
  writeFileSync(
    path,
    JSON.stringify({ ...privateKey.export({ format: 'jwk' }), kid }),
    {
      mode: 0o600,
    }
  );
  return {
    path,
    dir,
    publicJwk: { ...publicKey.export({ format: 'jwk' }), kid },
  };
}

/** The header and payload of a compact JWS, after checking its signature with `jwk`. */
export function verifiedJws(
  token: string,
  jwk: Record<string, unknown>,
  options: { dsaEncoding?: 'ieee-p1363'; digest?: string | null } = {}
) {
  const [header = '', payload = '', signature = ''] = token.split('.');
  const key = createPublicKey({ key: jwk, format: 'jwk' } as Parameters<
    typeof createPublicKey
  >[0]);
  const ok = verify(
    options.digest === undefined ? 'sha256' : options.digest,
    Buffer.from(`${header}.${payload}`),
    options.dsaEncoding === undefined
      ? key
      : { key, dsaEncoding: options.dsaEncoding },
    Buffer.from(signature, 'base64url')
  );
  if (!ok) throw new Error('the signature does not verify');
  return {
    header: JSON.parse(Buffer.from(header, 'base64url').toString()) as Record<
      string,
      unknown
    >,
    payload: JSON.parse(Buffer.from(payload, 'base64url').toString()) as Record<
      string,
      unknown
    >,
  };
}

/** A realm file on disk, with what it holds. */
export function realmFileOnDisk(
  file: Record<string, unknown>,
  dir?: string
): string {
  const folder = dir ?? mkdtempSync(join(tmpdir(), 'qauth-cli-'));
  const path = join(folder, 'realm.json');
  writeFileSync(path, JSON.stringify(file));
  return path;
}
