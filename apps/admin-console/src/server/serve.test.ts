import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { serve } from 'srvx';
import { staticMiddleware } from 'srvx/static';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createConsoleAuth } from './console-auth';
import { createConsoleHandler } from './handler';
import { securityHeaders } from './headers';
import { MIN_SESSION_SECRET_LENGTH, readConsoleSettings } from './settings';

/**
 * The request handler behind srvx and its static middleware, as
 * `node-entry.ts` serves them, over a client build of two files. A file
 * served as a Node stream must reach the client whole, with the console's
 * headers, and leave the server answering: a plain request, with no
 * `Accept-Encoding`, is what curl, a health checker or a scanner sends.
 */
const NONCE = 'c2VydmUtdGVzdC1ub25jZQ==';
const ISSUER = 'https://id.example';
/** A console deployed on an https host: its answers carry `Strict-Transport-Security` too. */
const SETTINGS = readConsoleSettings(
  {
    sessionSecret: 's'.repeat(MIN_SESSION_SECRET_LENGTH),
    issuer: ISSUER,
    clientId: undefined,
    clientKeyFile: '/run/secrets/client-key.json',
    realmId: '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01',
    publicUrl: 'https://admin.example',
    adminApiUrl: 'https://admin-api.example',
    hstsEnabled: undefined,
    hstsMaxAge: undefined,
  },
  () => JSON.stringify({ kty: 'EC', crv: 'P-256', d: 'd', alg: 'ES256' })
);
const HEADERS = securityHeaders(NONCE, [ISSUER], 31_536_000);
const STYLESHEET = `body{color:#123}\n${'.a{margin:0}\n'.repeat(4000)}`;
const SCRIPT = `console.log(1);\n${'void 0;\n'.repeat(4000)}`;

let dir: string;
let server: ReturnType<typeof serve>;
let port: number;

beforeAll(async () => {
  // The client build's directory, `public/`, with its files under `assets/`.
  dir = mkdtempSync(join(tmpdir(), 'console-public-'));
  mkdirSync(join(dir, 'assets'));
  writeFileSync(join(dir, 'assets', 'app-T3sTHa5h.css'), STYLESHEET);
  writeFileSync(join(dir, 'assets', 'index-T3sTHa5h.js'), SCRIPT);
  const hashedAssets = staticMiddleware({
    dir,
    maxAge: 31_536_000,
    immutable: true,
  });
  server = serve({
    port: 0,
    hostname: '127.0.0.1',
    silent: true,
    gracefulShutdown: false,
    fetch: createConsoleHandler({
      render: () =>
        new Response('<p>page</p>', {
          headers: { 'content-type': 'text/html' },
        }),
      assets: (request, next) => hashedAssets(request, next),
      ...(SETTINGS === undefined
        ? {}
        : {
            auth: createConsoleAuth({
              settings: SETTINGS,
              log: () => undefined,
            }),
          }),
      log: () => undefined,
      newNonce: () => NONCE,
    }),
  });
  await server.ready();
  const address = server.node?.server?.address() as
    | AddressInfo
    | null
    | undefined;
  if (!address) throw new Error('the server is not listening');
  port = address.port;
});

afterAll(async () => {
  await server.close(true);
  rmSync(dir, { recursive: true, force: true });
});

/** One request over plain HTTP, with exactly `headers` and nothing more. */
function get(
  path: string,
  headers: Record<string, string> = {}
): Promise<{
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: '127.0.0.1', port, path, headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
        res.on('error', reject);
      }
    );
    req.on('error', reject);
    req.end();
  });
}

describe('a file of the client build, served by srvx', () => {
  for (const [file, content] of [
    ['app-T3sTHa5h.css', STYLESHEET],
    ['index-T3sTHa5h.js', SCRIPT],
  ] as const) {
    it(`${file}: whole, immutable, with the security headers, and the server still answers`, async () => {
      for (const headers of [{}, { 'accept-encoding': 'gzip' }] as Record<
        string,
        string
      >[]) {
        const response = await get(`/assets/${file}`, headers);
        expect(response.status).toBe(200);
        expect(response.headers['cache-control']).toBe(
          'max-age=31536000, immutable'
        );
        for (const [name, value] of Object.entries(HEADERS)) {
          expect(response.headers[name], name).toBe(value);
        }
        if (headers['accept-encoding'] === undefined)
          expect(response.body).toBe(content);
        // Let a failure of the stream after the answer surface before the next request.
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect((await get('/health')).status).toBe(200);
      }
    });
  }
});
