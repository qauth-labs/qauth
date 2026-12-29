/**
 * The Fastify plugin with `dpop` on (#667): the request's `DPoP` field,
 * method and target reach the guard, a nonce challenge sets `DPoP-Nonce`, and
 * no log line carries a token or a proof.
 */
import { Writable } from 'node:stream';

import Fastify, { type FastifyInstance } from 'fastify';
import {
  base64url,
  calculateJwkThumbprint,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import type { ResourceGuardConfig } from '../types';
import { createDpopNonceSource } from './dpop-nonce';
import { resourceGuardPlugin } from './fastify-plugin';

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';

let signingKey: CryptoKey;
let signingJwk: JWK;
let proofKey: CryptoKey;
let proofJwk: JWK;
let jkt: string;

beforeAll(async () => {
  const signing = await generateKeyPair('EdDSA', { extractable: true });
  signingKey = signing.privateKey;
  signingJwk = {
    ...(await exportJWK(signing.publicKey)),
    alg: 'EdDSA',
    kid: 'k1',
  };
  const proof = await generateKeyPair('ES256', { extractable: true });
  proofKey = proof.privateKey;
  const full = await exportJWK(proof.publicKey);
  proofJwk = { kty: full.kty, crv: full.crv, x: full.x, y: full.y };
  jkt = await calculateJwkThumbprint(proofJwk, 'sha256');
});

let app: FastifyInstance | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
});

async function accessToken(
  claims: Record<string, unknown> = { cnf: { jkt: '' } }
) {
  return new SignJWT({ scope: 'mcp:read', ...claims })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k1', typ: 'at+jwt' })
    .setSubject('user-1')
    .setIssuedAt()
    .setIssuer(ISSUER)
    .setAudience(RESOURCE)
    .setExpirationTime('300s')
    .sign(signingKey);
}

async function boundToken(): Promise<string> {
  return accessToken({ cnf: { jkt } });
}

async function proof(
  token: string,
  options: { htm?: string; nonce?: string; path?: string } = {}
) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(token)
  );
  return new SignJWT({
    jti: crypto.randomUUID(),
    htm: options.htm ?? 'GET',
    htu: `${RESOURCE}${options.path ?? '/notes'}`,
    iat: Math.floor(Date.now() / 1000),
    ath: base64url.encode(new Uint8Array(digest)),
    ...(options.nonce === undefined ? {} : { nonce: options.nonce }),
  })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: proofJwk })
    .sign(proofKey);
}

async function buildApp(
  config: Partial<ResourceGuardConfig>,
  logLines?: string[]
): Promise<FastifyInstance> {
  const instance = Fastify(
    logLines === undefined
      ? {}
      : {
          logger: {
            level: 'trace',
            stream: new Writable({
              write(chunk, _encoding, done) {
                logLines.push(String(chunk));
                done();
              },
            }),
          },
        }
  );
  await instance.register(resourceGuardPlugin, {
    resource: RESOURCE,
    authorizationServer: ISSUER,
    fetch: (async () => ({
      ok: true,
      status: 200,
      json: async () => ({ keys: [signingJwk] }),
      text: async () => JSON.stringify({ keys: [signingJwk] }),
    })) as never,
    ...config,
  });
  instance.get(
    '/notes',
    { preHandler: instance.requireBearer },
    async (request) => ({
      sub: request.tokenClaims?.sub,
      jkt: request.tokenClaims?.cnf?.jkt,
    })
  );
  instance.post(
    '/notes',
    { preHandler: instance.requireScopes('mcp:read') },
    async () => ({
      ok: true,
    })
  );
  // One guard checks twice in one request, as a host may chain them.
  instance.get(
    '/twice',
    {
      preHandler: [
        instance.requireScopes('mcp:read'),
        instance.requireBearer,
        instance.requireBearer,
      ],
    },
    async (request) => ({ jkt: request.tokenClaims?.cnf?.jkt })
  );
  await instance.ready();
  return instance;
}

describe('resource-guard Fastify plugin — DPoP', () => {
  it('accepts a DPoP-bound token with its proof', async () => {
    app = await buildApp({ dpop: 'required' });
    const token = await boundToken();
    const res = await app.inject({
      method: 'GET',
      url: '/notes?limit=5',
      headers: { authorization: `DPoP ${token}`, dpop: await proof(token) },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ sub: 'user-1', jkt });
  });

  it('checks a proof once when one guard checks the request twice', async () => {
    app = await buildApp({ dpop: 'required' });
    const token = await boundToken();
    const res = await app.inject({
      method: 'GET',
      url: '/twice',
      headers: {
        authorization: `DPoP ${token}`,
        dpop: await proof(token, { path: '/twice' }),
      },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ jkt });
  });

  it('checks htm against the route method', async () => {
    app = await buildApp({ dpop: 'required' });
    const token = await boundToken();
    const res = await app.inject({
      method: 'POST',
      url: '/notes',
      headers: { authorization: `DPoP ${token}`, dpop: await proof(token) },
    });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({
      error: 'invalid_dpop_proof',
      error_description: 'Invalid DPoP proof',
    });
    expect(res.headers['www-authenticate']).toContain(
      'DPoP error="invalid_dpop_proof"'
    );
  });

  it('answers a nonce challenge with DPoP-Nonce, and accepts the retry', async () => {
    app = await buildApp({
      dpop: 'accept',
      dpopNonces: createDpopNonceSource({ secret: new Uint8Array(32).fill(9) }),
    });
    const token = await boundToken();
    const first = await app.inject({
      method: 'GET',
      url: '/notes',
      headers: { authorization: `DPoP ${token}`, dpop: await proof(token) },
    });
    expect(first.statusCode).toBe(401);
    expect(first.json()).toEqual({
      error: 'use_dpop_nonce',
      error_description: 'Resource server requires nonce in DPoP proof',
    });
    const nonce = first.headers['dpop-nonce'];
    expect(typeof nonce).toBe('string');
    expect(first.headers['www-authenticate']).toContain(
      'DPoP error="use_dpop_nonce"'
    );

    const retry = await app.inject({
      method: 'GET',
      url: '/notes',
      headers: {
        authorization: `DPoP ${token}`,
        dpop: await proof(token, { nonce: nonce as string }),
      },
    });
    expect(retry.statusCode).toBe(200);
  });

  it('refuses a bound token sent as Bearer in accept mode', async () => {
    app = await buildApp({ dpop: 'accept' });
    const token = await boundToken();
    const res = await app.inject({
      method: 'GET',
      url: '/notes',
      headers: { authorization: `Bearer ${token}`, dpop: await proof(token) },
    });
    expect(res.statusCode).toBe(401);
    expect(res.headers['www-authenticate']).toMatch(
      /^Bearer error="invalid_token"/
    );
  });

  it('serves the DPoP members of its metadata document', async () => {
    app = await buildApp({
      dpop: 'required',
      dpopAlgorithms: ['ES256', 'EdDSA'],
    });
    const res = await app.inject({
      method: 'GET',
      url: '/.well-known/oauth-protected-resource',
    });
    expect(res.json()).toMatchObject({
      dpop_signing_alg_values_supported: ['ES256', 'EdDSA'],
      dpop_bound_access_tokens_required: true,
    });
  });

  it('writes no token and no proof to any log line', async () => {
    const lines: string[] = [];
    app = await buildApp(
      {
        dpop: 'accept',
        dpopNonces: createDpopNonceSource({
          secret: new Uint8Array(32).fill(9),
        }),
      },
      lines
    );
    const token = await boundToken();
    const proofs: string[] = [];
    const send = async (authorization: string, dpop: string) => {
      proofs.push(dpop);
      await app?.inject({
        method: 'GET',
        url: '/notes',
        headers: { authorization, dpop },
      });
    };
    // Refused for the nonce, accepted with it, replayed, as Bearer, and with
    // a bad proof: every path that reaches the guard.
    const first = await proof(token);
    await send(`DPoP ${token}`, first);
    const nonce = (
      await app.inject({
        method: 'GET',
        url: '/notes',
        headers: { authorization: `DPoP ${token}`, dpop: await proof(token) },
      })
    ).headers['dpop-nonce'] as string;
    const good = await proof(token, { nonce });
    await send(`DPoP ${token}`, good);
    await send(`DPoP ${token}`, good);
    await send(`Bearer ${token}`, await proof(token, { nonce }));
    await send(`DPoP ${token}`, 'not-a-proof');

    expect(lines.length).toBeGreaterThan(0);
    const log = lines.join('\n');
    expect(log).not.toContain(token);
    for (const value of proofs) {
      expect(log).not.toContain(value);
    }
    // Nor any part of either: the signature segments are unique to each.
    expect(log).not.toContain(token.split('.')[2] as string);
    expect(log).not.toContain(good.split('.')[2] as string);
  });
});
