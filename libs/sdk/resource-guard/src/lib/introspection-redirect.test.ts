import { createServer, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import Fastify from 'fastify';
import {
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { ResourceGuardConfig } from '../types';
import { ResourceGuard } from './core';
import { IntrospectionError } from './errors';
import { resourceGuardPlugin } from './fastify-plugin';
import { IntrospectionValidator } from './introspection-validator';

/**
 * An introspection endpoint that redirects (#1857), over real HTTP: whether a
 * redirect is followed is up to the platform's `fetch`, so no fake stands in
 * for it.
 */

const RESOURCE = 'https://mcp.example.com';
const CLIENT = { clientId: 'rs-introspect', clientSecret: 's3cr3t' };

let privateKey: CryptoKey;
let publicJwk: JWK;

beforeAll(async () => {
  const pair = await generateKeyPair('EdDSA', { extractable: true });
  privateKey = pair.privateKey;
  publicJwk = {
    ...(await exportJWK(pair.publicKey)),
    alg: 'EdDSA',
    kid: 'k1',
    use: 'sig',
  };
});

const servers: Server[] = [];

/** Serve `listener` on a free loopback port. */
async function serve(listener: RequestListener): Promise<string> {
  const server = createServer(listener);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** What the second server, which would answer every token as active, was asked. */
let received: string[];
let issuer: string;
let redirectStatus: number;

beforeEach(async () => {
  received = [];
  const second = await serve((request, response) => {
    received.push(`${request.method} ${request.url}`);
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify({ active: true, aud: RESOURCE }));
  });
  issuer = await serve((request, response) => {
    if (request.url === '/oauth/introspect') {
      response.writeHead(redirectStatus, { location: `${second}/elsewhere` });
      response.end();
      return;
    }
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify({ keys: [publicJwk] }));
  });
});

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map((server) => {
      server.closeAllConnections();
      return new Promise((resolve) => server.close(resolve));
    })
  );
});

function config(): ResourceGuardConfig {
  return {
    resource: RESOURCE,
    authorizationServer: issuer,
    validationMode: 'introspection',
    introspectionClient: CLIENT,
  };
}

function accessToken(): Promise<string> {
  return new SignJWT({ sub: 'user-1', client_id: 'client-1' })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k1', typ: 'at+jwt' })
    .setIssuedAt()
    .setIssuer(issuer)
    .setAudience(RESOURCE)
    .setExpirationTime('300s')
    .sign(privateKey);
}

describe.each([302, 307, 308])(
  'an introspection endpoint that answers %i to another server',
  (status) => {
    beforeEach(() => {
      redirectStatus = status;
    });

    it('is an IntrospectionError from the guard, and the other server gets no request', async () => {
      const guard = new ResourceGuard(config());
      const refusal = guard.authenticate(`Bearer ${await accessToken()}`);

      await expect(refusal).rejects.toBeInstanceOf(IntrospectionError);
      await expect(refusal).rejects.toThrow(`failed with status ${status}`);
      expect(received).toEqual([]);
    });

    it('is one from IntrospectionValidator too', async () => {
      const validator = new IntrospectionValidator({
        endpoint: `${issuer}/oauth/introspect`,
        audience: RESOURCE,
        client: CLIENT,
      });

      await expect(validator.validate('opaque-token')).rejects.toBeInstanceOf(
        IntrospectionError
      );
      expect(received).toEqual([]);
    });

    it('is a 503 without a challenge through the Fastify plugin', async () => {
      const app = Fastify();
      await app.register(resourceGuardPlugin, config());
      app.get('/data', { preHandler: app.requireBearer }, async () => ({
        ok: true,
      }));
      try {
        const answer = await app.inject({
          method: 'GET',
          url: '/data',
          headers: { authorization: `Bearer ${await accessToken()}` },
        });

        expect(answer.statusCode).toBe(503);
        expect(answer.headers['www-authenticate']).toBeUndefined();
        expect(received).toEqual([]);
      } finally {
        await app.close();
      }
    });
  }
);
