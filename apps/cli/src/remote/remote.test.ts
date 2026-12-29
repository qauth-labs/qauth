import {
  constants,
  createHash,
  generateKeyPairSync,
  type KeyObject,
  verify,
} from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { assert, describe, expect, it } from 'vitest';

import { CliError } from '../errors';
import {
  ADMIN_URL,
  CLIENT_ID,
  fakeServer,
  ISSUER,
  json,
  serviceAccountKeyFile,
  testRuntime,
  verifiedJws,
} from '../testing/fake-server';
import { AdminClient } from './admin-client';
import { DpopKey } from './dpop';
import { readServiceAccountKey } from './key-file';
import { remoteOptionsOf } from './options';
import { ADMIN_AUDIENCE, clientAssertion } from './token';

/**
 * The remote mode's credentials and proofs (#532): the run's DPoP key and its
 * proofs (RFC 9449), the service account's client assertion (RFC 7523), the
 * workload token exchange (RFC 8693), and the key file.
 */

const NOW = Date.parse('2026-12-04T10:00:00Z');

function keyFileWith(content: string): string {
  const path = join(mkdtempSync(join(tmpdir(), 'qauth-cli-')), 'key.json');
  writeFileSync(path, content, { mode: 0o600 });
  return path;
}

describe('the DPoP proof', () => {
  it('is signed by the run key, for the method and URL without its query, with ath and a fresh jti', () => {
    const key = DpopKey.generate();
    const proof = key.proof(
      {
        method: 'POST',
        url: `${ADMIN_URL}/admin/v1-rc.0/realms?x=1#f`,
        accessToken: 'tok',
      },
      NOW
    );
    const { header, payload } = verifiedJws(proof, key.jwk as never, {
      dsaEncoding: 'ieee-p1363',
    });
    expect(header).toEqual({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.jwk });
    expect(header['jwk']).not.toHaveProperty('d');
    expect(payload).toMatchObject({
      htm: 'POST',
      htu: `${ADMIN_URL}/admin/v1-rc.0/realms`,
      iat: NOW / 1000,
      ath: createHash('sha256').update('tok').digest('base64url'),
    });
    expect(payload).not.toHaveProperty('nonce');
    const again = verifiedJws(
      key.proof({ method: 'POST', url: ADMIN_URL }, NOW),
      key.jwk as never,
      {
        dsaEncoding: 'ieee-p1363',
      }
    );
    expect(again.payload['jti']).not.toBe(payload['jti']);
    expect(again.payload).not.toHaveProperty('ath');
  });

  it('names its key by the RFC 7638 thumbprint', () => {
    const key = DpopKey.generate();
    const { crv, kty, x, y } = key.jwk;
    const expected = createHash('sha256')
      .update(`{"crv":"${crv}","kty":"${kty}","x":"${x}","y":"${y}"}`)
      .digest('base64url');
    expect(key.thumbprint()).toBe(expected);
  });
});

describe('the service account key file', () => {
  it('signs a client assertion the public key verifies: iss and sub the client, aud the issuer, a minute of life', async () => {
    const file = serviceAccountKeyFile('ci-2026');
    const key = await readServiceAccountKey(file.path, () => undefined);
    const { header, payload } = verifiedJws(
      clientAssertion(key, CLIENT_ID, ISSUER, NOW),
      file.publicJwk,
      { dsaEncoding: 'ieee-p1363' }
    );
    expect(header).toEqual({ kid: 'ci-2026', alg: 'ES256' });
    expect(payload).toMatchObject({
      iss: CLIENT_ID,
      sub: CLIENT_ID,
      aud: ISSUER,
      iat: NOW / 1000,
      exp: NOW / 1000 + 60,
    });
    expect(typeof payload['jti']).toBe('string');
  });

  it.each([
    ['ed25519', {}, 'EdDSA', null, undefined],
    ['rsa', { modulusLength: 2048 }, 'RS256', 'sha256', undefined],
    ['ec', { namedCurve: 'P-384' }, 'ES384', 'sha384', 'ieee-p1363'],
  ] as const)(
    'signs with a %s key, its algorithm from its type',
    async (type, options, alg, digest, encoding) => {
      const { privateKey, publicKey } = (
        generateKeyPairSync as (
          type: string,
          options: object
        ) => { privateKey: KeyObject; publicKey: KeyObject }
      )(type, options);
      const path = keyFileWith(
        JSON.stringify(privateKey.export({ format: 'jwk' }))
      );
      const key = await readServiceAccountKey(path, () => undefined);
      expect(key.alg).toBe(alg);
      const { header } = verifiedJws(
        clientAssertion(key, CLIENT_ID, ISSUER, NOW),
        publicKey.export({ format: 'jwk' }) as never,
        { digest, ...(encoding === undefined ? {} : { dsaEncoding: encoding }) }
      );
      expect(header).toEqual({ alg });
    }
  );

  it('signs RSA-PSS when the key names PS256, and takes a JWK Set of one key', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
    });
    const path = keyFileWith(
      JSON.stringify({
        keys: [{ ...privateKey.export({ format: 'jwk' }), alg: 'PS256' }],
      })
    );
    const key = await readServiceAccountKey(path, () => undefined);
    expect(key.alg).toBe('PS256');
    const [header, payload, signature] = clientAssertion(
      key,
      CLIENT_ID,
      ISSUER,
      NOW
    ).split('.');
    assert.isDefined(signature);
    expect(
      verify(
        'sha256',
        Buffer.from(`${header}.${payload}`),
        {
          key: publicKey,
          padding: constants.RSA_PKCS1_PSS_PADDING,
          saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
        },
        Buffer.from(signature, 'base64url')
      )
    ).toBe(true);
  });

  it.each([
    ['not JSON', 'd=very-secret-key-material', /is not JSON/],
    [
      'a public key',
      JSON.stringify(serviceAccountKeyFile().publicJwk),
      /is a public key/,
    ],
    ['two keys', JSON.stringify({ keys: [{}, {}] }), /JWK Set with 2 keys/],
    [
      'a symmetric key',
      JSON.stringify({ kty: 'oct', k: 'c2VjcmV0', d: 'x' }),
      /type the token endpoint does not verify/,
    ],
    [
      'an alg its type does not sign with',
      JSON.stringify({ kty: 'EC', crv: 'P-256', d: 'x', alg: 'RS256' }),
      /names alg "RS256"/,
    ],
    [
      'a broken key',
      JSON.stringify({
        kty: 'EC',
        crv: 'P-256',
        d: 'very-secret-key-material',
        x: 'a',
        y: 'b',
      }),
      /not a valid private key/,
    ],
  ])(
    'refuses a key file holding %s, quoting none of it',
    async (_name, content, message) => {
      const path = keyFileWith(content);
      const refused = readServiceAccountKey(path, () => undefined);
      await expect(refused).rejects.toBeInstanceOf(CliError);
      await expect(refused).rejects.toThrow(message);
      await expect(refused).rejects.not.toThrow(/very-secret-key-material/);
    }
  );

  it('warns when others than its owner can read the key file', async () => {
    const file = serviceAccountKeyFile();
    const loose = keyFileWith(readFileSync(file.path, 'utf8'));
    chmodSync(loose, 0o644);
    const warnings: string[] = [];
    await readServiceAccountKey(loose, (message) => warnings.push(message));
    expect(warnings).toEqual([expect.stringContaining('chmod 600')]);
    const strict: string[] = [];
    await readServiceAccountKey(file.path, (message) => strict.push(message));
    expect(strict).toEqual([]);
  });
});

describe('the admin token', () => {
  const realmPath =
    '/admin/v1-rc.0/realms/018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';

  it('is a client_credentials token of the service account, bound to the run key, and each call carries a proof', async () => {
    const file = serviceAccountKeyFile();
    const server = fakeServer({
      [`GET ${realmPath}`]: () => json(200, { id: 'realm' }),
    });
    const { runtime } = testRuntime(server.fetch, {
      QAUTH_KEY_FILE: file.path,
      QAUTH_CLIENT_ID: CLIENT_ID,
    });
    const client = new AdminClient(
      runtime,
      remoteOptionsOf({}, runtime.env),
      'qauth:admin:read'
    );
    await client.json({ method: 'GET', path: realmPath }, 'reading');
    await client.json({ method: 'GET', path: realmPath }, 'reading');

    const [discovery, token, first, second] = server.received;
    assert.isDefined(discovery);
    assert.isDefined(token);
    assert.isDefined(first);
    assert.isDefined(second);
    expect(discovery.url).toBe(`${ISSUER}/.well-known/openid-configuration`);
    expect(token.url).toBe(`${ISSUER}/oauth/token`);
    const form = new URLSearchParams(token.body);
    expect(Object.fromEntries(form)).toMatchObject({
      grant_type: 'client_credentials',
      client_id: CLIENT_ID,
      client_assertion_type:
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      scope: 'qauth:admin:read',
      resource: ADMIN_AUDIENCE,
    });
    verifiedJws(form.get('client_assertion') ?? '', file.publicJwk, {
      dsaEncoding: 'ieee-p1363',
    });

    // The token request's proof and each call's are made with one key.
    const proofOf = (request: (typeof server.received)[number]) => {
      const proof = request.headers['dpop'] ?? '';
      const jwk = JSON.parse(
        Buffer.from(proof.split('.')[0] ?? '', 'base64url').toString()
      ).jwk;
      return { jwk, ...verifiedJws(proof, jwk, { dsaEncoding: 'ieee-p1363' }) };
    };
    const tokenProof = proofOf(token);
    expect(tokenProof.payload).toMatchObject({
      htm: 'POST',
      htu: `${ISSUER}/oauth/token`,
    });
    expect(tokenProof.payload).not.toHaveProperty('ath');
    for (const call of [first, second]) {
      expect(call.headers['authorization']).toBe('DPoP admin-token');
      const callProof = proofOf(call);
      expect(callProof.jwk).toEqual(tokenProof.jwk);
      expect(callProof.payload).toMatchObject({
        htm: 'GET',
        htu: `${ADMIN_URL}${realmPath}`,
        ath: createHash('sha256').update('admin-token').digest('base64url'),
      });
    }
    expect(proofOf(first).payload['jti']).not.toBe(
      proofOf(second).payload['jti']
    );
    // One token for both calls.
    expect(server.received).toHaveLength(4);
  });

  it('exchanges a workload token once, and asks no second time when the token expires', async () => {
    let clockStep = 0;
    const server = fakeServer({
      [`GET ${realmPath}`]: () => json(200, {}),
      [`POST ${ISSUER}/oauth/token`]: () =>
        json(200, {
          access_token: 'exchanged',
          token_type: 'DPoP',
          expires_in: 300,
        }),
    });
    const io = testRuntime(server.fetch, {
      QAUTH_WORKLOAD_TOKEN: ' eyJ.workload.token \n',
    });
    const runtime = { ...io.runtime, now: () => NOW + clockStep };
    const client = new AdminClient(
      runtime,
      remoteOptionsOf({}, runtime.env),
      'qauth:admin:read'
    );
    await client.json({ method: 'GET', path: realmPath }, 'reading');
    const form = Object.fromEntries(
      new URLSearchParams(server.received[1]?.body)
    );
    expect(form).toEqual({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: 'eyJ.workload.token',
      subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
      resource: ADMIN_AUDIENCE,
      scope: 'qauth:admin:read',
    });
    const [, retry] = server.received;
    assert.isDefined(retry);
    expect(retry.headers).not.toHaveProperty('authorization');

    clockStep = 301_000;
    await expect(
      client.json({ method: 'GET', path: realmPath }, 'reading')
    ).rejects.toThrow(/workload token is exchanged once/);
    expect(
      server.received.filter((request) => request.url.endsWith('/oauth/token'))
    ).toHaveLength(1);
  });

  it('renews a service account token before it expires', async () => {
    let clockStep = 0;
    const file = serviceAccountKeyFile();
    const server = fakeServer({ [`GET ${realmPath}`]: () => json(200, {}) });
    const io = testRuntime(server.fetch, {
      QAUTH_KEY_FILE: file.path,
      QAUTH_CLIENT_ID: CLIENT_ID,
    });
    const runtime = { ...io.runtime, now: () => NOW + clockStep };
    const client = new AdminClient(
      runtime,
      remoteOptionsOf({}, runtime.env),
      'qauth:admin:read'
    );
    await client.json({ method: 'GET', path: realmPath }, 'reading');
    clockStep = 880_000;
    await client.json({ method: 'GET', path: realmPath }, 'reading');
    expect(
      server.received.filter((request) => request.url.endsWith('/oauth/token'))
    ).toHaveLength(2);
  });

  it('sends the proof again with the nonce the server asks for', async () => {
    const file = serviceAccountKeyFile();
    let calls = 0;
    const server = fakeServer({
      [`GET ${realmPath}`]: () => {
        calls += 1;
        return calls === 1
          ? new Response('{}', {
              status: 401,
              headers: {
                'www-authenticate':
                  'DPoP error="use_dpop_nonce", error_description="nonce"',
                'dpop-nonce': 'n-1',
              },
            })
          : json(200, {});
      },
    });
    const { runtime } = testRuntime(server.fetch, {
      QAUTH_KEY_FILE: file.path,
      QAUTH_CLIENT_ID: CLIENT_ID,
    });
    const client = new AdminClient(
      runtime,
      remoteOptionsOf({}, runtime.env),
      'qauth:admin:read'
    );
    await client.json({ method: 'GET', path: realmPath }, 'reading');
    const retried = server.received.at(-1);
    const payload = JSON.parse(
      Buffer.from(
        (retried?.headers['dpop'] ?? '').split('.')[1] ?? '',
        'base64url'
      ).toString()
    );
    expect(payload.nonce).toBe('n-1');
  });

  it('makes the token request again, with a new client assertion, when the token endpoint asks for a nonce', async () => {
    const file = serviceAccountKeyFile();
    let calls = 0;
    const server = fakeServer({
      [`POST ${ISSUER}/oauth/token`]: () => {
        calls += 1;
        return calls === 1
          ? json(400, { error: 'use_dpop_nonce' }, { 'dpop-nonce': 'n-token' })
          : json(200, {
              access_token: 'admin-token',
              token_type: 'DPoP',
              expires_in: 900,
            });
      },
      [`GET ${realmPath}`]: () => json(200, {}),
    });
    const { runtime } = testRuntime(server.fetch, {
      QAUTH_KEY_FILE: file.path,
      QAUTH_CLIENT_ID: CLIENT_ID,
    });
    const client = new AdminClient(
      runtime,
      remoteOptionsOf({}, runtime.env),
      'qauth:admin:read'
    );
    await client.json({ method: 'GET', path: realmPath }, 'reading');

    const tokenRequests = server.received.filter(
      (request) => request.url === `${ISSUER}/oauth/token`
    );
    const [first, second] = tokenRequests;
    assert.isDefined(first);
    assert.isDefined(second);
    expect(tokenRequests).toHaveLength(2);
    const jtiOf = (request: (typeof tokenRequests)[number]) =>
      verifiedJws(
        new URLSearchParams(request.body).get('client_assertion') ?? '',
        file.publicJwk,
        {
          dsaEncoding: 'ieee-p1363',
        }
      ).payload['jti'];
    expect(jtiOf(second)).not.toBe(jtiOf(first));
    const retriedProof = JSON.parse(
      Buffer.from(
        (second.headers['dpop'] ?? '').split('.')[1] ?? '',
        'base64url'
      ).toString()
    );
    expect(retriedProof.nonce).toBe('n-token');
  });

  it.each([
    [
      'names another issuer',
      {
        issuer: 'https://evil.example.test',
        token_endpoint: `${ISSUER}/oauth/token`,
      },
      /names another issuer/,
    ],
    [
      'names a plain http token endpoint',
      {
        issuer: ISSUER,
        token_endpoint: 'http://auth.example.test/oauth/token',
      },
      /no https token endpoint/,
    ],
  ])(
    'refuses a discovery document that %s',
    async (_name, document, message) => {
      const file = serviceAccountKeyFile();
      const server = fakeServer({
        [`GET ${ISSUER}/.well-known/openid-configuration`]: () =>
          json(200, document),
      });
      const { runtime } = testRuntime(server.fetch, {
        QAUTH_KEY_FILE: file.path,
        QAUTH_CLIENT_ID: CLIENT_ID,
      });
      const client = new AdminClient(
        runtime,
        remoteOptionsOf({}, runtime.env),
        'qauth:admin:read'
      );
      await expect(
        client.json({ method: 'GET', path: realmPath }, 'reading')
      ).rejects.toThrow(message);
      expect(server.received.map((request) => request.url)).toEqual([
        `${ISSUER}/.well-known/openid-configuration`,
      ]);
    }
  );

  it('refuses a bearer token and reports the token endpoint’s error, escaped', async () => {
    const file = serviceAccountKeyFile();
    for (const [answer, message] of [
      [
        json(200, { access_token: 'x', token_type: 'Bearer' }),
        /not bound to the DPoP key/,
      ],
      [
        json(400, {
          error: 'invalid_client',
          error_description: 'disabled\n\u001b[31m',
        }),
        /refused the service account's token request \(invalid_client\): disabled\\u\{000A\}\\u\{001B\}\[31m/,
      ],
    ] as const) {
      const server = fakeServer({
        [`POST ${ISSUER}/oauth/token`]: () => answer.clone(),
      });
      const { runtime } = testRuntime(server.fetch, {
        QAUTH_KEY_FILE: file.path,
        QAUTH_CLIENT_ID: CLIENT_ID,
      });
      const client = new AdminClient(
        runtime,
        remoteOptionsOf({}, runtime.env),
        'qauth:admin:read'
      );
      await expect(
        client.json({ method: 'GET', path: realmPath }, 'reading')
      ).rejects.toThrow(message);
    }
  });
});
