import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { readTokenResponse, tokenRequest } from '../../fixtures/authorization';
import {
  basicAuthorization,
  confidentialClient,
  SEEDED_CLIENT_SCOPE,
} from '../../fixtures/clients';
import { expectProblem } from '../../helpers/error-shape';
import { getJsonObject } from '../../helpers/http';
import { peekHeader } from '../../helpers/jwt';
import { call } from '../../helpers/operations';

const { baseUrl } = wireConfig();

/**
 * An SLH-DSA-SHA2-128f signature, base64url: 17088 bytes (FIPS 205 Table 2),
 * 22784 characters without padding.
 */
const SLH_DSA_SHA2_128F_SIGNATURE = /^[A-Za-z0-9_-]{22784}$/;

/**
 * The hash-based members of an answer that carries a hybrid token's
 * post-quantum signature (ADR-022, the 2026-12-05 amendment): both, for a
 * token whose header names `pqc_hbs_alg`; neither, for any other token.
 */
function expectHashBasedMembers(
  header: Record<string, unknown>,
  body: Record<string, unknown>
) {
  if (header['pqc_hbs_alg'] === undefined) {
    expect(body).not.toHaveProperty('pqc_hbs_signature');
    expect(body).not.toHaveProperty('pqc_hbs_alg');
    return;
  }
  expect(body['pqc_hbs_alg']).toBe(header['pqc_hbs_alg']);
  expect(body['pqc_hbs_signature']).toMatch(SLH_DSA_SHA2_128F_SIGNATURE);
}

/**
 * The digest the reference endpoint takes (ADR-022 §2): the SHA-256 of the
 * token's JWS Signing Input, the token up to its last `.`, base64url without
 * padding.
 */
function signingInputDigest(token: string): string {
  return createHash('sha256')
    .update(token.slice(0, token.lastIndexOf('.')), 'ascii')
    .digest('base64url');
}

/** An access token the seeded client gets for itself. */
async function clientToken(): Promise<string> {
  const tokens = await readTokenResponse(
    await tokenRequest({
      grant_type: 'client_credentials',
      scope: SEEDED_CLIENT_SCOPE,
    })
  );
  return tokens.access_token;
}

async function authorizationServerMetadata(): Promise<Record<string, unknown>> {
  const { body } = await getJsonObject(
    serverPath(baseUrl, '/.well-known/oauth-authorization-server')
  );
  return body;
}

describe('[GET /pqc/signature] ADR-022 §2 — the detached post-quantum signature of a hybrid token, by reference', () => {
  it('answers the signature of a hybrid token with no credentials, cacheable until it expires; else 404', async () => {
    const token = await clientToken();
    const hybrid = peekHeader(token)['pqc_alg'] !== undefined;
    const endpoint = (await authorizationServerMetadata())[
      'pqc_signature_endpoint'
    ];

    const response = await call('GET /pqc/signature', {
      query: { digest: signingInputDigest(token) },
    });

    if (!hybrid) {
      // A classical token has no post-quantum half, and discovery names no
      // endpoint while hybrid signing is off.
      expect(endpoint).toBeUndefined();
      await expectProblem(response, { status: 404, code: 'not_found' });
      return;
    }
    expect(endpoint).toBe(serverPath(baseUrl, '/pqc/signature'));
    const text = await response.text();
    expect(response.status, text).toBe(200);
    expect(response.headers.get('content-type') ?? '').toMatch(
      /^application\/json\b/i
    );
    const body = JSON.parse(text) as Record<string, unknown>;
    expect(body['pqc_alg']).toBe(peekHeader(token)['pqc_alg']);
    expect(body['pqc_signature']).toMatch(/^[A-Za-z0-9_-]+$/);

    const cacheControl = response.headers.get('cache-control') ?? '';
    expect(cacheControl).toMatch(/^public, max-age=\d+, immutable$/);
    const maxAge = Number(/max-age=(\d+)/.exec(cacheControl)?.[1]);
    const exp = JSON.parse(
      Buffer.from(token.split('.')[1] ?? '', 'base64url').toString()
    ) as {
      exp: number;
    };
    expect(maxAge).toBeLessThanOrEqual(
      exp.exp - Math.floor(Date.now() / 1000) + 1
    );
  });

  it('answers the SLH-DSA signature beside the ML-DSA one for a token whose set has that key; else neither hash-based member', async () => {
    const token = await clientToken();
    const header = peekHeader(token);

    const response = await call('GET /pqc/signature', {
      query: { digest: signingInputDigest(token) },
    });

    if (header['pqc_alg'] === undefined) {
      await expectProblem(response, { status: 404, code: 'not_found' });
      return;
    }
    const text = await response.text();
    expect(response.status, text).toBe(200);
    expectHashBasedMembers(header, JSON.parse(text) as Record<string, unknown>);
  });

  it('answers 404 for a digest no token of the realm has', async () => {
    const response = await call('GET /pqc/signature', {
      query: {
        digest: createHash('sha256').update('wire-suite').digest('base64url'),
      },
    });

    await expectProblem(response, { status: 404, code: 'not_found' });
  });

  it.each([
    ['no digest', {}],
    ['a digest of 42 characters', { digest: 'A'.repeat(42) }],
    ['a padded digest', { digest: `${'A'.repeat(43)}=` }],
  ])('answers 400 for %s', async (_name, query: Record<string, string>) => {
    const response = await call('GET /pqc/signature', { query });

    await expectProblem(response, { status: 400 });
  });
});

describe('[POST /oauth/introspect] ADR-022 §3 — the post-quantum signatures of a hybrid token in introspection', () => {
  it('answers the ML-DSA signature, and the SLH-DSA one for a token whose set has that key; else no post-quantum member', async () => {
    const token = await clientToken();
    const header = peekHeader(token);

    const response = await call('POST /oauth/introspect', {
      headers: { authorization: basicAuthorization(confidentialClient()) },
      form: { token },
    });
    const text = await response.text();
    expect(response.status, text).toBe(200);
    const body = JSON.parse(text) as Record<string, unknown>;
    expect(body['active']).toBe(true);

    if (header['pqc_alg'] === undefined) {
      expect(body).not.toHaveProperty('pqc_signature');
      expect(body).not.toHaveProperty('pqc_alg');
    } else {
      expect(body['pqc_alg']).toBe(header['pqc_alg']);
      expect(body['pqc_signature']).toMatch(/^[A-Za-z0-9_-]+$/);
    }
    expectHashBasedMembers(header, body);
  });
});

describe('[POST /oauth/token] ADR-022 §3 — the access token signature beside the token in the token response', () => {
  it('carries a hybrid access token signature as access_token_pqc_signature, the one the reference endpoint serves; else no member', async () => {
    const tokens = await readTokenResponse(
      await tokenRequest({
        grant_type: 'client_credentials',
        scope: SEEDED_CLIENT_SCOPE,
      })
    );
    const token = tokens.access_token;
    const signature = tokens['access_token_pqc_signature'];

    if (peekHeader(token)['pqc_alg'] === undefined) {
      // A classical token has no post-quantum half, and its response names
      // no signature member at all.
      expect(
        Object.keys(tokens).filter((name) => name.includes('pqc'))
      ).toEqual([]);
      return;
    }
    expect(signature).toMatch(/^[A-Za-z0-9_-]+$/);
    const response = await call('GET /pqc/signature', {
      query: { digest: signingInputDigest(token) },
    });
    const text = await response.text();
    expect(response.status, text).toBe(200);
    expect((JSON.parse(text) as Record<string, unknown>)['pqc_signature']).toBe(
      signature
    );
  });
});

describe('[GET /.well-known/oauth-authorization-server] [GET /.well-known/openid-configuration] ADR-018 §3 — the carrier version of hybrid tokens in the metadata', () => {
  it('lists the pqc_ver of a hybrid token in pqc_ver_values_supported, on both documents; else names none', async () => {
    const version = peekHeader(await clientToken())['pqc_ver'];
    const { body: openIdConfiguration } = await getJsonObject(
      serverPath(baseUrl, '/.well-known/openid-configuration')
    );

    for (const document of [
      await authorizationServerMetadata(),
      openIdConfiguration,
    ]) {
      if (version === undefined) {
        // Hybrid signing is off: no token carries a version, and discovery
        // names none.
        expect(document['pqc_ver_values_supported']).toBeUndefined();
      } else {
        // Every version the issuer signs is listed; a later carrier version
        // may sit beside this one.
        expect(document['pqc_ver_values_supported']).toEqual(
          expect.arrayContaining([version])
        );
      }
    }
  });
});
