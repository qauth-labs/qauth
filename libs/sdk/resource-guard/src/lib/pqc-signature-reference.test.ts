import { describe, expect, it } from 'vitest';

import type { FetchLike } from '../types';
import { PqcSignatureReference } from './pqc-signature-reference';

/**
 * Which `pqc_signature_endpoint` of the issuer's metadata the guard calls
 * (#1857). `pqc.test.ts` checks the rest of the reference endpoint through the
 * guard.
 */

const HTTPS_ISSUER = 'https://auth.example.com';
const HTTP_ISSUER = 'http://auth.internal:3000';

/** A reference to `issuer`, whose metadata names `endpoint` and which keeps no signature. */
function referenceTo(
  issuer: string,
  endpoint: string,
  allowPlainHttp: boolean
) {
  const metadataUrl = `${issuer}/.well-known/oauth-authorization-server`;
  const asked: string[] = [];
  const fetch: FetchLike = async (input) => {
    const url = new URL(String(input));
    const isMetadata = url.href === metadataUrl;
    if (!isMetadata) asked.push(`${url.origin}${url.pathname}`);
    const body = isMetadata ? { issuer, pqc_signature_endpoint: endpoint } : {};
    return {
      ok: isMetadata,
      status: isMetadata ? 200 : 404,
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
  const reference = new PqcSignatureReference({
    issuer,
    metadataMaxAgeMs: 300_000,
    metadataRetryMs: 60_000,
    allowPlainHttp,
    fetch,
  });
  return { reference, asked };
}

describe("PqcSignatureReference — the endpoint the issuer's metadata names", () => {
  it.each([
    ['https', HTTPS_ISSUER, 'https://signatures.example.com/s', false],
    ['https, of an http issuer', HTTP_ISSUER, 'https://s.example.com/s', false],
    ['http on loopback', HTTP_ISSUER, 'http://localhost:4000/s', false],
    ['http with allowPlainHttp', HTTP_ISSUER, 'http://s.internal/s', true],
  ])('is called: %s', async (_case, issuer, endpoint, allowPlainHttp) => {
    const { reference, asked } = referenceTo(issuer, endpoint, allowPlainHttp);

    await expect(reference.fetch('digest')).resolves.toMatchObject({
      lasting: true,
    });
    expect(asked).toEqual([endpoint]);
  });

  it.each([
    ['http on another host', HTTP_ISSUER, 'http://s.internal/s', false],
    ['http of an https issuer', HTTPS_ISSUER, 'http://s.internal/s', true],
    [
      'http on loopback of an https issuer',
      HTTPS_ISSUER,
      'http://localhost:4000/s',
      false,
    ],
    ['neither http nor https', HTTP_ISSUER, 'ftp://s.internal/s', true],
  ])(
    'is not called, but <issuer>/pqc/signature: %s',
    async (_case, issuer, endpoint, allowPlainHttp) => {
      const { reference, asked } = referenceTo(
        issuer,
        endpoint,
        allowPlainHttp
      );

      await expect(reference.fetch('digest')).resolves.toMatchObject({
        lasting: false,
      });
      expect(asked).toEqual([`${issuer}/pqc/signature`]);
    }
  );

  it('keeps the 404 of an http issuer that names <issuer>/pqc/signature itself', async () => {
    const { reference, asked } = referenceTo(
      HTTP_ISSUER,
      `${HTTP_ISSUER}/pqc/signature`,
      false
    );

    await expect(reference.fetch('digest')).resolves.toEqual({
      transport: undefined,
      lasting: true,
    });
    expect(asked).toEqual([`${HTTP_ISSUER}/pqc/signature`]);
  });
});
