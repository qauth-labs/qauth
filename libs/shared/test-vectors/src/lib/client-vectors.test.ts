import {
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  type webcrypto,
} from 'node:crypto';

import { assert, describe, expect, it } from 'vitest';

import { loadVectors } from './load';

/**
 * The client families (#597): checked against readers written here from each
 * file's description with `node:crypto` alone, which show the files can be
 * implemented as written. `@qauth-labs/node` runs all three through its
 * adapter: `client/redirect-response` and `client/private-key-jwt` since
 * #598, `client/token-exchange-request` since it exchanges tokens (#676).
 */

type Json = Record<string, unknown>;

describe('client/redirect-response vectors', () => {
  interface RedirectInput {
    issuer: string;
    iss_parameter_supported: boolean;
    pending: { state: string; nonce: string };
    response: Record<string, string>;
    id_token_claims?: Json;
  }

  const vectors = loadVectors<RedirectInput, Json>('client/redirect-response');

  function check({
    issuer,
    iss_parameter_supported,
    pending,
    response,
    id_token_claims,
  }: RedirectInput): Json {
    const refuse = (error: string) => ({ accepted: false, error });
    if (pending.state === '' || response['state'] !== pending.state)
      return refuse('state_mismatch');
    if (response['iss'] !== undefined) {
      if (response['iss'] !== issuer) return refuse('iss_mismatch');
    } else if (iss_parameter_supported) {
      return refuse('iss_missing');
    }
    if (response['error'] !== undefined) {
      return {
        accepted: false,
        error: 'authorization_error',
        oauth_error: response['error'],
      };
    }
    const code = response['code'];
    if (code === undefined || code === '') return refuse('code_missing');
    if (
      id_token_claims !== undefined &&
      (pending.nonce === '' || id_token_claims['nonce'] !== pending.nonce)
    ) {
      return refuse('nonce_mismatch');
    }
    return { accepted: true, code };
  }

  it.each(vectors.cases)('$id', ({ input, expected }) => {
    expect(check(input)).toEqual(expected);
  });
});

describe('client/private-key-jwt vectors', () => {
  interface AssertionInput {
    client_id: string;
    issuer: string;
    token_endpoint: string;
    now: number;
    jti: string;
    key: { alg: string; jwk?: webcrypto.JsonWebKey & { kid: string } };
  }

  const vectors = loadVectors<AssertionInput, Json>('client/private-key-jwt');

  /** The digest each signing algorithm uses with node:crypto's sign; EdDSA takes none. */
  const DIGESTS: Record<string, string | null> = {
    ES256: 'sha256',
    EdDSA: null,
    RS256: 'sha256',
  };

  const encode = (value: Json) =>
    Buffer.from(JSON.stringify(value)).toString('base64url');
  const decode = (segment: string) =>
    JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));

  /**
   * Build and sign the assertion with the case's key as the description says,
   * then read it back and verify it with the key's public half.
   */
  function assertion(input: AssertionInput): Json {
    const { alg, jwk } = input.key;
    if (alg === 'none' || /^HS(256|384|512)$/.test(alg))
      return { error: 'unsupported_alg' };
    const digest = DIGESTS[alg];
    if (digest === undefined || jwk === undefined)
      throw new Error(`no signing key for ${alg}`);
    const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
    const header = { alg, typ: 'client-authentication+jwt', kid: jwk.kid };
    const claims = {
      iss: input.client_id,
      sub: input.client_id,
      aud: input.issuer,
      iat: input.now,
      exp: input.now + 60,
      jti: input.jti,
    };
    const signingInput = `${encode(header)}.${encode(claims)}`;
    const dsaEncoding = alg === 'ES256' ? 'ieee-p1363' : undefined;
    const signature = sign(digest, Buffer.from(signingInput), {
      key: privateKey,
      dsaEncoding,
    });
    const [h, c, s] =
      `${signingInput}.${signature.toString('base64url')}`.split('.');
    assert.isDefined(h);
    assert.isDefined(c);
    assert.isDefined(s);
    const verifies = verify(
      DIGESTS[decode(h).alg] ?? null,
      Buffer.from(`${h}.${c}`),
      { key: createPublicKey(privateKey), dsaEncoding },
      Buffer.from(s, 'base64url')
    );
    return {
      header: decode(h),
      claims: decode(c),
      signature: verifies ? 'valid' : 'invalid',
    };
  }

  it.each(vectors.cases)('$id', ({ input, expected }) => {
    expect(assertion(input)).toEqual(expected);
  });
});

describe('client/token-exchange-request vectors', () => {
  interface ExchangeInput {
    subject_token: string;
    subject_token_type: string;
    actor_token?: string;
    actor_token_type?: string;
    requested_token_type?: string;
    resource?: string[];
    audience?: string[];
    scope?: string[];
  }

  const vectors = loadVectors<ExchangeInput, Json>(
    'client/token-exchange-request'
  );

  /** The form body as the description says, sent and then decoded. */
  function request(input: ExchangeInput): Json {
    if (
      input.actor_token !== undefined &&
      input.actor_token_type === undefined
    ) {
      return { error: 'missing_actor_token_type' };
    }
    if (
      input.actor_token === undefined &&
      input.actor_token_type !== undefined
    ) {
      return { error: 'actor_token_type_without_actor_token' };
    }
    const form = new URLSearchParams();
    form.append(
      'grant_type',
      'urn:ietf:params:oauth:grant-type:token-exchange'
    );
    form.append('subject_token', input.subject_token);
    form.append('subject_token_type', input.subject_token_type);
    if (
      input.actor_token !== undefined &&
      input.actor_token_type !== undefined
    ) {
      form.append('actor_token', input.actor_token);
      form.append('actor_token_type', input.actor_token_type);
    }
    if (input.requested_token_type !== undefined) {
      form.append('requested_token_type', input.requested_token_type);
    }
    for (const resource of input.resource ?? [])
      form.append('resource', resource);
    for (const audience of input.audience ?? [])
      form.append('audience', audience);
    if (input.scope !== undefined && input.scope.length > 0) {
      form.append('scope', input.scope.join(' '));
    }

    const body: Record<string, string[]> = {};
    for (const [name, value] of new URLSearchParams(form.toString())) {
      (body[name] ??= []).push(value);
    }
    return { body };
  }

  it.each(vectors.cases)('$id', ({ input, expected }) => {
    expect(request(input)).toEqual(expected);
  });
});
