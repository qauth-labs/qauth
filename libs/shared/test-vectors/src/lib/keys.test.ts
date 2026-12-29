import { generateKeyPairSync } from 'node:crypto';

import { assert, describe, expect, it } from 'vitest';

import {
  PUBLISHED_EXAMPLE_KEYS,
  scanVectorKeys,
  scanVectorTreeKeys,
} from './keys';
import { findRepositoryRoot } from './validate';

const b64url = (value: unknown) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

/** A compact JWS whose header and payload are `header` and `payload`; the signature is not read. */
const jws = (header: unknown, payload: unknown = {}) =>
  `${b64url(header)}.${b64url(payload)}.c2ln`;

const publicOkp = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
};
const throwawayKid = 'throwaway-test-ed25519-1';

const messages = (value: unknown) =>
  scanVectorKeys(value, 'demo.json').map((f) => f.message);
const paths = (value: unknown) =>
  scanVectorKeys(value, 'demo.json').map((f) => f.path);

describe('the committed vector files', () => {
  it('hold no key but throwaway test keys and published examples', () => {
    expect(scanVectorTreeKeys(findRepositoryRoot())).toEqual([]);
  });
});

describe('scanVectorKeys', () => {
  it('accepts a JWK marked as a throwaway test key, private members included', () => {
    expect(
      messages({ jwk: { ...publicOkp, kid: throwawayKid, d: 'AAAA' } })
    ).toEqual([]);
  });

  it('refuses a public JWK that is not marked', () => {
    expect(
      paths({ cases: [{ input: { jwks: { keys: [publicOkp] } } }] })
    ).toEqual(['cases[0].input.jwks.keys[0]']);
  });

  it('refuses a JWK whose kid only looks like a throwaway one', () => {
    expect(
      messages({ jwk: { ...publicOkp, kid: 'prod-throwaway-test-1' } })
    ).toHaveLength(1);
  });

  it('refuses a private key that is not marked, naming its private members', () => {
    expect(
      messages({ jwk: { ...publicOkp, kid: 'signing-2026', d: 'AAAA' } })
    ).toEqual([expect.stringContaining('private or symmetric members (d)')]);
  });

  it('finds a key inside the header of a compact JWS', () => {
    const proof = jws({ typ: 'dpop+jwt', alg: 'EdDSA', jwk: publicOkp });
    expect(paths({ input: { dpop: [proof] } })).toEqual([
      'input.dpop[0]<header>.jwk',
    ]);
  });

  it('finds a key inside the payload of a compact JWS', () => {
    const token = jws({ alg: 'EdDSA' }, { cnf: { jwk: publicOkp } });
    expect(paths({ token })).toEqual(['token<payload>.cnf.jwk']);
  });

  it('accepts a symmetric key without a kid whose k says it is a throwaway test key', () => {
    const k = Buffer.from('qauth throwaway test secret for demo').toString(
      'base64url'
    );
    expect(messages({ jwk: { kty: 'oct', k } })).toEqual([]);
  });

  it('refuses a symmetric key that does not say so', () => {
    const k = Buffer.from('0123456789abcdef0123456789abcdef').toString(
      'base64url'
    );
    expect(messages({ jwk: { kty: 'oct', k } })).toHaveLength(1);
  });

  it('accepts a published example key with its public members only', () => {
    const [example] = PUBLISHED_EXAMPLE_KEYS;
    assert.isDefined(example);
    expect(messages({ jwk: { ...example.jwk } })).toEqual([]);
    expect(messages({ jwk: { ...example.jwk, d: 'AAAA' } })).toHaveLength(1);
    expect(
      messages({ jwk: { ...example.jwk, kid: 'signing-2026' } })
    ).toHaveLength(1);
  });

  it('refuses a PEM block', () => {
    const pem =
      '-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----';
    expect(messages({ input: { key: pem } })).toEqual([
      expect.stringContaining('PEM block'),
    ]);
  });

  it('accepts a webhook secret that says it is a throwaway test secret, and the published example', () => {
    const secret = `whsec_${Buffer.from('qauth throwaway test #09').toString('base64')}`;
    expect(messages({ secret })).toEqual([]);
    expect(
      messages({ secret: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw' })
    ).toEqual([]);
  });

  it('refuses any other webhook secret', () => {
    const secret = `whsec_${Buffer.from('a real deployment secret').toString('base64')}`;
    expect(messages({ secret })).toEqual([
      expect.stringContaining('webhook secret'),
    ]);
  });

  it('refuses private members on a key object without a kty', () => {
    expect(
      paths({ key: { crv: 'Ed25519', x: publicOkp.x, d: 'AAAA' } })
    ).toEqual(['key']);
    expect(messages({ point: { x: 1, y: 2 } })).toEqual([]);
  });

  it('finds a key inside a JWS within longer text, such as a form body', () => {
    const assertion = jws({ alg: 'EdDSA', jwk: publicOkp });
    const body = `grant_type=client_credentials&client_assertion=${assertion}&scope=notes`;
    expect(paths({ body })).toEqual(['body<header>.jwk']);
  });

  it('finds a key inside JSON held in a string', () => {
    const text = JSON.stringify({ keys: [{ ...publicOkp, d: 'AAAA' }] });
    expect(paths({ jwks: text })).toEqual(['jwks<json>.keys[0]']);
  });

  it('refuses a private key in base64 DER without PEM armour, and lets a public one pass', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    const pkcs8 = privateKey
      .export({ format: 'der', type: 'pkcs8' })
      .toString('base64');
    const sec1 = privateKey
      .export({ format: 'der', type: 'sec1' })
      .toString('base64url');
    const spki = publicKey
      .export({ format: 'der', type: 'spki' })
      .toString('base64');
    expect(messages({ pkcs8, sec1 })).toEqual([
      expect.stringContaining('base64 DER'),
      expect.stringContaining('base64 DER'),
    ]);
    expect(messages({ spki })).toEqual([]);
  });

  it('ignores a dotted string that is not a JWS', () => {
    expect(messages({ host: 'as.example.com', version: '1.2.3' })).toEqual([]);
  });
});
