import {
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
} from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';

import { clientAssertion } from './client-assertion';
import {
  newSigningKey,
  type SigningKey,
  signingKeyOf,
  signJwt,
} from './signing-key';
import { accessTokenHash, spawnAssertion } from './spawn-assertion';

const ISSUER = 'http://localhost:3001';

let key: SigningKey;
let otherKey: SigningKey;

beforeAll(async () => {
  [key, otherKey] = await Promise.all([newSigningKey(), newSigningKey()]);
});

const verified = async (jwt: string, signer: SigningKey, typ: string) =>
  (await jwtVerify(jwt, await importJWK(signer.jwk, 'ES256'), { typ })).payload;

describe('clientAssertion', () => {
  it('is a new JWT of the client for the issuer, typed and a minute long', async () => {
    const client = { clientId: 'lead', key, issuer: ISSUER };
    const read = async () =>
      verified(
        (await clientAssertion(client))['client_assertion'] ?? '',
        key,
        'client-authentication+jwt'
      );

    const [one, two] = [await read(), await read()];

    expect(one).toMatchObject({ iss: 'lead', sub: 'lead', aud: ISSUER });
    expect(Number(one.exp) - Number(one.iat)).toBe(60);
    expect(one.jti).not.toBe(two.jti);
  });

  it('leaves out a member that is undefined', async () => {
    const { client_assertion = '' } = await clientAssertion(
      { clientId: 'lead', key, issuer: ISSUER },
      { header: { typ: undefined } }
    );

    expect(decodeProtectedHeader(client_assertion)).not.toHaveProperty('typ');
  });
});

describe('spawnAssertion', () => {
  const spawn = () => ({
    parent: { clientId: 'lead', accessToken: 'token', key },
    child: { clientId: 'reviewer', thumbprint: otherKey.thumbprint },
    issuer: ISSUER,
    scope: 'read:notes',
  });

  it('names the child, its key and the token of the parent, whose key signs', async () => {
    const assertion = await spawnAssertion(spawn());

    expect(decodeProtectedHeader(assertion).jwk).toEqual(key.jwk);
    expect(await verified(assertion, key, 'spawn-assertion+jwt')).toMatchObject(
      {
        iss: 'lead',
        sub: 'reviewer',
        aud: ISSUER,
        // echo -n token | openssl dgst -sha256 -binary | basenc --base64url
        ath: 'PEaenWxYddN6Q_NT1PiOYfz4EsZu7jRXRlpAsNpBU-A',
        cnf: { jkt: otherKey.thumbprint },
        scope: 'read:notes',
      }
    );
    expect(accessTokenHash('token')).not.toContain('=');
  });

  it('can carry the key of the parent and the signature of another', async () => {
    const assertion = await spawnAssertion(spawn(), { signWith: otherKey });

    expect(decodeProtectedHeader(assertion).jwk).toEqual(key.jwk);
    await expect(
      verified(assertion, key, 'spawn-assertion+jwt')
    ).rejects.toThrow(/signature/);
  });
});

describe('signingKeyOf', () => {
  it('signs as the private JWK does, and keeps the private half out of the public one', async () => {
    const { privateKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    const privateJwk = { ...(await exportJWK(privateKey)), kid: 'lead-key' };

    const read = await signingKeyOf(privateJwk);

    expect(privateJwk).toHaveProperty('d');
    expect(read.jwk).not.toHaveProperty('d');
    expect(read.jwk).toMatchObject({ x: privateJwk.x, kid: 'lead-key' });
    await expect(
      verified(await signJwt(read, { typ: 'test' }, { sub: 'a' }), read, 'test')
    ).resolves.toEqual({ sub: 'a' });
  });
});
