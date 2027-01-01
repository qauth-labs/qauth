import {
  calculateJwkThumbprint,
  CompactSign,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
} from 'jose';

/**
 * A key of a client, and the one way the suite signs with it. A server must
 * refuse a JWT that says too little or something wrong, so the members are taken
 * as they are given, where a library's builder would add or check some.
 */

/** An ES256 key: what signs, its public JWK and its RFC 7638 thumbprint. */
export interface SigningKey {
  readonly privateKey: CryptoKey;
  readonly jwk: JWK;
  readonly thumbprint: string;
}

const keyOf = async (privateKey: CryptoKey, jwk: JWK): Promise<SigningKey> => ({
  privateKey,
  jwk,
  thumbprint: await calculateJwkThumbprint(jwk, 'sha256'),
});

/** A new ES256 key. */
export async function newSigningKey(): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  return keyOf(privateKey, await exportJWK(publicKey));
}

/** The ES256 key of a private JWK; its public half keeps the `kid`. */
export async function signingKeyOf(privateJwk: JWK): Promise<SigningKey> {
  const { kty, crv, x, y, kid } = privateJwk;
  return keyOf(
    (await importJWK(privateJwk, 'ES256')) as CryptoKey,
    { kty, crv, x, y, kid } as JWK
  );
}

/** Members of a JWT; one that is `undefined` is left out of it. */
export type JwtMembers = Readonly<Record<string, unknown>>;

/** A compact JWT signed with `key` under ES256. `header` may name another `alg`. */
export function signJwt(
  key: SigningKey,
  header: JwtMembers,
  claims: JwtMembers
): Promise<string> {
  // JSON leaves an undefined member out.
  const protectedHeader = JSON.parse(
    JSON.stringify({ alg: 'ES256', ...header })
  ) as { alg: string };
  return new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
    .setProtectedHeader(protectedHeader)
    .sign(key.privateKey);
}

/** The time now, as a JWT has it: whole seconds. */
export const nowInSeconds = (): number => Math.floor(Date.now() / 1000);
