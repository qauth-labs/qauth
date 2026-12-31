import { randomUUID } from 'node:crypto';

import {
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';

/**
 * TEST SUPPORT — `private_key_jwt` client authentication (RFC 7523 §2.2).
 *
 * Only a client that authenticates with `private_key_jwt` may hold the admin
 * API's audience (#522), so a suite whose client gets an admin token gives
 * that client a key with {@link clientAssertionKey}, lists its public half in
 * the client's `jwks`, and authenticates each token request with
 * {@link clientAssertionFields} instead of a secret.
 */

/** The `client_assertion_type` of a JWT client assertion (RFC 7523 §2.2). */
export const CLIENT_ASSERTION_TYPE =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

/**
 * RFC 10070 §4's explicit type of a client assertion: what an agent type's
 * must carry while the Authority Tree is on (#1673).
 */
export const CLIENT_AUTHENTICATION_TYP = 'client-authentication+jwt';

/** A client's signing key: the private key, and the public JWK its `jwks` lists. */
export interface ClientAssertionKey {
  readonly privateKey: CryptoKey;
  readonly jwk: JWK;
}

/** A fresh ES256 client key, its public JWK named `kid`. */
export async function clientAssertionKey(
  kid = 'client-key-1'
): Promise<ClientAssertionKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  return { privateKey, jwk: { ...(await exportJWK(publicKey)), kid } };
}

/** The `jwks` column of a client that signs its assertions with `key`. */
export function clientJwks(key: ClientAssertionKey): {
  keys: Record<string, unknown>[];
} {
  return { keys: [key.jwk as Record<string, unknown>] };
}

/** What a test sets in an assertion {@link signClientAssertion} signs, in place of the defaults. */
export interface ClientAssertionClaims {
  /** The `aud`: the issuer by default, the only audience the server accepts. */
  readonly audience?: string | string[];
  /** The `jti`: a fresh UUID by default. */
  readonly jti?: string;
  /** The lifetime, `exp - iat`, in seconds: 60 by default. */
  readonly lifetimeSeconds?: number;
  /** The header's `typ`: none by default. */
  readonly typ?: string;
  /** Leave `iat` out; `exp` is still {@link lifetimeSeconds} from now. */
  readonly withoutIssuedAt?: boolean;
  /** More claims, such as the `qauth_end_user_ip` of a first-party backend (#646). */
  readonly extra?: Readonly<Record<string, unknown>>;
}

/**
 * A client assertion of `clientId`, signed with `key`, for the realm whose
 * issuer is `issuer` (the only audience the server accepts), with a fresh
 * `jti` and a minute of life. `claims` sets another `aud`, `jti`, `typ` or
 * lifetime, leaves the `iat` out, or adds claims.
 */
export async function signClientAssertion(
  key: ClientAssertionKey,
  clientId: string,
  issuer: string,
  claims: ClientAssertionClaims = {}
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const jwt = new SignJWT({ ...claims.extra })
    .setProtectedHeader({
      alg: 'ES256',
      kid: key.jwk.kid ?? 'client-key-1',
      ...(claims.typ === undefined ? {} : { typ: claims.typ }),
    })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(claims.audience ?? issuer)
    .setJti(claims.jti ?? randomUUID())
    .setExpirationTime(now + (claims.lifetimeSeconds ?? 60));
  if (claims.withoutIssuedAt !== true) jwt.setIssuedAt(now);
  return jwt.sign(key.privateKey);
}

/**
 * The members of a request that authenticate `clientId` with an assertion of
 * `key`: at the token, revocation and introspection endpoints alike.
 */
export async function clientAssertionFields(
  key: ClientAssertionKey,
  clientId: string,
  issuer: string,
  claims: ClientAssertionClaims = {}
): Promise<{ client_assertion_type: string; client_assertion: string }> {
  return {
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await signClientAssertion(key, clientId, issuer, claims),
  };
}
