import { type CryptoKey, importJWK, type JWK, SignJWT } from 'jose';

import { formEncode } from './encoding.js';
import { ConfigurationError } from './errors.js';

/**
 * How the client authenticates at the token endpoint (#598): a secret in the
 * `Authorization` header or the body (rfc6749@rfc6749 §2.3.1), a
 * `private_key_jwt` assertion, or none for a public client, which PKCE alone
 * protects.
 */
export type ClientAuthentication =
  | {
      readonly method: 'client_secret_basic' | 'client_secret_post';
      readonly clientSecret: string;
    }
  | {
      readonly method: 'private_key_jwt';
      /** The client's private signing key, as a JWK or a WebCrypto key. */
      readonly privateKey: JWK | CryptoKey;
      /** Its JWS algorithm; taken from the JWK's `alg` when absent. */
      readonly algorithm?: string;
      /** Its key id; taken from the JWK's `kid` when absent. */
      readonly keyId?: string;
    }
  | { readonly method: 'none' };

/**
 * The algorithms a `private_key_jwt` assertion may be signed with: QAuth's
 * `token_endpoint_auth_signing_alg_values_supported`. Never `none` and never
 * an HMAC algorithm: a client assertion proves possession of a private key.
 */
export const CLIENT_ASSERTION_ALGORITHMS: readonly string[] = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
];

/** The `typ` of a client assertion. */
export const CLIENT_ASSERTION_TYP = 'client-authentication+jwt';

/** The `client_assertion_type` of a JWT assertion. */
export const CLIENT_ASSERTION_TYPE =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

/** A client assertion's life, in seconds (ADR-017 Decision 13). */
export const CLIENT_ASSERTION_LIFETIME_SECONDS = 60;

/** Adds the client's authentication to a token request. */
export interface ClientAuthenticator {
  /**
   * Add the credentials of `clientId` to `body` and `headers`, for the server
   * whose issuer is `issuer`. A `private_key_jwt` assertion also carries
   * `claims`; none of them may replace a claim the assertion sets itself.
   */
  apply(
    body: URLSearchParams,
    headers: Headers,
    issuer: string,
    claims?: Readonly<Record<string, string>>
  ): Promise<void>;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

/** Whether `key` is a WebCrypto key rather than a JWK. */
function isCryptoKey(key: JWK | CryptoKey): key is CryptoKey {
  return (
    isObject(key) && 'algorithm' in key && 'type' in key && 'usages' in key
  );
}

/** The signer of `private_key_jwt` assertions, its key checked once. */
function assertionAuthenticator(
  clientId: string,
  authentication: Extract<ClientAuthentication, { method: 'private_key_jwt' }>
): ClientAuthenticator {
  const { privateKey } = authentication;
  if (!isObject(privateKey)) {
    throw new ConfigurationError(
      'invalid_config',
      'private_key_jwt needs a privateKey'
    );
  }
  const jwk = isCryptoKey(privateKey) ? undefined : privateKey;
  const algorithm = authentication.algorithm ?? jwk?.alg;
  if (
    algorithm === undefined ||
    !CLIENT_ASSERTION_ALGORITHMS.includes(algorithm)
  ) {
    throw new ConfigurationError(
      'unsupported_alg',
      `private_key_jwt signs with one of ${CLIENT_ASSERTION_ALGORITHMS.join(', ')}; never none or an HMAC algorithm`
    );
  }
  if (jwk !== undefined && typeof jwk.d !== 'string') {
    throw new ConfigurationError(
      'invalid_config',
      'the private_key_jwt key has no private part'
    );
  }
  if (isCryptoKey(privateKey) && privateKey.type !== 'private') {
    throw new ConfigurationError(
      'invalid_config',
      'the private_key_jwt key is not a private key'
    );
  }
  const keyId = authentication.keyId ?? jwk?.kid;
  let signingKey: Promise<CryptoKey | Uint8Array> | undefined;
  const key = () => {
    signingKey ??=
      jwk === undefined
        ? Promise.resolve(privateKey as CryptoKey)
        : importJWK(jwk, algorithm);
    return signingKey;
  };

  return {
    async apply(body, _headers, issuer, claims = {}) {
      const now = Math.floor(Date.now() / 1000);
      // A fresh, unpredictable jti for each assertion: the server burns it,
      // so an assertion cannot be replayed within its minute.
      const assertion = await new SignJWT({
        ...claims,
        jti: crypto.randomUUID(),
      })
        .setProtectedHeader({
          alg: algorithm,
          typ: CLIENT_ASSERTION_TYP,
          ...(keyId === undefined ? {} : { kid: keyId }),
        })
        .setIssuer(clientId)
        .setSubject(clientId)
        // The issuer identifier as the single audience, never the token
        // endpoint (test-vectors/client/private-key-jwt.json).
        .setAudience(issuer)
        .setIssuedAt(now)
        .setExpirationTime(now + CLIENT_ASSERTION_LIFETIME_SECONDS)
        .sign(await key());
      body.set('client_id', clientId);
      body.set('client_assertion_type', CLIENT_ASSERTION_TYPE);
      body.set('client_assertion', assertion);
    },
  };
}

/** The authenticator of `authentication`; throws a {@link ConfigurationError} for one that cannot work. */
export function clientAuthenticator(
  clientId: string,
  authentication: ClientAuthentication
): ClientAuthenticator {
  if (!isObject(authentication)) {
    throw new ConfigurationError(
      'invalid_config',
      'clientAuthentication is required'
    );
  }
  switch (authentication.method) {
    case 'client_secret_basic':
    case 'client_secret_post': {
      const secret = authentication.clientSecret;
      if (typeof secret !== 'string' || secret === '') {
        throw new ConfigurationError(
          'invalid_config',
          `${authentication.method} needs a clientSecret`
        );
      }
      if (authentication.method === 'client_secret_basic') {
        // rfc6749@rfc6749 §2.3.1: each part form-encoded, then Basic.
        const credentials = `${formEncode(clientId)}:${formEncode(secret)}`;
        const header = `Basic ${btoa(credentials)}`;
        return {
          async apply(_body, headers) {
            headers.set('authorization', header);
          },
        };
      }
      return {
        async apply(body) {
          body.set('client_id', clientId);
          body.set('client_secret', secret);
        },
      };
    }
    case 'private_key_jwt':
      return assertionAuthenticator(clientId, authentication);
    case 'none':
      return {
        async apply(body) {
          body.set('client_id', clientId);
        },
      };
    default:
      throw new ConfigurationError(
        'invalid_config',
        'clientAuthentication.method is client_secret_basic, client_secret_post, private_key_jwt or none'
      );
  }
}
