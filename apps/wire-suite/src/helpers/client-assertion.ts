import { randomUUID } from 'node:crypto';

import {
  type JwtMembers,
  nowInSeconds,
  type SigningKey,
  signJwt,
} from './signing-key';

/** The `client_assertion_type` of a JWT client assertion (RFC 7523 §2.2). */
export const CLIENT_ASSERTION_TYPE =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

/** The `typ` of a client assertion, which an agent type must write and any client may. */
const CLIENT_ASSERTION_TYP = 'client-authentication+jwt';

/** The client that signs, and the server it signs for. */
export interface AssertingClient {
  readonly clientId: string;
  readonly key: SigningKey;
  /** The issuer identifier, the one audience the server takes. */
  readonly issuer: string;
}

/**
 * The form members by which a client proves that it holds its key
 * (`private_key_jwt`, RFC 7523 §2.2): a new assertion that lives a minute. Each
 * request needs its own, also one that is sent again with a nonce.
 */
export async function clientAssertion(
  { clientId, key, issuer }: AssertingClient,
  { header, claims }: { header?: JwtMembers; claims?: JwtMembers } = {}
): Promise<Record<string, string>> {
  const now = nowInSeconds();
  return {
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await signJwt(
      key,
      { typ: CLIENT_ASSERTION_TYP, kid: key.jwk.kid, ...header },
      {
        iss: clientId,
        sub: clientId,
        aud: issuer,
        iat: now,
        exp: now + 60,
        jti: randomUUID(),
        ...claims,
      }
    ),
  };
}
