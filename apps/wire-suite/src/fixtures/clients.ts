import { randomUUID } from 'node:crypto';

import { generateKeyPair, SignJWT } from 'jose';

import { type SeededClient, wireConfig } from '../config';

/**
 * The clients a test may use.
 *
 * The suite never creates a client through the server's own routes. The CI job
 * provisions them from `seed/clients.json` with the operator seed command
 * before the server starts, and hands the ids and the generated secrets to the
 * suite through the environment (`QAUTH_WIRE_CLIENT_ID`,
 * `QAUTH_WIRE_CLIENT_SECRET`).
 */

/**
 * The public client of `seed/clients.json`: a command-line tool the operator
 * listed for the developer API (`management_api_access`) and allowed to start
 * a sign-up (`hosted_flows`). It has no secret, so its id is no setting.
 */
export const CLI_CLIENT_ID = 'wire-cli';

/** The redirect URI the manifest registers for {@link CLI_CLIENT_ID}. Nothing listens on it. */
export const CLI_REDIRECT_URI = 'http://127.0.0.1:9/wire-suite/cli-callback';

/** The scope the seed manifest grants the confidential client. */
export const SEEDED_CLIENT_SCOPE = 'wire:read';

/** The confidential client: `client_secret_basic`, `client_credentials` among its grants. */
export function confidentialClient(): SeededClient {
  return wireConfig().confidentialClient;
}

/** An RFC 6749 §2.3.1 `Authorization: Basic` value for a client. */
export function basicAuthorization(client: SeededClient): string {
  const encode = (value: string) =>
    encodeURIComponent(value).replace(/%20/g, '+');
  const credentials = `${encode(client.id)}:${encode(client.secret)}`;
  return `Basic ${Buffer.from(credentials, 'utf8').toString('base64')}`;
}

/** The RFC 7523 §2.2 `client_assertion_type` of a JWT client assertion. */
export const CLIENT_ASSERTION_TYPE =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

/**
 * The members of an RFC 7523 §2.2 client assertion that names `client` and the
 * issuer `audience`, signed with a key made for it. The seeded client is
 * registered for a secret and lists no key, so the server must refuse it.
 */
export async function unregisteredClientAssertion(
  client: SeededClient,
  audience: string
): Promise<{ client_assertion_type: string; client_assertion: string }> {
  const { privateKey } = await generateKeyPair('ES256');
  const now = Math.floor(Date.now() / 1000);
  const assertion = await new SignJWT({})
    .setProtectedHeader({ alg: 'ES256', typ: 'client-authentication+jwt' })
    .setIssuer(client.id)
    .setSubject(client.id)
    .setAudience(audience)
    .setJti(randomUUID())
    .setIssuedAt(now)
    .setExpirationTime(now + 60)
    .sign(privateKey);
  return {
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: assertion,
  };
}
