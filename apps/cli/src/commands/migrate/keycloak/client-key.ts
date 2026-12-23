import { createHash, createPublicKey, type KeyObject, X509Certificate } from 'node:crypto';

import {
  backchannelLogoutUriProblem,
  type ClientJwkSet,
  clientJwkSetSchema,
} from '@qauth-labs/shared-validation';

import type { KeycloakClient } from './export-model';
import { resolvedUri } from './uris';
import { filled } from './values';

/**
 * The public key of a client that signs in with a signed JWT (`client-jwt`,
 * #1337): the key Keycloak would check the JWT with, in the form of the realm
 * file. Keycloak reads one of four attributes (`ClientPublicKeyLoader`): the
 * URL of a key set, a key set, a certificate or a public key.
 */

/** The key of a client, and the attribute it came from; or why there is none QAuth can use. */
export type ClientKey =
  | { readonly attribute: string; readonly jwks_uri: string }
  | { readonly attribute: string; readonly jwks: ClientJwkSet }
  | { readonly attribute: string; readonly problem: string };

/** The key algorithms QAuth takes a signed JWT with, by the names Node gives them. */
const KEY_TYPES: ReadonlySet<string> = new Set(['rsa', 'ec', 'ed25519']);

/** `jose`, which checks the JWT, refuses a shorter RSA key. */
const MIN_RSA_BITS = 2048;

/** The key as a JWK, with the id Keycloak gives it: the app may send that id with its JWT. */
function jwkOf(attribute: string, key: KeyObject, kid: string | undefined): ClientKey {
  const type = key.asymmetricKeyType ?? '';
  if (!KEY_TYPES.has(type)) {
    return { attribute, problem: 'QAuth takes no key of this type. The app needs a new key.' };
  }
  if (type === 'rsa' && (key.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_RSA_BITS) {
    return {
      attribute,
      problem: `QAuth takes no RSA key shorter than ${MIN_RSA_BITS} bits. The app needs a new key.`,
    };
  }
  const der = key.export({ type: 'spki', format: 'der' });
  const set = clientJwkSetSchema.safeParse({
    keys: [
      {
        ...key.export({ format: 'jwk' }),
        kid: kid ?? createHash('sha256').update(der).digest('base64url'),
        use: 'sig',
      },
    ],
  });
  return set.success
    ? { attribute, jwks: set.data }
    : { attribute, problem: 'QAuth cannot use this key. The app needs a new key.' };
}

/** What a PEM file wraps in its header and footer: Keycloak keeps it without them. */
const derOf = (value: string): Buffer =>
  Buffer.from(value.replace(/-----[A-Z ]+-----/g, '').replace(/\s/g, ''), 'base64');

function fromCertificate(value: string, kid: string | undefined): ClientKey {
  const attribute = 'jwt.credential.certificate';
  try {
    return jwkOf(attribute, new X509Certificate(derOf(value)).publicKey, kid);
  } catch {
    return { attribute, problem: 'This is no certificate that can be read.' };
  }
}

function fromPublicKey(value: string, kid: string | undefined): ClientKey {
  const attribute = 'jwt.credential.public.key';
  try {
    const key = createPublicKey({ key: derOf(value), format: 'der', type: 'spki' });
    return jwkOf(attribute, key, kid);
  } catch {
    return { attribute, problem: 'This is no public key that can be read.' };
  }
}

function fromUrl(value: string, client: KeycloakClient): ClientKey {
  const attribute = 'jwks.url';
  const resolved = resolvedUri(value, client.rootUrl);
  if ('problem' in resolved) return { attribute, problem: resolved.problem };
  // The rule of a `jwks_uri` is the same: https, no user name, no fragment.
  const problem = backchannelLogoutUriProblem(resolved.uri);
  return problem === undefined
    ? { attribute, jwks_uri: resolved.uri }
    : { attribute, problem: `QAuth does not take this URL: it ${problem}.` };
}

function fromString(value: string): ClientKey {
  const attribute = 'jwks.string';
  let set: unknown;
  try {
    set = JSON.parse(value);
  } catch {
    return { attribute, problem: 'This is no key set that can be read.' };
  }
  const parsed = clientJwkSetSchema.safeParse(set);
  const keys = parsed.success ? parsed.data.keys.filter((key) => key.use !== 'enc') : [];
  if (keys.length === 0) {
    return {
      attribute,
      problem:
        'QAuth takes a set of 1 to 20 public signing keys, and this is none. If it holds a private key, the app needs a new key.',
    };
  }
  return { attribute, jwks: { keys } };
}

/** The key `client` signs its JWT with, or `undefined` when the export names none. */
export function clientKeyOf(client: KeycloakClient): ClientKey | undefined {
  const read = (name: string) => filled(client.attributes?.[name]);
  const url = read('jwks.url');
  const set = read('jwks.string');
  const certificate = read('jwt.credential.certificate');
  const publicKey = read('jwt.credential.public.key');
  const kid = read('jwt.credential.kid');

  // The order of Keycloak's own loader.
  if (read('use.jwks.url') === 'true' && url !== undefined) return fromUrl(url, client);
  if (read('use.jwks.string') === 'true' && set !== undefined) return fromString(set);
  if (certificate !== undefined) return fromCertificate(certificate, kid);
  if (publicKey !== undefined) return fromPublicKey(publicKey, kid);
  // A key Keycloak has and does not use is still the best one the export names.
  if (url !== undefined) return fromUrl(url, client);
  return set === undefined ? undefined : fromString(set);
}
