import {
  createHash,
  createPublicKey,
  type KeyObject,
  X509Certificate,
} from 'node:crypto';

import {
  backchannelLogoutUriProblem,
  type ClientJwkSet,
  clientJwkSetSchema,
} from '@qauth-labs/shared-validation';

import type { KeycloakClient } from './export-model';
import { resolvedUri } from './uris';
import { filled, holdsSecret, textsOf } from './values';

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

/** `set` as the key of a client, unless a text in it, such as a key's id, holds one of `secrets`. */
const keysOf = (
  attribute: string,
  set: ClientJwkSet,
  secrets: readonly string[]
): ClientKey =>
  textsOf(set).some((text) => holdsSecret(text, secrets))
    ? {
        attribute,
        problem:
          'A text in it, such as the id of a key, holds a secret of the export or a URL with a password. Change it in Keycloak and convert again.',
      }
    : { attribute, jwks: set };

/** The key as a JWK, with the id Keycloak gives it: the app may send that id with its JWT. */
function jwkOf(
  attribute: string,
  key: KeyObject,
  kid: string | undefined,
  secrets: readonly string[]
): ClientKey {
  const type = key.asymmetricKeyType ?? '';
  if (!KEY_TYPES.has(type)) {
    return {
      attribute,
      problem: 'QAuth takes no key of this type. The app needs a new key.',
    };
  }
  if (
    type === 'rsa' &&
    (key.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_RSA_BITS
  ) {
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
    ? keysOf(attribute, set.data, secrets)
    : {
        attribute,
        problem: 'QAuth cannot use this key. The app needs a new key.',
      };
}

/** What a PEM file wraps in its header and footer: Keycloak keeps it without them. */
const derOf = (value: string): Buffer =>
  Buffer.from(
    value.replace(/-----[A-Z ]+-----/g, '').replace(/\s/g, ''),
    'base64'
  );

function fromCertificate(
  value: string,
  kid: string | undefined,
  secrets: readonly string[]
): ClientKey {
  const attribute = 'jwt.credential.certificate';
  try {
    return jwkOf(
      attribute,
      new X509Certificate(derOf(value)).publicKey,
      kid,
      secrets
    );
  } catch {
    return { attribute, problem: 'This is no certificate that can be read.' };
  }
}

function fromPublicKey(
  value: string,
  kid: string | undefined,
  secrets: readonly string[]
): ClientKey {
  const attribute = 'jwt.credential.public.key';
  try {
    const key = createPublicKey({
      key: derOf(value),
      format: 'der',
      type: 'spki',
    });
    return jwkOf(attribute, key, kid, secrets);
  } catch {
    return { attribute, problem: 'This is no public key that can be read.' };
  }
}

function fromUrl(
  value: string,
  client: KeycloakClient,
  secrets: readonly string[]
): ClientKey {
  const attribute = 'jwks.url';
  const resolved = resolvedUri(value, client.rootUrl, secrets);
  if ('problem' in resolved) return { attribute, problem: resolved.problem };
  // The rule of a `jwks_uri` is the same: https, no user name, no fragment.
  const problem = backchannelLogoutUriProblem(resolved.uri);
  return problem === undefined
    ? { attribute, jwks_uri: resolved.uri }
    : { attribute, problem: `QAuth does not take this URL: it ${problem}.` };
}

function fromString(value: string, secrets: readonly string[]): ClientKey {
  const attribute = 'jwks.string';
  let set: unknown;
  try {
    set = JSON.parse(value);
  } catch {
    return { attribute, problem: 'This is no key set that can be read.' };
  }
  const parsed = clientJwkSetSchema.safeParse(set);
  const keys = parsed.success
    ? parsed.data.keys.filter((key) => key.use !== 'enc')
    : [];
  if (keys.length === 0) {
    return {
      attribute,
      problem:
        'QAuth takes a set of 1 to 20 public signing keys, and this is none. If it holds a private key, the app needs a new key.',
    };
  }
  return keysOf(attribute, { keys }, secrets);
}

/**
 * The key `client` signs its JWT with, or `undefined` when the export names
 * none. None that holds one of `secrets`, those of the export, is taken.
 */
export function clientKeyOf(
  client: KeycloakClient,
  secrets: readonly string[]
): ClientKey | undefined {
  const read = (name: string) => filled(client.attributes?.[name]);
  const url = read('jwks.url');
  const set = read('jwks.string');
  const certificate = read('jwt.credential.certificate');
  const publicKey = read('jwt.credential.public.key');
  const kid = read('jwt.credential.kid');

  // As Keycloak's own loader: a source that is switched on is the only one it
  // reads, and one that is off is not trusted, however good its key looks.
  for (const [attribute, value, from] of [
    ['jwks.url', url, (uri: string) => fromUrl(uri, client, secrets)],
    ['jwks.string', set, (keys: string) => fromString(keys, secrets)],
  ] as const) {
    if (read(`use.${attribute}`)?.toLowerCase() !== 'true') continue;
    return value === undefined
      ? {
          attribute,
          problem: 'Keycloak reads the app’s keys from here, and it is empty.',
        }
      : from(value);
  }
  if (certificate !== undefined)
    return fromCertificate(certificate, kid, secrets);
  if (publicKey !== undefined) return fromPublicKey(publicKey, kid, secrets);
  const unused =
    url !== undefined
      ? 'jwks.url'
      : set !== undefined
        ? 'jwks.string'
        : undefined;
  return unused === undefined
    ? undefined
    : {
        attribute: unused,
        problem: `Keycloak does not read it, since \`use.${unused}\` is off, so nothing says the app’s keys are there. If they are, switch it on in Keycloak and convert again.`,
      };
}
