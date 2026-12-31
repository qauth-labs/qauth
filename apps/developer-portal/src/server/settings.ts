/**
 * The developer portal's sign-in settings (#710), read from the environment
 * on the server before the portal answers its first request.
 *
 * The portal signs developers in through its realm's `/oauth/authorize` as
 * the system client: a `private_key_jwt` client with the `web_redirect`
 * first-party profile (ADR-017 phase F0 and Decision 12). It keeps every
 * token on the server (ADR-019 Decision 3); its one secret is its client key,
 * the private half of the key the system client's row names. It holds no
 * signing key of the realm and no client secret.
 *
 * The rules of each value are the account console's
 * (`apps/account-console/src/server/settings.ts`).
 */

/** The issuer of the realm the system client is in, exactly as its discovery document names it. */
export const ISSUER_VARIABLE = 'PORTAL_ISSUER';

/** The portal's public origin, such as `https://portal.example.com`. */
export const PUBLIC_URL_VARIABLE = 'PORTAL_URL';

/** The file that holds the portal's client key: a private JWK, as JSON. */
export const CLIENT_KEY_FILE_VARIABLE = 'PORTAL_CLIENT_KEY_FILE';

/**
 * The system client's `client_id`: the same value as the auth server's and
 * the migration runner's `SYSTEM_CLIENT_ID`.
 */
export const CLIENT_ID_VARIABLE = 'PORTAL_CLIENT_ID';

/**
 * The public origin of the portal of the other realm of this portal's realm
 * pair (#715, ADR-019 Decision 11): a live realm's paired sandbox, or a
 * sandbox's live realm. Each realm of a pair has a portal of its own, signed
 * in as that realm's system client, since the two share no users; the flow
 * test console's Sandbox/Live switch links to it. Optional.
 */
export const TWIN_URL_VARIABLE = 'PORTAL_TWIN_URL';

/**
 * Whether the portal sends `Strict-Transport-Security`, `true` or `false`: the
 * auth server's own setting, which one `.env` gives to both (#1855).
 */
export const HSTS_ENABLED_VARIABLE = 'SECURITY_HSTS_ENABLED';

/** The `max-age` of that header, in seconds: the auth server's own setting too. */
export const HSTS_MAX_AGE_VARIABLE = 'SECURITY_HSTS_MAX_AGE';

/** The `max-age` when {@link HSTS_MAX_AGE_VARIABLE} is not set: one year, the auth server's default. */
export const DEFAULT_HSTS_MAX_AGE = 365 * 24 * 60 * 60;

/** The system client's `client_id` when {@link CLIENT_ID_VARIABLE} is not set: the auth server's default. */
export const DEFAULT_CLIENT_ID = 'system';

/** The hosts on which plain `http` is allowed: this machine's loopback names, as the node SDK allows. */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '[::1]',
]);

/** `raw` as an `https` URL, or `http` on a loopback host, with no user, password, query or fragment. */
function secureUrl(variable: string, raw: string | undefined): URL {
  const value = raw?.trim() ?? '';
  if (value === '') throw new Error(`${variable} is not set.`);
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${variable} is not a URL.`);
  }
  const secure =
    url.protocol === 'https:' ||
    (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
  if (!secure) {
    throw new Error(
      `${variable} must use https (plain http only on a loopback host).`
    );
  }
  if (
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== ''
  ) {
    throw new Error(
      `${variable} must have no user, password, query or fragment.`
    );
  }
  return url;
}

/**
 * The `max-age` the two HSTS settings ask for, in seconds, or `undefined` when
 * they turn the header off. The values are checked as the auth server checks
 * them (`libs/server/config/src/lib/schemas/auth.ts`), so that one `.env`
 * means the same to both: a blank `max-age` is 0, with which browsers forget
 * the rule.
 *
 * @throws Error naming the setting; the portal then stops before listening.
 */
export function parseHstsMaxAge(
  enabled: string | undefined,
  maxAge: string | undefined
): number | undefined {
  if (enabled !== undefined && enabled !== 'true' && enabled !== 'false') {
    throw new Error(`${HSTS_ENABLED_VARIABLE} must be true or false.`);
  }
  const seconds = maxAge === undefined ? DEFAULT_HSTS_MAX_AGE : Number(maxAge);
  if (!Number.isSafeInteger(seconds) || seconds < 0) {
    throw new Error(
      `${HSTS_MAX_AGE_VARIABLE} must be a whole number of seconds, 0 or more.`
    );
  }
  return enabled === 'false' ? undefined : seconds;
}

/**
 * Whether browsers may be told to keep to https on `publicUrl`'s host: it is
 * https, and no name of this machine. A browser keeps the rule for the host on
 * every port, so one for `localhost` would stop every other program there that
 * answers plain http.
 */
function keepsToHttps(publicUrl: URL): boolean {
  const host = publicUrl.hostname.replace(/\.$/, '');
  const loopback =
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '[::1]' ||
    /^127\.\d+\.\d+\.\d+$/.test(host);
  return publicUrl.protocol === 'https:' && !loopback;
}

/** A private JWK the portal signs its client assertions with: never a symmetric key, never a public one. */
export type ClientKey = Readonly<Record<string, unknown>> & {
  readonly kty: string;
  readonly d: string;
};

/** The algorithms a client assertion is signed with (the node SDK's `private_key_jwt`). */
export const CLIENT_KEY_ALGORITHMS: readonly string[] = [
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
  'PS256',
  'PS384',
  'PS512',
  'RS256',
  'RS384',
  'RS512',
];

/**
 * The portal's client key, from the text of {@link CLIENT_KEY_FILE_VARIABLE}'s
 * file: one private JWK of an asymmetric key (EC, OKP or RSA) that names the
 * algorithm the client assertion is signed with (`alg`, one of
 * {@link CLIENT_KEY_ALGORITHMS}). An error names the problem, never the key.
 *
 * @throws Error naming the problem; the portal then stops before listening.
 */
export function parseClientKey(text: string): ClientKey {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} names a file that is not JSON: it holds one private JWK.`
    );
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} names a file that holds no JWK.`
    );
  }
  const jwk = parsed as Record<string, unknown>;
  if (!['EC', 'OKP', 'RSA'].includes(String(jwk['kty']))) {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} names a key that is not an EC, OKP or RSA key: a client assertion proves a private key.`
    );
  }
  if (typeof jwk['d'] !== 'string' || jwk['d'] === '') {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} names a key with no private part.`
    );
  }
  // The client assertion is signed with the key's own `alg`: a key exported
  // without one (as Node and jose write it) must have it added.
  if (
    typeof jwk['alg'] !== 'string' ||
    !CLIENT_KEY_ALGORITHMS.includes(jwk['alg'])
  ) {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} names a key with no alg, or one a client assertion is not signed with: add "alg", one of ${CLIENT_KEY_ALGORITHMS.join(', ')}.`
    );
  }
  return jwk as ClientKey;
}

/** The portal's sign-in settings, checked. */
export interface PortalSettings {
  /** {@link ISSUER_VARIABLE}, exactly as given: discovery must name the same. */
  readonly issuer: string;
  /** {@link CLIENT_ID_VARIABLE}, or {@link DEFAULT_CLIENT_ID}. */
  readonly clientId: string;
  readonly clientKey: ClientKey;
  /** {@link PUBLIC_URL_VARIABLE}: an origin, with no path. */
  readonly publicOrigin: string;
  /** The origin of the portal of the other realm of the pair ({@link TWIN_URL_VARIABLE}), if set. */
  readonly twinOrigin?: string;
  /**
   * The `max-age` of the portal's `Strict-Transport-Security`, in seconds.
   * Absent when it sends none: the operator turned it off, or the public URL
   * is plain http or a name of this machine.
   */
  readonly hstsMaxAge?: number;
}

/** The raw values {@link readPortalSettings} checks, by variable. */
export interface RawPortalSettings {
  readonly issuer: string | undefined;
  readonly clientId: string | undefined;
  readonly clientKeyFile: string | undefined;
  readonly publicUrl: string | undefined;
  readonly twinUrl?: string | undefined;
  /** {@link HSTS_ENABLED_VARIABLE} and {@link HSTS_MAX_AGE_VARIABLE}, checked with or without sign-in. */
  readonly hstsEnabled: string | undefined;
  readonly hstsMaxAge: string | undefined;
}

/**
 * The raw settings of this process's environment, by the variables above.
 * Each name is spelled out, as the configuration registry's check of the
 * portal's variables reads them (`libs/server/config`).
 */
export function rawPortalSettings(): RawPortalSettings {
  return {
    issuer: process.env['PORTAL_ISSUER'],
    clientId: process.env['PORTAL_CLIENT_ID'],
    clientKeyFile: process.env['PORTAL_CLIENT_KEY_FILE'],
    publicUrl: process.env['PORTAL_URL'],
    twinUrl: process.env['PORTAL_TWIN_URL'],
    hstsEnabled: process.env['SECURITY_HSTS_ENABLED'],
    hstsMaxAge: process.env['SECURITY_HSTS_MAX_AGE'],
  };
}

/**
 * Check the settings the portal's sign-in needs, and read the client key from
 * its file with `readFile`.
 *
 * With none of them given (the issuer, the key file and the portal's URL),
 * sign-in is not set up: the answer is `undefined`, the portal signs nobody
 * in, and its sign-in page says so. Some of them without the others is a
 * mistake, and refused.
 *
 * @throws Error naming the first problem, never a value of a secret.
 */
export function readPortalSettings(
  raw: RawPortalSettings,
  readFile: (path: string) => string
): PortalSettings | undefined {
  const hstsMaxAge = parseHstsMaxAge(raw.hstsEnabled, raw.hstsMaxAge);
  const signIn = [raw.issuer, raw.clientKeyFile, raw.publicUrl];
  if (signIn.every((value) => (value?.trim() ?? '') === '')) return undefined;
  // Kept as written: the issuer is compared with the one discovery names.
  secureUrl(ISSUER_VARIABLE, raw.issuer);
  const publicUrl = secureUrl(PUBLIC_URL_VARIABLE, raw.publicUrl);
  if (publicUrl.pathname !== '/') {
    throw new Error(
      `${PUBLIC_URL_VARIABLE} is the portal's origin, with no path.`
    );
  }
  const clientId = raw.clientId?.trim() || DEFAULT_CLIENT_ID;
  const keyFile = raw.clientKeyFile?.trim() ?? '';
  if (keyFile === '') {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} is not set: the portal signs in as a private_key_jwt client, and needs the file of its private JWK.`
    );
  }
  // The other realm's portal (#715): an origin, as PORTAL_URL is.
  let twinOrigin: string | undefined;
  if ((raw.twinUrl?.trim() ?? '') !== '') {
    const twinUrl = secureUrl(TWIN_URL_VARIABLE, raw.twinUrl);
    if (twinUrl.pathname !== '/') {
      throw new Error(
        `${TWIN_URL_VARIABLE} is the other portal's origin, with no path.`
      );
    }
    twinOrigin = twinUrl.origin;
  }
  let text: string;
  try {
    text = readFile(keyFile);
  } catch {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} names a file the portal cannot read.`
    );
  }
  return {
    issuer: (raw.issuer as string).trim(),
    clientId,
    clientKey: parseClientKey(text),
    publicOrigin: publicUrl.origin,
    ...(twinOrigin === undefined ? {} : { twinOrigin }),
    ...(hstsMaxAge !== undefined && keepsToHttps(publicUrl)
      ? { hstsMaxAge }
      : {}),
  };
}

/**
 * The portal settings removed in 0.3.1 (#710), each with what replaces it.
 * The configuration registry lists them as removed too, which the auth server
 * refuses; the portal, which does not load the registry, refuses them itself,
 * so a deployment never runs believing a session lifetime it set still holds.
 */
export const REMOVED_PORTAL_SETTINGS: Readonly<Record<string, string>> =
  Object.freeze({
    PORTAL_SESSION_SECRET:
      'The portal keeps its sessions on its own server and its cookie holds a session id alone, so no secret signs it; it signs in as the system client with PORTAL_ISSUER, PORTAL_CLIENT_ID, PORTAL_CLIENT_KEY_FILE and PORTAL_URL.',
    PORTAL_SESSION_TTL:
      "A portal session lasts eight hours at most and no setting changes it, while the access token inside it is refreshed on the portal's server as it falls due.",
  });

/**
 * Refuse an environment that sets a removed portal setting. Blank is unset,
 * as docker-compose forwards one.
 *
 * @throws Error naming each removed setting that is set and what replaces it
 */
export function refuseRemovedPortalSettings(
  env: Readonly<Record<string, string | undefined>>
): void {
  const set = Object.keys(REMOVED_PORTAL_SETTINGS).filter(
    (name) => (env[name] ?? '').trim() !== ''
  );
  if (set.length === 0) return;
  throw new Error(
    set
      .map(
        (name) =>
          `${name} was removed in 0.3.1 and is set. ${REMOVED_PORTAL_SETTINGS[name]} Unset ${name}.`
      )
      .join(' ')
  );
}
