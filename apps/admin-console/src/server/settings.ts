import { isIP } from 'node:net';

/**
 * The admin console's settings, read from the environment by
 * `node-entry.ts` before the server listens. The console signs admins in to
 * one realm, its own (ADR-019 Decision 3: a client of the operator realm), as
 * a `private_key_jwt` client: the admin API's audience is issued to no other
 * kind (#522). It holds two secrets, both its own: its session secret and its
 * client key, the private half of the key its client registration names. It
 * holds no signing key of a realm, no client secret and no key of the admin
 * API's (ADR-019 Decision 5, ADR-020 §1); `src/environment.test.ts` keeps it
 * so.
 */

/** The console's own session secret. */
export const SESSION_SECRET_VARIABLE = 'ADMIN_CONSOLE_SESSION_SECRET';

/** The proxies in front of the console whose `X-Forwarded-*` headers srvx believes. */
export const TRUST_PROXY_VARIABLE = 'ADMIN_CONSOLE_TRUST_PROXY';

/** The issuer of the realm the console signs admins in to, exactly as its discovery document names it. */
export const ISSUER_VARIABLE = 'ADMIN_CONSOLE_ISSUER';

/** The console's `client_id` in that realm. */
export const CLIENT_ID_VARIABLE = 'ADMIN_CONSOLE_CLIENT_ID';

/** The file that holds the console's client key: a private JWK, as JSON. */
export const CLIENT_KEY_FILE_VARIABLE = 'ADMIN_CONSOLE_CLIENT_KEY_FILE';

/** The id of the realm the console signs admins in to: the admin API's paths name it. */
export const REALM_ID_VARIABLE = 'ADMIN_CONSOLE_REALM_ID';

/** The console's public origin, such as `https://admin.example.com`. */
export const PUBLIC_URL_VARIABLE = 'ADMIN_CONSOLE_URL';

/** The admin API's base URL, the server's `ADMIN_API_BASE_URL`. */
export const ADMIN_API_URL_VARIABLE = 'ADMIN_CONSOLE_ADMIN_API_URL';

/**
 * Whether the console sends `Strict-Transport-Security`, `true` or `false`: the
 * auth server's own setting, which one `.env` gives to both (#1855).
 */
export const HSTS_ENABLED_VARIABLE = 'SECURITY_HSTS_ENABLED';

/** The `max-age` of that header, in seconds: the auth server's own setting too. */
export const HSTS_MAX_AGE_VARIABLE = 'SECURITY_HSTS_MAX_AGE';

/** The `max-age` when {@link HSTS_MAX_AGE_VARIABLE} is not set: one year, the auth server's default. */
export const DEFAULT_HSTS_MAX_AGE = 365 * 24 * 60 * 60;

/** The shortest session secret accepted: 32 characters, such as `openssl rand -base64 48` gives 64. */
export const MIN_SESSION_SECRET_LENGTH = 32;

/** The console's `client_id` when {@link CLIENT_ID_VARIABLE} is not set. */
export const DEFAULT_CLIENT_ID = 'admin-console';

/**
 * Check `ADMIN_CONSOLE_SESSION_SECRET`: set, and 32 characters or more.
 *
 * The console keys the check value of its forms with it (`server/csrf.ts`):
 * a form posted to the console carries a value only its own pages hold. The
 * session cookie itself carries an opaque id, and the tokens stay on the
 * server (ADR-019 Decision 3). An error names the problem, never the value.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before listening.
 */
export function checkSessionSecret(raw: string | undefined): void {
  if (raw === undefined || raw.trim() === '') {
    throw new Error(
      `${SESSION_SECRET_VARIABLE} is not set: the console needs its own session secret, 32 characters or more (e.g. openssl rand -base64 48).`
    );
  }
  if (raw.length < MIN_SESSION_SECRET_LENGTH) {
    throw new Error(
      `${SESSION_SECRET_VARIABLE} is too short: it must be ${MIN_SESSION_SECRET_LENGTH} characters or more (e.g. openssl rand -base64 48).`
    );
  }
}

/** The hosts on which plain `http` is allowed: this machine's loopback names, as both SDKs allow. */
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
 * @throws Error naming the setting; the console then stops before listening.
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

/** A private JWK the console signs its client assertions with: never a symmetric key, never a public one. */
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
 * The console's client key, from the text of {@link CLIENT_KEY_FILE_VARIABLE}'s
 * file: one private JWK of an asymmetric key (EC, OKP or RSA) that names the
 * algorithm the client assertion is signed with (`alg`, one of
 * {@link CLIENT_KEY_ALGORITHMS}). An error names the problem, never the key.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before listening.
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

/** `text` without its trailing slashes: a scan from the end, not a regex that backtracks on many. */
function withoutTrailingSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 0x2f) end -= 1;
  return text.slice(0, end);
}

/** A realm id: a UUID, as the admin API's paths take it. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The console's settings, checked. */
export interface ConsoleSettings {
  /** {@link SESSION_SECRET_VARIABLE}. */
  readonly sessionSecret: string;
  /** {@link ISSUER_VARIABLE}, exactly as given: discovery must name the same. */
  readonly issuer: string;
  readonly clientId: string;
  readonly clientKey: ClientKey;
  /** {@link REALM_ID_VARIABLE}, lower case. */
  readonly realmId: string;
  /** {@link PUBLIC_URL_VARIABLE}: an origin, with no path. */
  readonly publicOrigin: string;
  /**
   * The `max-age` of the console's `Strict-Transport-Security`, in seconds.
   * Absent when it sends none: the operator turned it off, or the public URL
   * is plain http or a name of this machine.
   */
  readonly hstsMaxAge?: number;
  /** {@link ADMIN_API_URL_VARIABLE}, with no trailing slash. */
  readonly adminApiUrl: string;
}

/** The raw values {@link readConsoleSettings} checks, by variable. */
export interface RawConsoleSettings {
  readonly sessionSecret: string | undefined;
  readonly issuer: string | undefined;
  readonly clientId: string | undefined;
  readonly clientKeyFile: string | undefined;
  readonly realmId: string | undefined;
  readonly publicUrl: string | undefined;
  /** {@link HSTS_ENABLED_VARIABLE} and {@link HSTS_MAX_AGE_VARIABLE}, checked with or without sign-in. */
  readonly hstsEnabled: string | undefined;
  readonly hstsMaxAge: string | undefined;
  readonly adminApiUrl: string | undefined;
}

/**
 * Check every setting the console's sign-in and admin API calls need, and
 * read the client key from its file with `readFile`.
 *
 * With none of the sign-in settings given (the issuer, the realm id, the key
 * file, the console's URL and the admin API's), sign-in is not set up: the
 * answer is `undefined`, the console signs nobody in and its signed-out page
 * says so. Some of them without the others is a mistake, and refused.
 *
 * @throws Error naming the first problem, never a value of a secret.
 */
export function readConsoleSettings(
  raw: RawConsoleSettings,
  readFile: (path: string) => string
): ConsoleSettings | undefined {
  checkSessionSecret(raw.sessionSecret);
  const hstsMaxAge = parseHstsMaxAge(raw.hstsEnabled, raw.hstsMaxAge);
  const signIn = [
    raw.issuer,
    raw.realmId,
    raw.clientKeyFile,
    raw.publicUrl,
    raw.adminApiUrl,
  ];
  if (signIn.every((value) => (value?.trim() ?? '') === '')) return undefined;
  // Kept as written: the issuer is compared with the one discovery names.
  secureUrl(ISSUER_VARIABLE, raw.issuer);
  const publicUrl = secureUrl(PUBLIC_URL_VARIABLE, raw.publicUrl);
  if (publicUrl.pathname !== '/') {
    throw new Error(
      `${PUBLIC_URL_VARIABLE} is the console's origin, with no path.`
    );
  }
  const adminApi = secureUrl(ADMIN_API_URL_VARIABLE, raw.adminApiUrl);
  const realmId = raw.realmId?.trim() ?? '';
  if (!UUID.test(realmId)) {
    throw new Error(`${REALM_ID_VARIABLE} is not set to a realm id (a UUID).`);
  }
  const clientId = raw.clientId?.trim() || DEFAULT_CLIENT_ID;
  const keyFile = raw.clientKeyFile?.trim() ?? '';
  if (keyFile === '') {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} is not set: the console signs in as a private_key_jwt client, and needs the file of its private JWK.`
    );
  }
  let text: string;
  try {
    text = readFile(keyFile);
  } catch {
    throw new Error(
      `${CLIENT_KEY_FILE_VARIABLE} names a file the console cannot read.`
    );
  }
  return {
    sessionSecret: raw.sessionSecret as string,
    issuer: (raw.issuer as string).trim(),
    clientId,
    clientKey: parseClientKey(text),
    realmId: realmId.toLowerCase(),
    publicOrigin: publicUrl.origin,
    ...(hstsMaxAge !== undefined && keepsToHttps(publicUrl)
      ? { hstsMaxAge }
      : {}),
    adminApiUrl: withoutTrailingSlashes(adminApi.href),
  };
}

/** An IPv4-mapped address as canonical IPv6 writes it (`::ffff:7f00:1`). */
const IPV4_MAPPED_HEX = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/;

/**
 * One `ADMIN_CONSOLE_TRUST_PROXY` entry in the form srvx compares against
 * the peer address, or `undefined` when the entry is not a single IP address.
 * IPv6 is written in canonical form, the form Node reports a socket's peer in,
 * and an IPv4-mapped address becomes plain IPv4, as srvx matches a mapped peer
 * against its IPv4 form. A zone id (`fe80::1%eth0`) is not accepted.
 */
function normalizeProxyAddress(entry: string): string | undefined {
  const family = isIP(entry);
  if (family === 4) return entry;
  if (family !== 6) return undefined;
  let canonical: string;
  try {
    canonical = new URL(`http://[${entry}]/`).hostname.slice(1, -1);
  } catch {
    return undefined;
  }
  const mapped = IPV4_MAPPED_HEX.exec(canonical);
  if (!mapped) return canonical;
  const high = parseInt(mapped[1] ?? '', 16);
  const low = parseInt(mapped[2] ?? '', 16);
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}

/**
 * Parse `ADMIN_CONSOLE_TRUST_PROXY` into srvx's `trustProxy` option: the
 * proxies in front of the console that may report the browser's address
 * (`X-Forwarded-For`) and the public protocol and host (`X-Forwarded-Proto`,
 * `X-Forwarded-Host`).
 *
 * - unset, empty or `false` (default) → `false`: no proxy is trusted. The
 *   client address is the TCP peer and the request URL is the one received.
 * - a comma-separated list of IP addresses → that list, normalized.
 *
 * The rules are the developer portal's `PORTAL_TRUST_PROXY` and the ceremony
 * app's `CEREMONY_TRUST_PROXY`: `true` is refused, because it trusts every
 * hop, and so is a hop count, which cannot tell a proxy from a direct client.
 * Every entry is a single address: srvx compares the list with the peer
 * address exactly, so a range would never match.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before listening.
 */
export function parseTrustProxy(raw: string | undefined): false | string[] {
  const value = raw?.trim() ?? '';
  if (value === '' || value === 'false') return false;
  if (value === 'true') {
    throw new Error(
      `${TRUST_PROXY_VARIABLE}=true would trust every X-Forwarded-For hop, letting any caller pick its own client address. List the proxy addresses (e.g. 10.0.4.12) instead.`
    );
  }
  if (/^\d+$/.test(value)) {
    throw new Error(
      `${TRUST_PROXY_VARIABLE} takes the proxy addresses (e.g. 10.0.4.12), not a hop count: a count cannot tell a proxy from a direct client.`
    );
  }
  const addresses: string[] = [];
  const invalid: string[] = [];
  for (const entry of value.split(',').map((part) => part.trim())) {
    if (entry.length === 0) continue;
    const address = normalizeProxyAddress(entry);
    if (address === undefined) invalid.push(entry);
    else addresses.push(address);
  }
  if (invalid.length > 0) {
    throw new Error(
      `${TRUST_PROXY_VARIABLE} entries must be single IP addresses (no CIDR ranges or named ranges); invalid: ${invalid.join(', ')}`
    );
  }
  return addresses.length > 0 ? addresses : false;
}
