import { AdminConfigurationError } from './errors.js';

/**
 * The URLs a credential goes to, checked before anything is sent: the admin
 * listener's base URL, the issuer, and the token endpoint its discovery
 * document names. Each must use `https`; plain `http` is let through on a
 * loopback host only, for development and tests.
 */

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Whether `url` may carry a credential: `https`, or `http` on a loopback host. */
export function isSecureUrl(url: URL): boolean {
  return (
    url.protocol === 'https:' ||
    (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname))
  );
}

/** `text` without its trailing slashes: a scan from the end, not a regex that backtracks on many. */
export function withoutTrailingSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 0x2f) end -= 1;
  return text.slice(0, end);
}

/**
 * `value` as a base URL: `https` (or `http` on a loopback host), no user, no
 * query or fragment, without a trailing slash. A path is kept: the admin
 * listener may be served under one, and a proof's `htu` is the base URL
 * followed by the operation's path.
 *
 * @throws AdminConfigurationError for any other value
 */
export function baseUrlOf(value: unknown, what: string): string {
  return withoutTrailingSlashes(checkedUrl(value, what).href);
}

/**
 * `value` as an issuer identifier: checked as a base URL is, and kept exactly
 * as given, a trailing slash included. A client assertion's audience and the
 * discovery document's `issuer` are compared with it as it is (RFC 8414 §3.3).
 *
 * @throws AdminConfigurationError for a value that is no such URL
 */
export function issuerOf(value: unknown, what: string): string {
  checkedUrl(value, what);
  return value as string;
}

function checkedUrl(value: unknown, what: string): URL {
  if (typeof value !== 'string' || value === '') {
    throw new AdminConfigurationError('invalid_config', `${what} is required`);
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AdminConfigurationError('invalid_config', `${what} is not a URL`);
  }
  if (!isSecureUrl(url)) {
    throw new AdminConfigurationError(
      'insecure_url',
      `${what} must use https, or http on a loopback host`
    );
  }
  if (url.username !== '' || url.password !== '') {
    throw new AdminConfigurationError(
      'invalid_config',
      `${what} must not carry a user or a password`
    );
  }
  if (url.search !== '' || url.hash !== '' || /[?#]/.test(value)) {
    throw new AdminConfigurationError(
      'invalid_config',
      `${what} must have no query or fragment`
    );
  }
  return url;
}

/** A path segment that would move the request elsewhere once the URL is resolved. */
const DOT_SEGMENT = /^\.{1,2}$/;

/**
 * Replace each `{name}` of `path` with its parameter: a non-empty string that
 * matches the pattern the document gives it, and never `.` or `..`, so no
 * value can send the request, and the token, to another path.
 *
 * @throws TypeError for a missing or malformed parameter
 */
export function expandPath(
  path: string,
  params: object | undefined,
  patterns: Readonly<Record<string, string>>
): string {
  return path.replace(/\{([^}]+)\}/g, (_match, name: string) => {
    const value = (params as Record<string, unknown> | undefined)?.[name];
    const pattern = patterns[name];
    if (
      typeof value !== 'string' ||
      value === '' ||
      DOT_SEGMENT.test(value) ||
      (pattern !== undefined && !new RegExp(pattern, 'u').test(value))
    ) {
      throw new TypeError(`the path parameter ${name} is missing or malformed`);
    }
    return encodeURIComponent(value);
  });
}

/** A query value: a scalar, or a list of them for a parameter the document makes an array. */
function queryValues(name: string, value: unknown): string[] {
  const values = Array.isArray(value) ? value : [value];
  return values.map((item) => {
    if (
      typeof item !== 'string' &&
      typeof item !== 'number' &&
      typeof item !== 'boolean'
    ) {
      throw new TypeError(
        `the query parameter ${name} is not a scalar or a list of them`
      );
    }
    return String(item);
  });
}

/** The declared query parameters that have a value, each as its strings, in the document's order. */
export function queryEntries(
  names: readonly string[],
  query: object | undefined
): Array<[string, string[]]> {
  const entries: Array<[string, string[]]> = [];
  for (const name of names) {
    const value = (query as Record<string, unknown> | undefined)?.[name];
    if (value === undefined || value === null) continue;
    entries.push([name, queryValues(name, value)]);
  }
  return entries;
}

/** The query string of `entries`, with its `?`, or nothing. */
export function queryString(
  entries: ReadonlyArray<readonly [string, readonly string[]]>
): string {
  const search = new URLSearchParams();
  for (const [name, values] of entries)
    for (const value of values) search.append(name, value);
  const text = search.toString();
  return text === '' ? '' : `?${text}`;
}
