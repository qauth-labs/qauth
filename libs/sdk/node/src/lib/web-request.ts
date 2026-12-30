/**
 * A Web-standard `Request` from a Node framework's request: its path and
 * query, resolved against the origin of the client's redirect URI, and its
 * headers. The SDK reads only the query and the `Cookie` header, so it never
 * needs the request's own `Host` (#598).
 */

/** Node's incoming headers: a value, a list of values, or nothing. */
export type IncomingHeaders = Readonly<
  Record<string, string | readonly string[] | undefined>
>;

/**
 * `headers` as Web `Headers`; a list joins as one value, `Cookie` with `; `.
 * HTTP/2's pseudo-headers (`:method`, `:path`, …) are no header names a
 * `Headers` takes, and the SDK reads none of them: they are left out.
 */
export function webHeaders(headers: IncomingHeaders): Headers {
  const result = new Headers();
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || name.startsWith(':')) continue;
    if (typeof value === 'string') {
      result.append(name, value);
      continue;
    }
    const joined = value.join(name.toLowerCase() === 'cookie' ? '; ' : ', ');
    result.append(name, joined);
  }
  return result;
}

/** A `GET` `Request` of `path` (path and query) on `origin`, with `headers`. */
export function webRequest(
  path: string,
  origin: string,
  headers: IncomingHeaders
): Request {
  // A path that is not one (`//host/x`, an absolute URL) is read as a path
  // below the origin, never as another host.
  const safePath = path.startsWith('/') && !path.startsWith('//') ? path : '/';
  return new Request(new URL(safePath, origin), {
    method: 'GET',
    headers: webHeaders(headers),
  });
}
