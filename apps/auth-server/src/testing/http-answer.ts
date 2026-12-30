import type { LightMyRequestResponse } from 'fastify';

/**
 * TEST SUPPORT — a response as the flow graphs write one (`response` of a state, delurio's SPEC.md §2):
 * its status, its headers under the names a graph gives them (`Content-Type`), and its body, read when
 * it is JSON.
 */
export function httpAnswer(response: LightMyRequestResponse) {
  const headers = Object.fromEntries(
    Object.entries(response.headers).map(([name, value]) => [
      name
        .replace(/(^|-)[a-z]/g, (start) => start.toUpperCase())
        .replace(/^Dpop-/, 'DPoP-')
        .replace(/^Etag$/, 'ETag')
        .replace(/^Www-/, 'WWW-'),
      value,
    ])
  );
  const json = String(response.headers['content-type'] ?? '').includes('json');
  return {
    status: response.statusCode,
    headers,
    body: json ? response.json() : response.body,
  };
}
