/** Small helpers the examples' tests share: discovery and the token endpoint. */

/** RFC 6749 §2.3.1: each part is form-urlencoded before the two are joined. */
export function basicAuthorization(
  clientId: string,
  clientSecret: string
): string {
  const encode = (value: string) =>
    encodeURIComponent(value).replace(/%20/g, '+');
  return `Basic ${Buffer.from(`${encode(clientId)}:${encode(clientSecret)}`).toString('base64')}`;
}

/** The realm's token endpoint, as its discovery document names it. */
export async function tokenEndpoint(issuer: string): Promise<string> {
  const response = await fetch(`${issuer}/.well-known/openid-configuration`);
  if (!response.ok) throw new Error(`discovery answered ${response.status}`);
  const document = (await response.json()) as { token_endpoint?: unknown };
  if (typeof document.token_endpoint !== 'string')
    throw new Error('discovery names no token endpoint');
  return document.token_endpoint;
}

/** A `client_credentials` access token for `resource`, with `scope`. */
export async function clientCredentialsToken(options: {
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly resource: string;
  readonly scope: string;
}): Promise<string> {
  const response = await fetch(await tokenEndpoint(options.issuer), {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basicAuthorization(options.clientId, options.clientSecret),
    },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      scope: options.scope,
      resource: options.resource,
    }).toString(),
  });
  const body = (await response.json()) as { access_token?: unknown };
  if (!response.ok || typeof body.access_token !== 'string') {
    throw new Error(
      `the token endpoint answered ${response.status}: ${JSON.stringify(body)}`
    );
  }
  return body.access_token;
}
