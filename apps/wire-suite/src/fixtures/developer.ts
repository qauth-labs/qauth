import { Browser } from '../helpers/browser';
import { call } from '../helpers/operations';
import { authorizationRequest, readTokenResponse } from './authorization';
import { CLI_CLIENT_ID, CLI_REDIRECT_URI } from './clients';
import type { WireUser } from './users';

/** The audience of the developer API. */
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';

/**
 * A developer's access token, got as a command-line client gets one: the code
 * flow of the seeded public client `wire-cli`, with PKCE and the developer
 * API as the `resource` (RFC 8707). The operator listed that client for the
 * developer API; no client registered over the wire is.
 */
export async function developerToken(user: WireUser): Promise<string> {
  const request = authorizationRequest({
    client_id: CLI_CLIENT_ID,
    redirect_uri: CLI_REDIRECT_URI,
    scope: 'openid qauth:developer:read qauth:developer:write',
    resource: DEVELOPER_AUDIENCE,
  });
  const response = await new Browser().authorize(
    request.url,
    request.redirectUri,
    {
      credentials: user,
    }
  );
  const code = response.params.get('code');
  if (!code)
    throw new Error(`the authorization returned no code: ${response.url.href}`);
  const tokens = await readTokenResponse(
    await call('POST /oauth/token', {
      form: {
        grant_type: 'authorization_code',
        code,
        redirect_uri: request.redirectUri,
        code_verifier: request.pkce.verifier,
        client_id: CLI_CLIENT_ID,
        resource: DEVELOPER_AUDIENCE,
      },
    })
  );
  return tokens.access_token;
}
