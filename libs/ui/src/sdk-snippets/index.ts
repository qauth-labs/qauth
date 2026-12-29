/**
 * The copyable SDK snippets of the consoles' empty states (#712): the first
 * client, provider or agent screen shows the next step and a snippet to copy
 * (ADR-020 §5, criterion 4). One file, so every console shows the same code,
 * and the code follows the SDKs' guides and the examples in `examples/`.
 *
 * - `DEV-01`, the developer portal's first client: sign users in from a
 *   server-side app with `@qauth-labs/node`, or guard an API with
 *   `@qauth-labs/resource-guard`.
 * - `ADM-16`, the admin console's first client: create one from automation
 *   with `@qauth-labs/admin`, or sign users in with it.
 * - `UPS-07`, the admin console's first upstream provider: require that an
 *   app's users signed in there.
 *
 * Plain text, no React: a console renders a snippet with `CopyField`'s
 * multi-line form. Each value a console fills in is written as a JavaScript
 * string literal, so no value can break out of the code it sits in.
 */

import type { AppType } from '../client-wizard/app-types';

export {
  type ProtectedResourceMetadata,
  protectedResourceMetadata,
  type ProtectedResourceMetadataInput,
  type ResourceServerMetadata,
} from './protected-resource-metadata';

/** The screens that show a snippet, by their id in the UI specification. */
export type SnippetScreen = 'DEV-01' | 'ADM-16' | 'UPS-07';

/** One snippet: the package to install, the code, and the guide that explains it. */
export interface SdkSnippet {
  /** A stable id, for a React key and a test. */
  readonly id: 'sign-in' | 'protect-api' | 'create-client' | 'require-upstream';
  /** The SDK the code uses. */
  readonly packageName:
    | '@qauth-labs/node'
    | '@qauth-labs/resource-guard'
    | '@qauth-labs/admin';
  /** The command that installs it. */
  readonly install: string;
  /** The code, ready to paste. */
  readonly code: string;
  /** The page on docs.qauth.dev that walks through it. */
  readonly guide: string;
}

/**
 * What a console knows and fills in. Each value is optional: a snippet
 * without one shows a placeholder the reader replaces.
 */
export interface SnippetValues {
  /** The realm's issuer, as its discovery document names it. */
  readonly issuer?: string;
  /** The client's `client_id`, once it has one. */
  readonly clientId?: string;
  /** The realm's id in the admin API. */
  readonly realmId?: string;
  /** The admin API's URL, the server's `ADMIN_API_BASE_URL`. */
  readonly adminUrl?: string;
  /** An upstream provider's type, such as `oidc_corp`. */
  readonly providerType?: string;
  /** How the client authenticates (the add-app wizard's last step, #603); `client_secret_basic` when absent. */
  readonly authMethod?:
    | 'none'
    | 'client_secret_basic'
    | 'client_secret_post'
    | 'private_key_jwt';
  /** The client's first redirect URI, once it has one. */
  readonly redirectUri?: string;
  /**
   * The scopes the client holds, once it has them; for a resource server's
   * snippet (#605), the scopes it defines.
   */
  readonly scopes?: readonly string[];
  /** A resource server's indicator (#605), the audience of the tokens it takes. */
  readonly resource?: string;
}

const DOCS = 'https://docs.qauth.dev/sdks';

/** A value as a single-quoted JavaScript string literal. */
function literal(value: string): string {
  return `'${value.replace(/[\\']/g, '\\$&').replace(/[\n\r\u2028\u2029]/g, ' ')}'`;
}

function filled(values: SnippetValues) {
  return {
    issuer: literal(values.issuer ?? 'https://auth.example.com'),
    clientId: literal(values.clientId ?? 'your-client-id'),
    realmId: literal(values.realmId ?? 'your-realm-id'),
    adminUrl: literal(values.adminUrl ?? 'https://admin.auth.example.com'),
    providerType: literal(values.providerType ?? 'oidc_corp'),
  };
}

/** The scopes of the sign-in itself, which name no API. */
const SIGN_IN_SCOPES: ReadonlySet<string> = new Set([
  'openid',
  'profile',
  'email',
  'address',
  'phone',
  'offline_access',
]);

/** A list of scopes as a JavaScript array of string literals. */
function scopeList(scopes: readonly string[]): string {
  return `[${scopes.map(literal).join(', ')}]`;
}

/**
 * The origin a server-side app's code names and the redirect URI it serves: the client's own
 * first redirect URI when it has an `https` one, a placeholder otherwise.
 */
function serverRedirect(values: SnippetValues, placeholder: string) {
  let url: URL | undefined;
  try {
    url =
      values.redirectUri === undefined
        ? undefined
        : new URL(values.redirectUri);
  } catch {
    url = undefined;
  }
  if (
    url === undefined ||
    (url.protocol !== 'https:' && url.protocol !== 'http:')
  ) {
    return {
      origin: literal(placeholder),
      redirectUri: '`${ORIGIN}/callback`',
    };
  }
  // The URI as registered, character for character: the server compares it exactly.
  return {
    origin: literal(url.origin),
    redirectUri: literal(values.redirectUri as string),
  };
}

/**
 * The `clientAuthentication` member of `@qauth-labs/node`'s `createClient` for the client's
 * method, indented as the snippets indent it, and whether it reads a key file.
 */
function clientAuthentication(method: SnippetValues['authMethod']): {
  code: string;
  readsKey: boolean;
} {
  if (method === 'private_key_jwt') {
    return {
      readsKey: true,
      code: `  clientAuthentication: {
    method: 'private_key_jwt',
    // The private half of the key whose public half the client's key set holds.
    privateKey: JSON.parse(await readFile('client-key.jwk', 'utf8')),
  },`,
    };
  }
  return {
    readsKey: false,
    code: `  clientAuthentication: {
    method: '${method === 'client_secret_post' ? 'client_secret_post' : 'client_secret_basic'}',
    clientSecret: process.env.QAUTH_CLIENT_SECRET!,
  },`,
  };
}

/**
 * A server-side app (a BFF) signs users in; the browser holds a session cookie,
 * never an access or refresh token.
 */
export function signInSnippet(values: SnippetValues = {}): SdkSnippet {
  const v = filled(values);
  const redirect = serverRedirect(values, 'https://app.example.com');
  const auth = clientAuthentication(values.authMethod);
  const scopes = scopeList(
    values.scopes ?? ['openid', 'email', 'offline_access']
  );
  return {
    id: 'sign-in',
    packageName: '@qauth-labs/node',
    install: 'npm install @qauth-labs/node',
    guide: `${DOCS}/node/`,
    code: `${auth.readsKey ? "import { readFile } from 'node:fs/promises';\n" : ''}import { createClient, createSessionManager } from '@qauth-labs/node';
import { qauthLogin, toWebRequest } from '@qauth-labs/node/fastify';

const ORIGIN = ${redirect.origin};
const qauth = createClient({
  issuer: ${v.issuer},
  clientId: ${v.clientId},
  redirectUri: ${redirect.redirectUri},
  scopes: ${scopes},
${auth.code}
});
const sessions = createSessionManager({ client: qauth });

// GET /login and GET /callback. The tokens stay in the session on the server:
// the browser gets a session cookie, never an access or refresh token.
await app.register(qauthLogin, {
  client: qauth,
  onLogin: async (result, request, reply) => {
    // The request lets it drop a session the browser held before this sign-in.
    const { cookie } = await sessions.create(result, toWebRequest(request, ORIGIN));
    reply.header('set-cookie', cookie);
  },
});
`,
  };
}

/** The scopes an API's snippet shows when the console knows none. */
const EXAMPLE_API_SCOPES: readonly string[] = ['notes:read', 'notes:write'];

/**
 * An API takes QAuth's access tokens and answers by their scopes. A
 * registered resource server's page (#605) fills in its indicator and the
 * scopes it defines: the configuration whose metadata
 * {@link protectedResourceMetadata} writes.
 */
export function protectApiSnippet(values: SnippetValues = {}): SdkSnippet {
  const v = filled(values);
  const scopes =
    values.scopes !== undefined && values.scopes.length > 0
      ? values.scopes
      : EXAMPLE_API_SCOPES;
  const [required = 'notes:read'] = scopes;
  return {
    id: 'protect-api',
    packageName: '@qauth-labs/resource-guard',
    install: 'npm install @qauth-labs/resource-guard',
    guide: `${DOCS}/resource-guard/`,
    code: `import { resourceGuardPlugin } from '@qauth-labs/resource-guard/fastify';

await app.register(resourceGuardPlugin, {
  resource: ${literal(values.resource ?? 'https://api.example.com')}, // the tokens' audience
  authorizationServer: ${v.issuer},
  scopesSupported: ${scopeList(scopes)},
});

app.get('/notes', { preHandler: app.requireScopes(${literal(required)}) }, async (request) => {
  return { user: request.tokenClaims?.sub };
});
`,
  };
}

/** Automation creates a client through the admin API; a human admin approves it. */
export function createClientSnippet(values: SnippetValues = {}): SdkSnippet {
  const v = filled(values);
  return {
    id: 'create-client',
    packageName: '@qauth-labs/admin',
    install: 'npm install @qauth-labs/admin',
    guide: `${DOCS}/admin/`,
    code: `import { readFile } from 'node:fs/promises';
import { createAdminClient } from '@qauth-labs/admin';

const admin = createAdminClient({
  baseUrl: ${v.adminUrl},
  auth: {
    method: 'private_key_jwt',
    issuer: ${v.issuer},
    clientId: 'svc-clients', // a service account of the operator realm
    privateKey: JSON.parse(await readFile('svc-clients.jwk', 'utf8')),
    // Read too: waiting for the approval reads it.
    scopes: ['qauth:admin:read', 'qauth:admin:write', 'qauth:admin:security'],
  },
});

const realmId = ${v.realmId};
const outcome = await admin.clients.create(
  {
    path: { realmId },
    body: {
      name: 'Notes',
      grantTypes: ['authorization_code', 'refresh_token'],
      redirectUris: ['https://app.example.com/callback'],
      scopes: ['openid', 'email', 'offline_access'],
      tokenEndpointAuthMethod: 'client_secret_basic',
    },
  },
  { reason: 'The notes app signs users in' }
);
// Creating a client is a security operation: a human admin approves it.
if (outcome.kind === 'pendingApproval') {
  console.log(\`approve it at \${outcome.approval.approvalUrl}\`);
  await admin.waitForApproval(outcome.approval.id, { realmId });
  await outcome.retry();
}
`,
  };
}

/**
 * An app requires that its users signed in at an upstream provider: QAuth's
 * sign-in page offers the provider, and the ID token says where the sign-in
 * finished (`qauth_upstream`).
 */
export function requireUpstreamSnippet(values: SnippetValues = {}): SdkSnippet {
  const v = filled(values);
  return {
    id: 'require-upstream',
    packageName: '@qauth-labs/node',
    install: 'npm install @qauth-labs/node',
    guide:
      'https://docs.qauth.dev/integrate/oauth-flow/#routing-to-an-upstream-provider',
    code: `import { qauthLogin, toWebRequest } from '@qauth-labs/node/fastify';

// QAuth's sign-in page offers the provider. To start there, the authorization
// request carries qauth_upstream=<type>; the ID token's qauth_upstream claim says
// where the sign-in finished, so an app that requires the provider checks it.
// qauth, sessions and ORIGIN are set up as in @qauth-labs/node's sign-in snippet.
await app.register(qauthLogin, {
  client: qauth,
  onLogin: async (result, request, reply) => {
    if (result.claims?.['qauth_upstream'] !== ${v.providerType}) {
      return reply.code(403).send({ error: 'sign in with your company account' });
    }
    const { cookie } = await sessions.create(result, toWebRequest(request, ORIGIN));
    reply.header('set-cookie', cookie);
  },
});
`,
  };
}

/** The snippets each screen shows, in order. */
export function snippetsFor(
  screen: SnippetScreen,
  values: SnippetValues = {}
): SdkSnippet[] {
  switch (screen) {
    case 'DEV-01':
      return [signInSnippet(values), protectApiSnippet(values)];
    case 'ADM-16':
      return [createClientSnippet(values), signInSnippet(values)];
    case 'UPS-07':
      return [requireUpstreamSnippet(values)];
  }
}

/**
 * A snippet of the add-app wizard's last step (#603): the code that uses the client just made,
 * for what the person is building. A snippet with no SDK (a browser app, a native app, a machine
 * client) names no package and installs nothing.
 */
export interface AppSnippet {
  readonly id:
    | SdkSnippet['id']
    | 'browser-sign-in'
    | 'native-settings'
    | 'agent-delegation'
    | 'machine-token';
  readonly packageName?: SdkSnippet['packageName'];
  readonly install?: string;
  readonly code: string;
  readonly guide: string;
}

/**
 * A single-page app signs in from the page: the authorization code flow with PKCE, the tokens
 * kept in memory. QAuth ships no SDK for tokens in the browser, so this is the settings a
 * browser OpenID Connect library takes, and the guide's browser example is the whole flow in
 * plain code; a backend for frontend keeps the tokens off the page instead.
 */
export function browserSignInSnippet(values: SnippetValues = {}): AppSnippet {
  const v = filled(values);
  const redirect =
    values.redirectUri === undefined
      ? "window.location.origin + '/callback'"
      : literal(values.redirectUri);
  return {
    id: 'browser-sign-in',
    guide:
      'https://docs.qauth.dev/integrate/code-examples/#browser--javascript--authorization-code--pkce',
    code: `// The settings of your browser OpenID Connect library: the authorization code
// flow with PKCE (S256), which QAuth requires of every sign-in, and no secret.
const qauth = {
  issuer: ${v.issuer}, // the library reads /.well-known/openid-configuration from it
  clientId: ${v.clientId},
  redirectUri: ${redirect},
  scopes: ${scopeList(values.scopes ?? ['openid', 'profile', 'email'])},
  responseType: 'code',
  codeChallengeMethod: 'S256',
};
// Check state, and iss against the issuer, on the way back (RFC 9207). Keep the
// tokens in memory, never in localStorage, where any script on the page reads them.
`,
  };
}

/**
 * A mobile or desktop app signs in through the system browser with its platform's certified
 * OpenID Connect library (RFC 8252): these are the settings that library takes.
 */
export function nativeSettingsSnippet(values: SnippetValues = {}): AppSnippet {
  const v = filled(values);
  return {
    id: 'native-settings',
    guide: `${DOCS}/raw-http/`,
    code: `// The settings of your app's OpenID Connect library. It opens the sign-in in the
// system browser, never in a web view, and sends PKCE with S256, which QAuth requires.
const qauth = {
  issuer: ${v.issuer}, // the library reads /.well-known/openid-configuration from it
  clientId: ${v.clientId},
  redirectUri: ${literal(values.redirectUri ?? 'com.example.app:/callback')},
  scopes: ${scopeList(values.scopes ?? ['openid', 'profile', 'email'])},
  // A public client: no secret. Keep the refresh token in the platform's secure storage.
};
`,
  };
}

/**
 * An agent signs its user in once, authenticated with a signed key, then acts for them at an
 * API through token exchange (RFC 8693): the token names the user as `sub` and the agent in
 * `act`. Its tokens are bound to a key of its own (DPoP, RFC 9449).
 */
export function agentSnippet(values: SnippetValues = {}): AppSnippet {
  const v = filled(values);
  const redirect = serverRedirect(values, 'https://agent.example.com');
  const scopes = scopeList(values.scopes ?? ['openid', 'profile']);
  // The exchange narrows the sign-in token and never widens it: QAuth refuses a scope or a
  // resource that token does not hold. It asks for the API's scopes the agent signs in with, or
  // for nothing, which keeps them all.
  const apiScopes = (values.scopes ?? []).filter(
    (scope) => !SIGN_IN_SCOPES.has(scope)
  );
  const exchange =
    apiScopes.length === 0
      ? ''
      : `, {\n    scope: ${scopeList(apiScopes)},\n  }`;
  return {
    id: 'agent-delegation',
    packageName: '@qauth-labs/node',
    install: 'npm install @qauth-labs/node',
    guide: 'https://docs.qauth.dev/integrate/agent-authorization/',
    code: `import { readFile } from 'node:fs/promises';
import { createClient, createSessionManager } from '@qauth-labs/node';
import { qauthLogin, toWebRequest } from '@qauth-labs/node/fastify';

const ORIGIN = ${redirect.origin};
const qauth = createClient({
  issuer: ${v.issuer},
  clientId: ${v.clientId},
  redirectUri: ${redirect.redirectUri},
  scopes: ${scopes},
  clientAuthentication: {
    method: 'private_key_jwt',
    // The private half of the key whose public half the agent's key set holds.
    privateKey: JSON.parse(await readFile('agent-key.jwk', 'utf8')),
  },
  dpop: true, // bind the agent's tokens to a key of its own
});
const sessions = createSessionManager({ client: qauth });

// The user signs in to the agent once; the tokens stay in the session on the server.
await app.register(qauthLogin, {
  client: qauth,
  onLogin: async (result, request, reply) => {
    const { cookie } = await sessions.create(result, toWebRequest(request, ORIGIN));
    reply.header('set-cookie', cookie);
  },
});

// Then the agent acts for them at an API: the token names the user and the agent. It keeps
// the sign-in token's audience, the API an administrator lists for the agent, and its scopes
// or fewer: an exchange never widens them.
app.get('/notes', async (request, reply) => {
  const session = await sessions.get(toWebRequest(request, ORIGIN));
  if (!session) return reply.redirect('/login');
  const delegated = await sessions.exchangeToken(session${exchange});
  const answer = await session.fetch(
    'https://api.example.com/notes',
    {},
    { accessToken: delegated.accessToken }
  );
  return answer.json();
});
`,
  };
}

/**
 * A machine client gets tokens of its own with the client credentials grant: no user, and a
 * token for the API an administrator lists in the client's audience, its own id until then.
 */
export function machineTokenSnippet(values: SnippetValues = {}): AppSnippet {
  const v = filled(values);
  const method = values.authMethod ?? 'client_secret_basic';
  // The client's own scopes, or none asked: a scope it does not hold is invalid_scope.
  const scopes = (values.scopes ?? []).join(' ');
  // RFC 8414 §3.3: the metadata of another issuer is not used, and the secret never sent to it.
  const issuerCheck = `if (metadata.issuer !== ISSUER) throw new Error('the discovery document names another issuer');`;
  if (method === 'private_key_jwt') {
    return {
      id: 'machine-token',
      guide:
        'https://docs.qauth.dev/integrate/oauth-flow/#client-authentication-with-private_key_jwt-rfc-7523-22',
      code: `import { readFile } from 'node:fs/promises';
import { importJWK, SignJWT } from 'jose'; // npm install jose

const ISSUER = ${v.issuer};
const CLIENT_ID = ${v.clientId};
const metadata = await (await fetch(\`\${ISSUER}/.well-known/openid-configuration\`)).json();
${issuerCheck}
// The private half of the key whose public half the client's key set holds.
const key = JSON.parse(await readFile('client-key.jwk', 'utf8'));

// For each token request, a JWT signed with that key (RFC 7523 §2.2): iss and sub
// the client_id, aud the issuer alone, a fresh jti and a short life.
const jwt = await new SignJWT({})
  .setProtectedHeader({ alg: key.alg, kid: key.kid })
  .setIssuer(CLIENT_ID)
  .setSubject(CLIENT_ID)
  .setAudience(ISSUER)
  .setJti(crypto.randomUUID())
  .setIssuedAt()
  .setExpirationTime('1m')
  .sign(await importJWK(key, key.alg));

// Then a POST to metadata.token_endpoint with grant_type client_credentials,
// ${scopes === '' ? '' : `scope ${literal(scopes)}, `}and the JWT in the two parameters the
// guide's private_key_jwt section names. The token is for the API an administrator lists in
// the client's audience.
`,
    };
  }
  const authorization =
    method === 'client_secret_basic'
      ? `
    // RFC 6749 §2.3.1: each part form-encoded, then joined and base64-encoded.
    authorization: \`Basic \${btoa(\`\${encodeURIComponent(CLIENT_ID)}:\${encodeURIComponent(process.env.QAUTH_CLIENT_SECRET!)}\`)}\`,`
      : '';
  const credentials =
    method === 'client_secret_post'
      ? `
    client_id: CLIENT_ID,
    client_secret: process.env.QAUTH_CLIENT_SECRET!,`
      : '';
  return {
    id: 'machine-token',
    guide:
      'https://docs.qauth.dev/integrate/code-examples/#2-machine-to-machine-client_credentials--call-a-resource',
    code: `const ISSUER = ${v.issuer};
const CLIENT_ID = ${v.clientId};
const metadata = await (await fetch(\`\${ISSUER}/.well-known/openid-configuration\`)).json();
${issuerCheck}

// The token is for the API an administrator lists in the client's audience. With several
// listed, the resource parameter asks for one of them (RFC 8707); any other is refused.
const response = await fetch(metadata.token_endpoint, {
  method: 'POST',
  headers: {
    'content-type': 'application/x-www-form-urlencoded',${authorization}
  },
  body: new URLSearchParams({
    grant_type: 'client_credentials',${scopes === '' ? '' : `\n    scope: ${literal(scopes)},`}${credentials}
  }),
});
if (!response.ok) throw new Error(\`the token request was refused (\${response.status})\`);
const { access_token } = await response.json();
`,
  };
}

/**
 * The snippets of the add-app wizard's last step for what the person is building, filled with
 * the client just made. An MCP server gets the resource server's snippet: it accepts tokens,
 * it asks for none.
 */
export function snippetsForApp(
  type: AppType,
  values: SnippetValues = {}
): AppSnippet[] {
  switch (type) {
    case 'web':
      return [signInSnippet(values)];
    case 'spa':
      return [browserSignInSnippet(values)];
    case 'native':
      return [nativeSettingsSnippet(values)];
    case 'mcp-server':
      return [protectApiSnippet(values)];
    case 'agent':
      return [agentSnippet(values)];
    case 'machine':
      return [machineTokenSnippet(values)];
  }
}
