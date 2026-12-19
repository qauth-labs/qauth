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

/** The screens that show a snippet, by their id in the UI specification. */
export type SnippetScreen = 'DEV-01' | 'ADM-16' | 'UPS-07';

/** One snippet: the package to install, the code, and the guide that explains it. */
export interface SdkSnippet {
  /** A stable id, for a React key and a test. */
  readonly id: 'sign-in' | 'protect-api' | 'create-client' | 'require-upstream';
  /** The SDK the code uses. */
  readonly packageName: '@qauth-labs/node' | '@qauth-labs/resource-guard' | '@qauth-labs/admin';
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
  readonly authMethod?: 'none' | 'client_secret_basic' | 'client_secret_post' | 'private_key_jwt';
  /** The client's first redirect URI, once it has one. */
  readonly redirectUri?: string;
  /** The scopes the client holds, once it has them. */
  readonly scopes?: readonly string[];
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
    url = values.redirectUri === undefined ? undefined : new URL(values.redirectUri);
  } catch {
    url = undefined;
  }
  if (url === undefined || (url.protocol !== 'https:' && url.protocol !== 'http:')) {
    return { origin: literal(placeholder), redirectUri: '`${ORIGIN}/callback`' };
  }
  // The URI as registered, character for character: the server compares it exactly.
  return { origin: literal(url.origin), redirectUri: literal(values.redirectUri as string) };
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
  const scopes = scopeList(values.scopes ?? ['openid', 'email', 'offline_access']);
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

/** An API takes QAuth's access tokens and answers by their scopes. */
export function protectApiSnippet(values: SnippetValues = {}): SdkSnippet {
  const v = filled(values);
  return {
    id: 'protect-api',
    packageName: '@qauth-labs/resource-guard',
    install: 'npm install @qauth-labs/resource-guard',
    guide: `${DOCS}/resource-guard/`,
    code: `import { resourceGuardPlugin } from '@qauth-labs/resource-guard/fastify';

await app.register(resourceGuardPlugin, {
  resource: 'https://api.example.com', // the tokens' audience
  authorizationServer: ${v.issuer},
  scopesSupported: ['notes:read', 'notes:write'],
});

app.get('/notes', { preHandler: app.requireScopes('notes:read') }, async (request) => {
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
    guide: 'https://docs.qauth.dev/integrate/oauth-flow/#routing-to-an-upstream-provider',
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
export function snippetsFor(screen: SnippetScreen, values: SnippetValues = {}): SdkSnippet[] {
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
    | 'sign-in'
    | 'protect-api'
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
 * kept in memory. QAuth ships no SDK for tokens in the browser, so this is plain code, as in the
 * docs' browser example; a backend for frontend keeps the tokens off the page instead.
 */
export function browserSignInSnippet(values: SnippetValues = {}): AppSnippet {
  const v = filled(values);
  const redirect =
    values.redirectUri === undefined
      ? "window.location.origin + '/callback'"
      : literal(values.redirectUri);
  const scope = literal((values.scopes ?? ['openid', 'profile', 'email']).join(' '));
  return {
    id: 'browser-sign-in',
    guide:
      'https://docs.qauth.dev/integrate/code-examples/#browser--javascript--authorization-code--pkce',
    code: `const ISSUER = ${v.issuer};
const CLIENT_ID = ${v.clientId};
const REDIRECT_URI = ${redirect};
const metadata = await (await fetch(\`\${ISSUER}/.well-known/openid-configuration\`)).json();

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\\+/g, '-')
    .replace(/\\//g, '_')
    .replace(/=+$/, '');
}

// Start: a fresh PKCE verifier and state for each sign-in, kept in this tab only.
export async function signIn() {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const state = base64url(crypto.getRandomValues(new Uint8Array(16)));
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  sessionStorage.setItem('qauth-sign-in', JSON.stringify({ verifier, state }));
  const url = new URL(metadata.authorization_endpoint);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: ${scope},
    state,
    code_challenge: base64url(digest),
    code_challenge_method: 'S256',
  }).toString();
  window.location.assign(url);
}

// Back at REDIRECT_URI: check state and iss before anything else, then redeem the code.
export async function finishSignIn() {
  const params = new URLSearchParams(window.location.search);
  const pending = JSON.parse(sessionStorage.getItem('qauth-sign-in') ?? 'null');
  sessionStorage.removeItem('qauth-sign-in');
  if (!pending || params.get('state') !== pending.state || params.get('iss') !== metadata.issuer) {
    throw new Error('this sign-in did not start in this tab');
  }
  const response = await fetch(metadata.token_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.get('code') ?? '',
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID, // a public client: no secret
      code_verifier: pending.verifier,
    }),
  });
  if (!response.ok) throw new Error(\`the token request was refused (\${response.status})\`);
  // Keep the tokens in memory, never in localStorage, where any script on the page reads them.
  return response.json();
}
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

// Then the agent acts for them at an API: the token names the user and the agent.
app.get('/notes', async (request, reply) => {
  const session = await sessions.get(toWebRequest(request, ORIGIN));
  if (!session) return reply.redirect('/login');
  const delegated = await sessions.exchangeToken(session, {
    resource: 'https://api.example.com',
    scope: ['notes:read'],
  });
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
 * token bound to the API it is for (RFC 8707).
 */
export function machineTokenSnippet(values: SnippetValues = {}): AppSnippet {
  const v = filled(values);
  const method = values.authMethod ?? 'client_secret_basic';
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
      : method === 'private_key_jwt'
        ? `
    client_id: CLIENT_ID,
    // A JWT signed with the client's private key for each request (RFC 7523): iss and
    // sub the client_id, aud the issuer alone, a fresh jti and a short life.
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: await new SignJWT({})
      .setProtectedHeader({ alg: key.alg, kid: key.kid })
      .setIssuer(CLIENT_ID)
      .setSubject(CLIENT_ID)
      .setAudience(metadata.issuer)
      .setJti(crypto.randomUUID())
      .setIssuedAt()
      .setExpirationTime('1m')
      .sign(await importJWK(key, key.alg)),`
        : '';
  const preamble =
    method === 'private_key_jwt'
      ? `import { readFile } from 'node:fs/promises';
import { importJWK, SignJWT } from 'jose'; // npm install jose

// The private half of the key whose public half the client's key set holds.
const key = JSON.parse(await readFile('client-key.jwk', 'utf8'));

`
      : '';
  return {
    id: 'machine-token',
    guide:
      'https://docs.qauth.dev/integrate/code-examples/#2-machine-to-machine-client_credentials--call-a-resource',
    code: `${preamble}const ISSUER = ${v.issuer};
const CLIENT_ID = ${v.clientId};
const metadata = await (await fetch(\`\${ISSUER}/.well-known/openid-configuration\`)).json();

const response = await fetch(metadata.token_endpoint, {
  method: 'POST',
  headers: {
    'content-type': 'application/x-www-form-urlencoded',${authorization}
  },
  body: new URLSearchParams({
    grant_type: 'client_credentials',
    scope: ${literal((values.scopes ?? ['notes:read']).join(' ') || 'notes:read')},
    resource: 'https://api.example.com', // the API the token is for${credentials}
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
export function snippetsForApp(type: AppType, values: SnippetValues = {}): AppSnippet[] {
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
