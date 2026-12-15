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

/**
 * A server-side app (a BFF) signs users in; the browser holds a session cookie,
 * never an access or refresh token.
 */
export function signInSnippet(values: SnippetValues = {}): SdkSnippet {
  const v = filled(values);
  return {
    id: 'sign-in',
    packageName: '@qauth-labs/node',
    install: 'npm install @qauth-labs/node',
    guide: `${DOCS}/node/`,
    code: `import { createClient, createSessionManager } from '@qauth-labs/node';
import { qauthLogin, toWebRequest } from '@qauth-labs/node/fastify';

const ORIGIN = 'https://app.example.com';
const qauth = createClient({
  issuer: ${v.issuer},
  clientId: ${v.clientId},
  redirectUri: \`\${ORIGIN}/callback\`,
  scopes: ['openid', 'email', 'offline_access'],
  clientAuthentication: {
    method: 'client_secret_basic',
    clientSecret: process.env.QAUTH_CLIENT_SECRET!,
  },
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
