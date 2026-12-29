---
title: Code Examples
description: Copy-paste-ready Node/TypeScript and browser clients for QAuth.
sidebar:
  order: 5
lastVerified: '2026-12-17'
---

Copy-paste-ready client code for QAuth over plain HTTP. For TypeScript, QAuth's
[SDKs](/sdks/) do the same with every check built in: `@qauth-labs/node` for a server-side app,
`@qauth-labs/resource-guard` for an API, `@qauth-labs/admin` for a CI job. The repository's
[runnable examples](https://github.com/qauth-labs/qauth/tree/main/examples) use them.

All snippets target a local instance at
`http://localhost:3000` (your `JWT_ISSUER`); override with an env var for other
environments. See the [API Reference](/integrate/api-reference/) for full endpoint
contracts and the [OAuth 2.1 Flow](/integrate/oauth-flow/) for the protocol details.

> **Never hard-code secrets.** Client secrets and passwords below are read from
> environment variables. Public clients (SPA / native / CLI) hold no secret and
> authenticate with PKCE instead.

---

## Node.js / TypeScript

Requires **Node 20+** (global `fetch`). Run any snippet with
`npx tsx example.ts`.

### 1. A script: sign in through the CLI client → call the developer API

A script gets its developer token through the public CLI client the operator lists for it
([Tokens for scripts and CI](/integrate/api-reference/#tokens-for-scripts-and-ci)): the code flow
with PKCE, a loopback listener on whatever port the system gives it, and the person's browser for
the sign-in. QAuth shows the consent screen at every sign-in through this client. The account
must already exist and be verified; register it on the developer portal.

```ts
// cli-sign-in.ts
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

const QAUTH = process.env.QAUTH_URL ?? 'http://localhost:3000';
const CLIENT_ID = process.env.QAUTH_CLI_CLIENT_ID ?? 'qauth-cli'; // the operator's CLI client
const SCOPE = 'openid qauth:developer:read qauth:developer:write';
// The developer API's audience: a client's default audience never names one
// of QAuth's own APIs, so the request names it.
const RESOURCE = 'urn:qauth:aud:developer:v1-rc.1';

async function signIn(): Promise<string> {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const state = randomBytes(16).toString('base64url');

  // 1. Listen on a loopback port the system picks. The client registered
  //    http://127.0.0.1/callback with no port, so any port matches.
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const redirectUri = `http://127.0.0.1:${port}/callback`;

  const code = new Promise<string>((resolve, reject) => {
    server.on('request', (req, res) => {
      const url = new URL(req.url ?? '/', redirectUri);
      if (url.pathname !== '/callback') return void res.writeHead(404).end();
      res
        .writeHead(200, { 'Content-Type': 'text/plain' })
        .end('Signed in. Close this tab.');
      server.close();
      const error = url.searchParams.get('error');
      if (error) reject(new Error(`authorize → ${error}`));
      else if (url.searchParams.get('state') !== state)
        reject(new Error('state mismatch'));
      else resolve(url.searchParams.get('code') ?? '');
    });
  });

  // 2. The person signs in in their browser and consents.
  const authorize = new URL('/oauth/authorize', QAUTH);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: redirectUri,
    scope: SCOPE,
    resource: RESOURCE,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state,
  }).toString();
  console.log(`Open this link to sign in:\n${authorize}`);

  // 3. Redeem the code with the verifier. A public client sends no secret.
  const res = await fetch(`${QAUTH}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: await code,
      redirect_uri: redirectUri,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    }),
  });
  if (!res.ok) throw new Error(`token → ${res.status}: ${await res.text()}`);
  const { access_token } = await res.json();
  return access_token;
}

async function main() {
  const token = await signIn();
  // 4. Call the developer API with the bearer token.
  const res = await fetch(`${QAUTH}/developer/v1-rc.1/clients`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  console.log(
    `GET /developer/v1-rc.1/clients → ${res.status}`,
    await res.json()
  );
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
```

The access token lives the realm's access token lifetime; sign in again when it expires. A job in
CI has no one at a browser: see
[Tokens for scripts and CI](/integrate/api-reference/#tokens-for-scripts-and-ci).

### 2. Machine-to-machine: `client_credentials` → call a resource

For service clients (no user). The token is audience-bound (RFC 8707) and useless
at any other resource server. Provision the client with the `seed-oauth-clients`
script so it has the right `scopes` + `audience` (see the
[MCP Quickstart](/integrate/mcp-quickstart/#option-b--verify-the-handshake-with-curl-no-browser)).

```ts
// machine.ts
const QAUTH = process.env.QAUTH_URL ?? 'http://localhost:3000';
const RESOURCE = process.env.MCP_RESOURCE ?? 'http://localhost:8088';
const clientId = process.env.CLIENT_ID!; // e.g. "memory-mcp-demo"
const clientSecret = process.env.CLIENT_SECRET!; // from the seed script output

async function getToken(scope: string): Promise<string> {
  const basic = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');
  const res = await fetch(`${QAUTH}/oauth/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Authorization: `Basic ${basic}`, // client_secret_basic
    },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      scope,
      resource: RESOURCE, // binds the token `aud` to this resource
    }),
  });
  if (!res.ok) throw new Error(`token → ${res.status}: ${await res.text()}`);
  const { access_token } = await res.json();
  return access_token;
}

async function main() {
  const token = await getToken('mcp:read');
  const res = await fetch(`${RESOURCE}/mcp/memory`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  console.log(`GET ${RESOURCE}/mcp/memory → ${res.status}`, await res.json());
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
```

```bash
CLIENT_ID=memory-mcp-demo CLIENT_SECRET=<from seed output> npx tsx machine.ts
```

---

## Browser / JavaScript — Authorization Code + PKCE

> **Prefer a backend for frontend.** There is no QAuth SDK for tokens in the browser: a token there
> is readable by any script that runs on the page. A browser app signs in through its own server,
> which keeps the tokens and gives the browser a session cookie; the
> [node guide](/sdks/node/) shows how. The snippet below is for a public client that must hold its
> tokens in the page.

A public SPA client (no secret) using the Web Crypto API for PKCE. Register the
client first with `token_endpoint_auth_method: "none"` and your `redirect_uri`
(see the [OAuth Flow, step 0](/integrate/oauth-flow/#0-prerequisites--a-client)).

The app calls the token endpoint and UserInfo from its own origin, so the
operator lists that origin in [`CORS_ORIGIN`](/operate/configuration/). The
sign-in itself is a redirect to `/oauth/authorize`, which answers no CORS
(OAuth 2.1 §3.1): never `fetch()` it.

```js
// auth.js — drop into a SPA; serves the redirect at /callback
const QAUTH = 'http://localhost:3000';
const CLIENT_ID = 'YOUR_PUBLIC_CLIENT_ID';
const REDIRECT_URI = window.location.origin + '/callback';
const SCOPE = 'openid profile email';
// No RFC 8707 `resource` here: this app calls QAuth's own UserInfo, which
// accepts a token whose `aud` is the app's client_id — the default when no
// `resource` is named. A token bound to another resource server is refused
// there (401). See /integrate/oauth-flow/#userinfo-oidc.

// --- PKCE helpers (RFC 7636) ---
function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}
function randomVerifier() {
  return base64url(crypto.getRandomValues(new Uint8Array(48))); // 64 chars
}
async function challengeFrom(verifier) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(verifier)
  );
  return base64url(digest);
}

// --- 1. Begin login: redirect to /oauth/authorize ---
async function login() {
  const verifier = randomVerifier();
  const state = base64url(crypto.getRandomValues(new Uint8Array(16)));
  sessionStorage.setItem('pkce_verifier', verifier);
  sessionStorage.setItem('oauth_state', state);

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: await challengeFrom(verifier),
    code_challenge_method: 'S256',
    scope: SCOPE,
    state,
  });
  window.location.assign(`${QAUTH}/oauth/authorize?${params}`);
}

// --- 2. Handle the redirect back at /callback ---
async function handleCallback() {
  const url = new URL(window.location.href);
  const code = url.searchParams.get('code');
  const returnedState = url.searchParams.get('state');
  if (!code) return; // not a callback

  if (returnedState !== sessionStorage.getItem('oauth_state')) {
    throw new Error('state mismatch — possible CSRF');
  }
  const verifier = sessionStorage.getItem('pkce_verifier');

  const res = await fetch(`${QAUTH}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID, // public client: no secret
      code_verifier: verifier,
    }),
  });
  const tokens = await res.json();
  if (!res.ok)
    throw new Error(`token → ${res.status}: ${JSON.stringify(tokens)}`);

  sessionStorage.removeItem('pkce_verifier');
  sessionStorage.removeItem('oauth_state');
  return tokens; // { access_token, refresh_token, id_token, expires_in, token_type, scope }
  // id_token is present because SCOPE above includes `openid` — see
  // https://docs.qauth.dev/integrate/oauth-flow/#id-token-claims-oidc
}

// --- 3. Read the user's claims at UserInfo with the access token ---
async function callApi(accessToken) {
  const res = await fetch(`${QAUTH}/oauth/userinfo`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  // { sub, email?, email_verified? } — email claims are OMITTED when the
  // user has no verified email attribute. Always handle absence:
  //   const { sub, email } = await callApi(token);
  //   if (email === undefined) { /* no verified email on record */ }
  return res.json();
}

// Wire up: run handleCallback() on /callback, login() on a button click.
handleCallback().then((tokens) => {
  if (tokens) callApi(tokens.access_token).then((u) => console.log('user:', u));
});
```

> **Security notes.** Always validate `state` on return (CSRF). Keep the
> `code_verifier` out of the URL and in `sessionStorage`. For production SPAs,
> prefer storing tokens in memory and renewing via the
> [`refresh_token` grant](/integrate/oauth-flow/#refresh-token-rotation) over persisting
> long-lived tokens.

---

## See also

- [API Reference](/integrate/api-reference/) — full endpoint contracts.
- [OAuth 2.1 Flow](/integrate/oauth-flow/) — protocol walkthrough with `curl`.
- [`memory-mcp` example](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/examples/memory-mcp/server.ts) —
  a runnable resource server protected by `@qauth-labs/resource-guard`.
- [SDKs](/sdks/) — the SDK guides, and [Raw HTTP](/sdks/raw-http/) for the rules in any language.
