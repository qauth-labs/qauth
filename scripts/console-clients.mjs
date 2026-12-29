#!/usr/bin/env node
/**
 * Makes the clients of the account console and the admin console (#1601;
 * operate/consoles in the docs): a P-256 key pair for each, and the seed
 * manifest that registers both at the operator's realm.
 *
 * - stdout gets two `.env` lines and nothing else, each with a console's
 *   private key as one JWK: `ACCOUNT_CONSOLE_CLIENT_KEY` and
 *   `ADMIN_CONSOLE_CLIENT_KEY`, which docker-compose.consoles.yml mounts into
 *   the consoles as Compose secrets. Append them to `.env`, and keep that file
 *   to yourself: whoever holds a key signs in as that console.
 * - the manifest gets the public halves. `seed-oauth-clients.js --sync` of the
 *   auth-server image writes the two clients from it.
 *
 * It needs nothing but Node, so it runs inside the auth-server container,
 * read from stdin, on a machine that has Docker alone:
 *
 *   docker compose exec -T auth-server node --input-type=module - \
 *     --admin-url http://localhost:3004 --account-url http://127.0.0.1:3003 \
 *     --manifest /tmp/console-clients.json < scripts/console-clients.mjs >> .env
 *
 * Usage:
 *
 *   --admin-url    the admin console's public origin (ADMIN_CONSOLE_URL)
 *   --account-url  the account console's public origin (ACCOUNT_CONSOLE_URL)
 *   --manifest     the file to write the seed manifest to
 *   --realm        the realm both consoles sign in at (default: master)
 *
 * Exit codes: 0 done, 2 the arguments are wrong. Every run makes new keys:
 * the last line of a name in `.env` counts, so seed the new manifest too.
 */
import { randomUUID, webcrypto } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';

/** A console's origin: `https`, or `http` on this machine's loopback, with no path. */
function consoleOrigin(option, value) {
  const url = URL.canParse(value ?? '') ? new URL(value) : undefined;
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(
    url?.hostname ?? ''
  );
  const secure =
    url?.protocol === 'https:' || (url?.protocol === 'http:' && loopback);
  if (!secure || url.href !== `${url.origin}/`) {
    throw new Error(
      `--${option} must be the console's origin: https, or http on localhost or 127.0.0.1, with no path.`
    );
  }
  return url.origin;
}

/** A new P-256 key pair as two JWKs, each with the `alg` the console signs with. */
async function keyPair() {
  const pair = await webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const { kty, crv, x, y, d } = await webcrypto.subtle.exportKey(
    'jwk',
    pair.privateKey
  );
  const publicJwk = {
    kty,
    crv,
    x,
    y,
    alg: 'ES256',
    use: 'sig',
    kid: randomUUID(),
  };
  return { publicJwk, privateJwk: { ...publicJwk, d } };
}

/** What both consoles' clients share: they sign people in with a key, never a secret. */
const signInClient = (origin, publicJwk) => ({
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  redirect_uris: [`${origin}/auth/callback`],
  post_logout_redirect_uris: [`${origin}/signed-out`],
  require_pkce: true,
  token_endpoint_auth_method: 'private_key_jwt',
  jwks: { keys: [publicJwk] },
});

/**
 * Where the realm tells the admin console that a session it signed in has
 * ended (OpenID Connect Back-Channel Logout 1.0). The realm calls `https`
 * alone, so a console on this machine's loopback registers none.
 */
const backchannelLogout = (origin) =>
  origin.startsWith('https:')
    ? {
        backchannel_logout_uri: `${origin}/auth/backchannel-logout`,
        backchannel_logout_session_required: true,
      }
    : {};

async function main(args) {
  const { values } = parseArgs({
    args,
    options: {
      'admin-url': { type: 'string' },
      'account-url': { type: 'string' },
      manifest: { type: 'string' },
      realm: { type: 'string', default: 'master' },
    },
  });
  const adminOrigin = consoleOrigin('admin-url', values['admin-url']);
  const accountOrigin = consoleOrigin('account-url', values['account-url']);
  if (!values.manifest)
    throw new Error('--manifest must name the file to write.');

  const admin = await keyPair();
  const account = await keyPair();
  const manifest = {
    realm: values.realm,
    clients: [
      {
        client_id: 'admin-console',
        name: 'Admin console',
        ...signInClient(adminOrigin, admin.publicJwk),
        ...backchannelLogout(adminOrigin),
        audience: ['urn:qauth:aud:admin:v1-rc.0'],
        scopes: [
          'openid',
          'qauth:admin:read',
          'qauth:admin:write',
          'qauth:admin:security',
        ],
      },
      {
        client_id: 'account-console',
        name: 'Account console',
        ...signInClient(accountOrigin, account.publicJwk),
        audience: ['urn:qauth:aud:account:v1-rc.1'],
        scopes: ['openid', 'qauth:account:read', 'qauth:account:write'],
        first_party_profile: 'web_redirect',
        first_party_reason:
          "QAuth's account console: the web front-end where this deployment's people manage their own accounts.",
      },
    ],
  };
  writeFileSync(values.manifest, `${JSON.stringify(manifest, null, 2)}\n`);
  // Single quotes: Compose takes the value as it stands, and base64url, a UUID
  // and JSON hold no single quote.
  process.stdout.write(
    `ACCOUNT_CONSOLE_CLIENT_KEY='${JSON.stringify(account.privateJwk)}'\n` +
      `ADMIN_CONSOLE_CLIENT_KEY='${JSON.stringify(admin.privateJwk)}'\n`
  );
}

main(process.argv.slice(2)).catch((error) => {
  process.stderr.write(`console-clients: ${error.message}\n`);
  process.exitCode = 2;
});
