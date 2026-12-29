#!/usr/bin/env node
/**
 * What a token carries, for the bindings under graphs/ (#568): a binding runs it as an event and holds
 * what it prints. A replay reads the token endpoint's answer, not the claims inside the token.
 *
 *   token-claims.mjs code <issuer> <claim>…       the access token of a public client, for a code
 *   token-claims.mjs userinfo <issuer> <claim>…   the userinfo answer for that access token
 *   token-claims.mjs client <issuer> <claim>…     the access token of a client that acts as itself
 *     --client=<client_id> --redirect-uri=<uri> --code=<code> --verifier=<PKCE verifier>
 *     --scope=<scope>                      what the client that acts as itself asks for
 *     --secret-of=<client_id>:<variable>   the client that acts as itself, and the environment variable
 *                                          its secret is read from, so that it is on no command line
 *
 * It prints one line: the status, then each claim as `<name>=<JSON>`, or `<name>=absent`. An answer
 * that is no success is its status and its `error`. The signature is not checked here: the token came
 * from the issuer itself, and the flows of the grants hold that.
 */
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const KINDS = ['code', 'userinfo', 'client'];

/** The claims of a JWT, unverified. */
function claimsOf(token) {
  const claims = JSON.parse(
    Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')
  );
  // One audience may be a text or a list of one: it is a list here
  return { ...claims, aud: [claims.aud].flat() };
}

/** The line for an answer: its status, and the claims asked for. */
export function lineOf(status, claims, names) {
  const said = names.map((name) =>
    Object.hasOwn(claims, name)
      ? `${name}=${JSON.stringify(claims[name])}`
      : `${name}=absent`
  );
  return [status, ...said].join(' ');
}

const send = (url, init) =>
  fetch(url, { ...init, signal: AbortSignal.timeout(30_000) });

function basic(of) {
  const [clientId, variable] = of.split(':');
  const secret = process.env[variable];
  if (!secret) throw new Error(`${variable} is not set in the environment`);
  const pair = [clientId, secret]
    .map((part) => encodeURIComponent(part))
    .join(':');
  return `Basic ${Buffer.from(pair).toString('base64')}`;
}

async function answer(kind, issuer, names, options) {
  const granted = await send(new URL('/oauth/token', issuer), {
    method: 'POST',
    headers:
      kind === 'client' ? { Authorization: basic(options['secret-of']) } : {},
    body: new URLSearchParams(
      kind === 'client'
        ? { grant_type: 'client_credentials', scope: options.scope }
        : {
            grant_type: 'authorization_code',
            client_id: options.client,
            redirect_uri: options['redirect-uri'],
            code: options.code,
            code_verifier: options.verifier,
          }
    ),
  });
  const body = await granted.json();
  if (!granted.ok) return `${granted.status} ${body.error}`;
  if (kind !== 'userinfo')
    return lineOf(granted.status, claimsOf(body.access_token), names);
  const told = await send(new URL('/oauth/userinfo', issuer), {
    headers: { Authorization: `Bearer ${body.access_token}` },
  });
  const claims = await told.json();
  return told.ok
    ? lineOf(told.status, claims, names)
    : `${told.status} ${claims.error}`;
}

async function main(args) {
  const option = { type: 'string', default: '' };
  const { positionals, values } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      client: option,
      'redirect-uri': option,
      code: option,
      verifier: option,
      scope: option,
      'secret-of': option,
    },
  });
  const [kind, issuer, ...names] = positionals;
  if (!KINDS.includes(kind) || names.length === 0) {
    throw new Error(
      `${KINDS.join('|')} <issuer> <claim>… (its options: see the file)`
    );
  }
  process.stdout.write(`${await answer(kind, issuer, names, values)}\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    console.error(`token-claims: ${error.message}`);
    process.exitCode = 1;
  }
}
