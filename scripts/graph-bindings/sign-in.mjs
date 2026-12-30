#!/usr/bin/env node
/**
 * Signs an account in as a browser would, for the bindings under graphs/ (#565, #568): a binding runs
 * it and keeps what it prints.
 *
 *   sign-in.mjs session <issuer> <email> <password> <client_id> <redirect_uri>
 *     the value of the session cookie, `__Host-qauth_session`.
 *   sign-in.mjs token <issuer> <email> <password> <client_id> <redirect_uri> --scope=<scope>
 *     [--resource=<uri>] [--dpop] [--code-twice]
 *     an access token of a public client, once the account agreed to the scopes: bound to a new DPoP
 *     key with --dpop, and with --code-twice revoked again, since its code was used a second time.
 *
 * This is one command and not a row of requests in the binding because of where each of them runs:
 * delurio's engine sends a binding's requests, here or at delur.io, and its commands run on this
 * machine and are not told what the engine kept of an answer. The id of an interaction is in the path of a
 * `Location` and the code is in a URL inside a JSON answer. No `keep` reads a part of either, so
 * every way there goes through a command that would need what the engine kept.
 */
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
} from 'node:crypto';
import { parseArgs } from 'node:util';

const SESSION = '__Host-qauth_session';
const USAGE =
  'session|token <issuer> <email> <password> <client_id> <redirect_uri> [--scope=…] [--resource=…] [--dpop] [--code-twice]';

/** A browser as far as the sign-in needs one: it keeps the cookies and follows nothing by itself. */
function browser(issuer) {
  const cookies = new Map();
  const send = async (path, { headers = {}, ...init } = {}) => {
    const url = new URL(path, issuer);
    const cookie = [...cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
    const response = await fetch(url, {
      ...init,
      headers: { ...headers, ...(cookie === '' ? {} : { Cookie: cookie }) },
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
    });
    for (const set of response.headers.getSetCookie()) {
      const [, name, value] = /^([^=]+)=([^;]*)/.exec(set) ?? [];
      if (name !== undefined) cookies.set(name, value);
    }
    if (response.status < 400) return response;
    const { error, code } = await response.json().catch(() => ({}));
    const why = [response.status, error ?? code].filter(Boolean).join(' ');
    throw new Error(`${init.method ?? 'GET'} ${url.pathname} answered ${why}`);
  };
  return { cookies, send };
}

/** What the account answers to each step, by the step's name. */
const answersOf = ({ email, password }) => ({
  'urn:qauth:ia:identifier:v1-rc.0': { login_hint: email },
  'urn:qauth:ia:password:v1-rc.0': { password },
  'urn:qauth:ia:consent:v1-rc.0': { decision: 'allow', remember: false },
});

/**
 * Answers the steps from `location` on, until `done` or an address that is no interaction. A step
 * asked twice ends it: the server did not take the answer, a wrong password for one.
 */
async function answerFrom(location, { issuer, send, account, done }) {
  const answers = answersOf(account);
  const taken = new Set();
  let at = new URL(location, issuer);
  while (!done()) {
    const [, id] = /^\/ui\/interaction\/([\w-]+)$/.exec(at.pathname) ?? [];
    if (id === undefined || at.origin !== new URL(issuer).origin) return at;
    const asked = await (await send(`/interaction/v1-rc.0/${id}`)).json();
    if (!Object.hasOwn(answers, asked.step))
      throw new Error(`no answer to the step ${asked.step}`);
    if (taken.has(asked.step))
      throw new Error(`the server asked for ${asked.step} again`);
    taken.add(asked.step);
    const answered = await send(`/interaction/v1-rc.0/${id}/answer`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: new URL(issuer).origin,
        'Sec-Fetch-Site': 'same-origin',
      },
      body: JSON.stringify({
        type: asked.step,
        csrf: asked.csrf,
        ...answers[asked.step],
      }),
    });
    const { location: next } = await answered.json();
    if (next !== undefined) at = new URL(next, issuer);
  }
  return at;
}

/** A DPoP proof (RFC 9449 §4.2) of a new key, for a POST to `url`. */
function proofFor(url) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: publicKey.export({ format: 'jwk' }),
  };
  const claims = {
    htm: 'POST',
    htu: String(url),
    iat: Math.floor(Date.now() / 1000),
    jti: randomUUID(),
  };
  const signed = [header, claims]
    .map((part) => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.');
  const key = { key: privateKey, dsaEncoding: 'ieee-p1363' };
  return `${signed}.${sign('sha256', Buffer.from(signed), key).toString('base64url')}`;
}

async function signIn(
  kind,
  [issuer, email, password, clientId, redirectUri],
  options
) {
  const { cookies, send } = browser(issuer);
  const verifier = randomBytes(32).toString('base64url');
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: options.scope,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
    ...(options.resource === undefined ? {} : { resource: options.resource }),
  });
  const authorized = await send(`/oauth/authorize?${query}`);
  const back = await answerFrom(authorized.headers.get('location') ?? '/', {
    issuer,
    send,
    account: { email, password },
    done: () => kind === 'session' && cookies.has(SESSION),
  });
  if (kind === 'session') {
    if (!cookies.has(SESSION)) throw new Error('the server opened no session');
    return cookies.get(SESSION);
  }

  const code = back.searchParams.get('code');
  if (code === null) {
    throw new Error(
      `the client was sent ${back.searchParams.get('error') ?? 'no code'}`
    );
  }
  const redeem = () =>
    send('/oauth/token', {
      method: 'POST',
      headers: options.dpop
        ? { DPoP: proofFor(new URL('/oauth/token', issuer)) }
        : {},
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: verifier,
      }),
    });
  const { access_token: token } = await (await redeem()).json();
  if (typeof token !== 'string')
    throw new Error('the token endpoint gave no access token');
  if (options['code-twice']) {
    const again = await redeem().then(
      () => 'taken',
      (error) => error.message
    );
    if (!again.endsWith(' 400 invalid_grant'))
      throw new Error(`the used code was ${again}`);
  }
  return token;
}

try {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      scope: { type: 'string', default: 'openid profile' },
      resource: { type: 'string' },
      dpop: { type: 'boolean', default: false },
      'code-twice': { type: 'boolean', default: false },
    },
  });
  const [kind, ...account] = positionals;
  if (!['session', 'token'].includes(kind) || account.length !== 5)
    throw new Error(USAGE);
  process.stdout.write(await signIn(kind, account, values));
} catch (error) {
  console.error(`sign-in: ${error.message}`);
  process.exitCode = 1;
}
