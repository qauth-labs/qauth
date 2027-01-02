/**
 * The Example Host's API, without a socket: a request in, an answer out. The
 * contract kit runs the adapter on it in one process, and `server.ts` serves it.
 */
import { verify } from 'node:crypto';

import {
  type Account,
  type App,
  type ExampleHost,
  HostError,
  type Installation,
  type TokenRequest,
} from './host.ts';

/** One request to the host. */
export interface HostRequest {
  readonly method: string;
  /** The path with its query. */
  readonly path: string;
  /** Lower-case names. */
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly body: Buffer;
}

/** The host's answer to one. */
export interface HostAnswer {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
}

/** An app's assertion lives this long at most, and may be this much ahead. */
const MAX_ASSERTION_SECONDS = 600;
const CLOCK_SKEW_SECONDS = 60;

/** Node has had it since 21; the ES2022 library does not declare it. */
const { rawJSON } = JSON as unknown as {
  readonly rawJSON: (text: string) => unknown;
};

/** An id as the JSON number with these digits. */
export const numeric = (id: string) => rawJSON(id);

/** The host's JSON answer, or an answer without a body. */
export function json(
  status: number,
  value?: unknown,
  headers: Readonly<Record<string, string>> = {}
): HostAnswer {
  return {
    status,
    headers: { 'content-type': 'application/json', ...headers },
    body: new TextEncoder().encode(
      value === undefined ? '' : JSON.stringify(value)
    ),
  };
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The members of a JSON object, each number as its text, or the host's refusal. */
export function readObject(
  text: string,
  refusal = 400
): Readonly<Record<string, unknown>> {
  const digits = (_key: string, value: unknown, from?: { source?: string }) =>
    typeof value === 'number' ? from?.source : value;
  let value: unknown;
  try {
    value = JSON.parse(text, digits);
  } catch {
    value = undefined;
  }
  if (!isObject(value)) throw new HostError(refusal, 'this is no JSON object');
  return value;
}

const shownAccount = ({ id, login }: Account) => ({ id: numeric(id), login });

/**
 * What the API answers, or `undefined` where it stays silent.
 *
 * Every route but the token's own takes an app's assertion, and shows that app
 * what is its own.
 */
export function answerApi(
  host: ExampleHost,
  request: HostRequest
): HostAnswer | undefined {
  const { fault } = host;
  if (fault?.kind === 'silent') return undefined;
  if (fault?.kind === 'not-found') return json(404);
  if (fault?.kind === 'forbidden') return json(403);
  // As hosts do that have no status of its own for it.
  if (fault?.kind === 'rate-limited')
    return json(403, undefined, { 'retry-after': '60' });

  try {
    return route(host, request);
  } catch (error) {
    if (!(error instanceof HostError)) throw error;
    return json(error.status, { message: error.message });
  }
}

function route(host: ExampleHost, request: HostRequest): HostAnswer {
  const { pathname, searchParams } = new URL(request.path, 'https://host');
  const call = `${request.method} ${pathname}`;
  const bearer = /^Bearer (\S+)$/.exec(request.headers['authorization'] ?? '');
  const proof = bearer?.[1] ?? '';

  if (call === 'DELETE /api/token') {
    const token = host.findToken(proof);
    if (token === undefined) return json(401);
    host.deleteToken(token);
    return json(204);
  }

  const app = appOf(host, proof);
  if (app === undefined) return json(401);
  const match = (pattern: RegExp) =>
    pattern.exec(call)?.slice(1).map(decodeURIComponent);

  if (call === 'GET /api/app') {
    const { id, name, bot } = app;
    return json(200, {
      id: numeric(id),
      name,
      bot: { ...shownAccount(bot), email: bot.email },
    });
  }

  const [login] = match(/^GET \/api\/accounts\/by-login\/([^/]+)$/) ?? [];
  if (login !== undefined) {
    const found = host.findAccount(login);
    if (found?.isFormer === true)
      return movedTo(`/api/accounts/by-id/${found.account.id}`);
    return found ? json(200, shownAccount(found.account)) : json(404);
  }
  const [accountId] = match(/^GET \/api\/accounts\/by-id\/(\d+)$/) ?? [];
  if (accountId !== undefined) {
    const account = host.accounts.get(accountId);
    return account ? json(200, shownAccount(account)) : json(404);
  }

  const [owner, name] =
    match(/^GET \/api\/repositories\/([^/]+)\/([^/]+)\/installation$/) ?? [];
  if (owner !== undefined && name !== undefined) {
    const found = host.findRepository(owner, name);
    if (found?.isFormer === true)
      return movedTo(`/api/repositories/${found.repository.id}/installation`);
    return installationAt(host, app, found?.repository.id);
  }
  const [repositoryId] =
    match(/^GET \/api\/repositories\/(\d+)\/installation$/) ?? [];
  if (repositoryId !== undefined)
    return installationAt(host, app, repositoryId);

  const own = [...host.installations.values()].filter(
    (installation) => installation.app === app
  );
  if (call === 'GET /api/installations')
    return installationsPage(own, searchParams.get('after') ?? '0');

  const [removed] = match(/^DELETE \/api\/installations\/(\d+)$/) ?? [];
  if (removed !== undefined) {
    if (!own.some(({ id }) => id === removed)) return json(404);
    host.installations.delete(removed);
    return json(204);
  }

  const [installationId] =
    match(/^POST \/api\/installations\/(\d+)\/tokens$/) ?? [];
  const installation = own.find(({ id }) => id === installationId);
  return installation === undefined
    ? json(404)
    : tokenFor(host, installation, request.body);
}

const movedTo = (location: string) => json(301, undefined, { location });

/** The installation through which `app` reaches a repository. */
function installationAt(
  host: ExampleHost,
  app: App,
  repositoryId: string | undefined
): HostAnswer {
  const repository = host.repositories.get(repositoryId ?? '');
  const installation = [...host.installations.values()].find(
    (one) => one.app === app && one.account === repository?.account
  );
  if (repository === undefined || installation === undefined) return json(404);
  return json(200, {
    id: numeric(installation.id),
    account: shownAccount(installation.account),
    repository: { id: numeric(repository.id), name: repository.name },
  });
}

/**
 * The installation after the one with the id `after`: with one on a page, the
 * shortest list with a second page has two.
 */
function installationsPage(
  own: readonly Installation[],
  after: string
): HostAnswer {
  const left = own.filter(({ id }) => BigInt(id) > BigInt(after));
  return json(200, {
    installations: left.slice(0, 1).map(({ id, account }) => ({
      id: numeric(id),
      account: shownAccount(account),
    })),
    is_last: left.length <= 1,
  });
}

/** What a request for a token names, as the host reads it. */
export function readTokenRequest(body: string): TokenRequest {
  const { repository_ids: ids, permissions } = readObject(body);
  const isText = (value: unknown) => typeof value === 'string';
  if (ids !== undefined && !(Array.isArray(ids) && ids.every(isText)))
    throw new HostError(400, 'repository_ids is a list of ids');
  if (
    permissions !== undefined &&
    !(isObject(permissions) && Object.values(permissions).every(isText))
  ) {
    throw new HostError(400, 'permissions names a level for each permission');
  }
  return {
    repositoryIds: ids as readonly string[] | undefined,
    permissions: permissions as Record<string, string> | undefined,
  };
}

function tokenFor(
  host: ExampleHost,
  installation: Installation,
  body: Buffer
): HostAnswer {
  const asked = readTokenRequest(body.toString('utf8'));
  const token = host.makeToken(installation, asked);
  const { login, email } = installation.app.bot;
  return json(201, {
    token: token.value,
    expires_at: new Date(token.expiresAt).toISOString(),
    author: { login, email },
    ...(host.fault?.kind === 'without-lists'
      ? {}
      : {
          repository_ids: [...token.repositoryIds].map(numeric),
          permissions: token.permissions,
        }),
  });
}

/**
 * The app an assertion speaks for: a JWT its key signed with RS256, for at most
 * ten minutes. `undefined` for anything else.
 */
function appOf(host: ExampleHost, assertion: string): App | undefined {
  const [header = '', claims = '', signature = '', ...rest] =
    assertion.split('.');
  if (signature === '' || rest.length > 0) return undefined;
  const part = (text: string) =>
    readObject(Buffer.from(text, 'base64url').toString('utf8'), 401);
  const { iss, iat, exp } = part(claims);
  const app = host.apps.get(String(iss));
  const now = host.now() / 1000;
  const isCurrent =
    Number(iat) <= now + CLOCK_SKEW_SECONDS &&
    Number(exp) > now &&
    Number(exp) - Number(iat) <= MAX_ASSERTION_SECONDS;
  const isSigned =
    app !== undefined &&
    part(header)['alg'] === 'RS256' &&
    verify(
      'sha256',
      Buffer.from(`${header}.${claims}`),
      app.publicKey,
      Buffer.from(signature, 'base64url')
    );
  return isCurrent && isSigned ? app : undefined;
}
