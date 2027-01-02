/**
 * `git` over https on the Example Host, with its tokens: each repository at
 * `/<account>/<name>.git`. The protocol is that of `git http-backend`, the
 * server half that comes with `git`; here is only who may do what.
 */
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { buffer, text } from 'node:stream/consumers';

import { type HostAnswer, type HostRequest, json } from './api.ts';
import type { ExampleHost, Repository } from './host.ts';

/** The user name a token goes with, as the password. */
const GIT_USERNAME = 'app-token';

const GIT_PATH = /^\/([^/]+)\/([^/]+)\.git(\/[^?]*)(?:\?(.*))?$/;

/** Nothing of the environment but the path: no configuration of whoever runs it. */
const ENVIRONMENT = {
  PATH: process.env['PATH'] ?? '',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
};

/** Whether `path` is one that {@link gitOf} answers. */
export const isGitPath = (path: string) => GIT_PATH.test(path);

/** The answers of `git`, for repositories it keeps in `directory`. */
export function gitOf(host: ExampleHost, directory: string) {
  const made = new Map<string, Promise<void>>();
  return async (request: HostRequest): Promise<HostAnswer> => {
    const [, login = '', name = '', rest = '', query = ''] =
      GIT_PATH.exec(request.path) ?? [];
    const token = tokenOf(host, request);
    if (token === undefined) {
      return json(401, undefined, {
        'www-authenticate': 'Basic realm="Example Host"',
      });
    }
    const found = host.findRepository(login, name);
    const level = token.permissions['sources'];
    // What a token does not reach is not there, as the API says it.
    if (
      found === undefined ||
      level === undefined ||
      !token.repositoryIds.has(found.repository.id)
    ) {
      return json(404);
    }
    const { repository } = found;
    if (found.isFormer) {
      const now = `/${repository.account.login}/${repository.name}.git${rest}`;
      return json(301, undefined, {
        location: query === '' ? now : `${now}?${query}`,
      });
    }

    const ready =
      made.get(repository.id) ?? createRepository(directory, repository);
    made.set(repository.id, ready);
    await ready;
    return answerOf(
      await git(['http-backend'], request.body, {
        GIT_PROJECT_ROOT: directory,
        GIT_HTTP_EXPORT_ALL: '1',
        PATH_INFO: `/${repository.id}${rest}`,
        QUERY_STRING: query,
        REQUEST_METHOD: request.method,
        CONTENT_TYPE: request.headers['content-type'] ?? '',
        CONTENT_LENGTH: String(request.body.length),
        HTTP_CONTENT_ENCODING: request.headers['content-encoding'] ?? '',
        // It takes a push only of somebody it has a name for.
        ...(level === 'write' ? { REMOTE_USER: GIT_USERNAME } : {}),
      })
    );
  };
}

function tokenOf(host: ExampleHost, { headers }: HostRequest) {
  const [, encoded = ''] =
    /^Basic (\S+)$/.exec(headers['authorization'] ?? '') ?? [];
  const [user, password = ''] = Buffer.from(encoded, 'base64')
    .toString('utf8')
    .split(':');
  return user === GIT_USERNAME ? host.findToken(password) : undefined;
}

/** A repository with one commit on `main`, which a clone can show. */
async function createRepository(
  directory: string,
  { id, name }: Repository
): Promise<void> {
  const path = join(directory, id);
  await git(['init', '--quiet', '--bare', '--initial-branch=main', path]);
  const readme = `# ${name}\n`;
  const commit = [
    'commit refs/heads/main',
    'committer Example Host <host@code.example> 0 +0000',
    'data 12',
    'First commit',
    'M 644 inline README.md',
    `data ${Buffer.byteLength(readme)}`,
    readme,
  ].join('\n');
  await git(['-C', path, 'fast-import', '--quiet'], Buffer.from(commit));
}

/** What `git` writes to its standard output. */
async function git(
  args: readonly string[],
  input: Uint8Array = new Uint8Array(),
  environment: Readonly<Record<string, string>> = {}
): Promise<Buffer> {
  const child = spawn('git', args, {
    env: { ...ENVIRONMENT, ...environment },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  // `git` may end before it has read all of its input, and says why itself.
  child.stdin.on('error', () => undefined);
  child.stdin.end(input);
  const [output, problem, [code]] = await Promise.all([
    buffer(child.stdout),
    text(child.stderr),
    once(child, 'close') as Promise<[number | null]>,
  ]);
  if (code !== 0)
    throw new Error(`git ${args.join(' ')} ended with ${code}: ${problem}`);
  return output;
}

/** The answer in the output of a CGI program: header lines, an empty line, the body. */
function answerOf(output: Buffer): HostAnswer {
  const end = output.indexOf('\r\n\r\n');
  const { status = '200', ...headers } = Object.fromEntries(
    output
      .subarray(0, end)
      .toString('latin1')
      .split('\r\n')
      .map((line) => {
        const colon = line.indexOf(':');
        return [
          line.slice(0, colon).toLowerCase(),
          line.slice(colon + 1).trim(),
        ];
      })
  ) as Record<string, string>;
  return {
    status: Number.parseInt(status, 10),
    headers,
    body: output.subarray(end + 4),
  };
}
