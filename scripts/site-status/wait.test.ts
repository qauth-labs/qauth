/**
 * The wait for the site after a release (`wait.mts`), against a server on this
 * machine and with short times, and what `site-rebuild.yml` makes of it.
 */
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import type { RequestListener, Server } from 'node:http';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';

import { afterEach, describe, expect, it } from 'vitest';

import { jobCondition } from '../release-images/lib.mjs';
import { failureMessage, waitForSite } from './wait.mts';

const servers: Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map((server) => {
      server.closeAllConnections();
      return new Promise((closed) => server.close(closed));
    })
  );
});

/** Starts a server and returns the feed's address on it. */
async function site(answer: RequestListener): Promise<string> {
  const server = createServer(answer);
  servers.push(server);
  await new Promise<void>((listening) =>
    server.listen(0, '127.0.0.1', listening)
  );
  const { port } = server.address() as AddressInfo;
  return `http://127.0.0.1:${port}/qauth-status.json`;
}

const feed = (version: string) =>
  JSON.stringify({ format: 'qauth-status/1-rc.0', version, features: [] });

/**
 * Waits for 0.4.1 with short times, and returns the last answer. A request has
 * its usual time unless the server never answers, so a slow machine changes no
 * result.
 */
const wait = (
  address: string,
  times: { limitMs?: number; requestTimeoutMs?: number } = {}
) =>
  waitForSite({
    version: '0.4.1',
    address,
    limitMs: 200,
    pauseMs: 20,
    ...times,
  });

const message = (
  answer: Awaited<ReturnType<typeof waitForSite>>,
  address: string
) => failureMessage(answer, { version: '0.4.1', address });

describe('waitForSite', () => {
  it('ends as soon as the site shows the release', async () => {
    let requests = 0;
    const address = await site((_request, response) => {
      requests += 1;
      response.end(feed(requests < 3 ? '0.4.0' : '0.4.1'));
    });

    expect(await wait(address, { limitMs: 30_000 })).toEqual({
      version: '0.4.1',
    });
    expect(requests).toBe(3);
  });

  it('gives up at its limit while the site keeps the release before, and names that one', async () => {
    const address = await site((_request, response) => {
      response.end(feed('0.4.0'));
    });

    const answer = await wait(address);
    expect(answer).toEqual({ version: '0.4.0' });
    expect(message(answer, address)).toMatch(
      /still shows release 0\.4\.0, not 0\.4\.1\. Look at the site's latest build and add the text it misses, then run this job again/
    );
  });

  // The format of the release before may be one this commit no longer knows.
  it('reads the version of a feed in another format', async () => {
    const address = await site((_request, response) => {
      response.end('{"format":"qauth-status/0","version":"0.4.0"}');
    });
    expect(await wait(address)).toEqual({ version: '0.4.0' });
  });

  it.each<[string, RequestListener, RegExp, number?]>([
    [
      'a 404',
      (_request, response) => {
        response.writeHead(404).end(feed('0.4.1'));
      },
      /answers 404/,
    ],
    [
      'a page that is not JSON',
      (_request, response) => {
        response.end('<!doctype html><title>QAuth 0.4.1</title>');
      },
      /answers with no feed that names a version/,
    ],
    [
      'JSON with no version',
      (_request, response) => {
        response.end('null');
      },
      /answers with no feed that names a version/,
    ],
    [
      'a version that is none',
      (_request, response) => {
        response.end(feed('0.4.1\n::error::forged'));
      },
      /answers with no feed that names a version/,
    ],
    [
      'a server that does not answer',
      () => undefined,
      /does not answer \(TimeoutError\)/,
      200,
    ],
    [
      'an answer that never ends',
      (_request, response) => {
        response.write('{"version":');
      },
      /does not answer \(TimeoutError\)/,
      200,
    ],
    [
      'a redirect that never ends',
      (_request, response) => {
        response.writeHead(302, { location: '/qauth-status.json' }).end();
      },
      /redirects too often/,
    ],
  ])(
    'ends with "does not say which release it shows" for %s',
    async (_case, answers, problem, requestTimeoutMs) => {
      const address = await site(answers);
      const text = message(await wait(address, { requestTimeoutMs }), address);
      expect(text).toContain('does not say which release it shows');
      expect(text).toMatch(problem);
      expect(text).toContain("Look at the site's latest build");
      expect(text).not.toContain('\n');
    }
  );

  it('says the same when nothing listens there', async () => {
    const address = await site(() => undefined);
    await new Promise((closed) => servers.pop()?.close(closed));
    expect(message(await wait(address), address)).toMatch(
      /does not say which release it shows.*does not answer \(ECONNREFUSED\)/
    );
  });

  it('follows a redirect on the site, and none to another host', async () => {
    let asked = false;
    const elsewhere = await site((_request, response) => {
      asked = true;
      response.end(feed('0.4.1'));
    });
    const redirecting = await site((_request, response) => {
      response.writeHead(302, { location: elsewhere }).end();
    });
    expect(message(await wait(redirecting), redirecting)).toMatch(
      /does not say which release it shows.*redirects to another host/
    );
    expect(asked).toBe(false);

    const moved = await site((request, response) => {
      if (request.url === '/feed.json') response.end(feed('0.4.1'));
      else response.writeHead(301, { location: '/feed.json' }).end();
    });
    expect(await wait(moved)).toEqual({ version: '0.4.1' });
  });

  it('asks past every cache', async () => {
    let cacheControl: string | undefined;
    const address = await site((request, response) => {
      cacheControl = request.headers['cache-control'];
      response.end(feed('0.4.1'));
    });
    await wait(address);
    expect(cacheControl).toBe('no-cache');
  });
});

describe('wait.mts', () => {
  const run = (...args: string[]) =>
    new Promise<{ code: unknown; stdout: string; stderr: string }>((ended) => {
      execFile(
        process.execPath,
        [join(import.meta.dirname, 'wait.mts'), ...args],
        { env: { ...process.env, NODE_OPTIONS: '' } },
        (error, stdout, stderr) =>
          ended({ code: error ? error.code : 0, stdout, stderr })
      );
    });

  it('is green once the site shows the release', async () => {
    const address = await site((_request, response) => {
      response.end(feed('0.4.1'));
    });
    expect(await run('0.4.1', address, '30', '0.02')).toEqual({
      code: 0,
      stdout: `${new URL(address).host} shows 0.4.1.\n`,
      stderr: '',
    });
  });

  it('is red with one error annotation when the site keeps the release before', async () => {
    const address = await site((_request, response) => {
      response.end(feed('0.4.0'));
    });
    const { code, stdout, stderr } = await run('0.4.1', address, '0.2', '0.02');
    expect(code).toBe(1);
    // Said once, not with every request.
    expect(stdout).toBe(`waiting for 0.4.1: ${address} names 0.4.0\n`);
    expect(stderr).toMatch(/^::error::.* still shows release 0\.4\.0, .*\n$/);
  });

  it.each([
    [[]],
    [['v0.4.1', 'http://127.0.0.1/', '1', '1']],
    [['0.4.1', 'qauth.dev', '1', '1']],
    [['0.4.1', 'http://127.0.0.1/', 'soon', '1']],
    [['0.4.1', 'http://127.0.0.1/', '1', '0']],
    [['0.4.1', 'http://127.0.0.1/', '1']],
  ])('refuses the arguments %j', async (args) => {
    expect(await run(...args)).toMatchObject({ code: 2, stdout: '' });
  });
});

describe('site-rebuild.yml', () => {
  const workflow = readFileSync(
    join(import.meta.dirname, '../../.github/workflows/site-rebuild.yml'),
    'utf8'
  );

  it('neither rebuilds nor waits for a release candidate', () => {
    const runs = (prerelease: boolean) =>
      runInNewContext(
        jobCondition(workflow, 'rebuild').replace(/^\$\{\{(.*)\}\}$/, '$1'),
        { github: { event: { release: { prerelease } } } }
      );
    expect(runs(false)).toBe(true);
    expect(runs(true)).toBe(false);
    // Both are steps of the one job the condition is on.
    expect(workflow.match(/^ {4}runs-on:/gm)).toHaveLength(1);
    expect(workflow.indexOf('"$SITE_BUILD_HOOK" >')).toBeGreaterThan(0);
    expect(workflow.indexOf('site-status/wait.mts "')).toBeGreaterThan(
      workflow.indexOf('"$SITE_BUILD_HOOK" >')
    );
  });
});
