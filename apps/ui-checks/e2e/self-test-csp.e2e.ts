import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import { expect, test } from '@playwright/test';

import { describeViolations, watchPolicy } from '../src/csp.js';

/**
 * The `csp` suite's own test (#618): on pages served under the reference proxy's policy, the
 * watch reports an inline script, an inline style, a script of another origin and a script
 * error, and nothing on a page that keeps to the policy.
 */
const POLICY =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'";

const PAGES: Record<string, { type: string; body: string }> = {
  '/clean': {
    type: 'text/html; charset=utf-8',
    body: '<!DOCTYPE html><html lang="en"><head><title>Clean</title><script src="/ok.js"></script></head><body><h1>Clean</h1></body></html>',
  },
  '/ok.js': {
    type: 'text/javascript',
    body: 'document.documentElement.dataset.ran = "yes";',
  },
  '/defects': {
    type: 'text/html; charset=utf-8',
    body:
      '<!DOCTYPE html><html lang="en"><head><title>Defects</title>' +
      '<script>document.title = "inline";</script>' +
      '<script src="http://third-party.test/x.js"></script></head>' +
      '<body><h1 style="color: red">Defects</h1></body></html>',
  },
  '/throws': {
    type: 'text/html; charset=utf-8',
    body: '<!DOCTYPE html><html lang="en"><head><title>Throws</title><script src="/throw.js"></script></head><body></body></html>',
  },
  '/throw.js': {
    type: 'text/javascript',
    body: 'throw new Error("the page script failed");',
  },
};

let server: Server;
let origin: string;

test.beforeAll(async () => {
  server = createServer((request, response) => {
    const page = PAGES[new URL(request.url ?? '/', 'http://x').pathname];
    if (page === undefined) {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, {
      'content-type': page.type,
      'content-security-policy': POLICY,
    });
    response.end(page.body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

test.afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

test.describe('the policy watch', () => {
  test('sees nothing on a page that keeps to the policy, whose script runs', async ({
    page,
  }) => {
    const watch = await watchPolicy(page);
    await page.goto(`${origin}/clean`, { waitUntil: 'networkidle' });
    await expect(page.locator('html')).toHaveAttribute('data-ran', 'yes');
    const violations = await watch.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('reports an inline script, an inline style and a script of another origin', async ({
    page,
  }) => {
    const watch = await watchPolicy(page);
    await page.goto(`${origin}/defects`, { waitUntil: 'load' });
    const violations = await watch.read();
    const events = violations.filter(({ source }) => source === 'event');
    expect(events.map(({ directive }) => directive).sort()).toEqual([
      'script-src-elem',
      'script-src-elem',
      'style-src-attr',
    ]);
    expect(events.map(({ blocked }) => blocked)).toContain(
      'http://third-party.test/x.js'
    );
    expect(violations.some(({ source }) => source === 'console')).toBe(true);
    expect(await page.title()).toBe('Defects');
  });

  test('reports a script error', async ({ page }) => {
    const watch = await watchPolicy(page);
    await page.goto(`${origin}/throws`, { waitUntil: 'load' });
    const violations = await watch.read();
    expect(violations).toEqual([
      {
        source: 'script-error',
        directive: '',
        blocked: 'the page script failed',
      },
    ]);
    expect(describeViolations(violations)).toBe(
      'a script error: the page script failed'
    );
  });
});
