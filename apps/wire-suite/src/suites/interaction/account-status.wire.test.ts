import { describe, expect, it } from 'vitest';

import { call } from '../../helpers/operations';

/**
 * The page an account ceremony with no app to go back to ends on (#709): a
 * sign-in after a set-up or a mailed reset, or one given up. The query is
 * anyone's to write, so the page changes nothing, sets no cookie and shows
 * nothing of a value it does not know. A default deployment names no ceremony
 * error page, so the auth server draws the page itself.
 */

/** The page for `result`, as a browser sent to it opens it. */
async function statusPage(result?: string): Promise<string> {
  const response = await call(
    'GET /interaction/v1-rc.0/account/status',
    result === undefined ? {} : { query: { result } }
  );
  const body = await response.text();
  expect(response.status, body.slice(0, 500)).toBe(200);
  expect(response.headers.get('content-type') ?? '').toMatch(/^text\/html\b/i);
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect(response.headers.get('referrer-policy')).toBe('no-referrer');
  expect(response.headers.get('set-cookie')).toBeNull();
  return body;
}

describe('[GET /interaction/v1-rc.0/account/status] ADR-019 Decision 5 — the page an account ceremony ends on', () => {
  it('tells each ending its own page', async () => {
    expect(await statusPage('signed_in')).toContain('You are signed in');
    expect(await statusPage('closed')).toContain('You are done here');
    expect(await statusPage('cancelled')).toContain('Nothing was changed');
    expect(await statusPage('refused')).toContain(
      'This link can no longer be used'
    );
  });

  it('reads a value that is not an ending, or none, as closed, and shows nothing of it', async () => {
    const closed = await statusPage('closed');
    expect(await statusPage()).toBe(closed);
    expect(await statusPage('<b>wire-value</b>')).toBe(closed);
  });
});
