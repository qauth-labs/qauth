import { randomUUID } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { call } from '../../helpers/operations';

/**
 * The approval page (ADR-019 Decision 7, ADR-020 §3, #617). An approval's
 * `approvalUrl` opens it: in a browser signed in to the realm, by an account
 * that may decide the approval, it starts the Interaction API's `approval`
 * step. The suite has no admin to file an approval nor a session to open one
 * with, so these tests check what every caller can reach: a browser with no
 * session gets one page, whatever the link names, and learns nothing of the
 * approval; and the page an approval ends on. No answer is stored, sends a
 * referrer or sets a cookie.
 */

/** `text/html`, with or without parameters. */
const HTML_CONTENT_TYPE = /^text\/html\b/i;

/** Open an approval link with real ids, as a browser with no session would. */
function openLink(realmId: string, approvalId: string): Promise<Response> {
  return fetch(
    serverPath(wireConfig().baseUrl, `/approvals/${realmId}/${approvalId}`),
    {
      redirect: 'manual',
    }
  );
}

/** Assert the one page a browser with no session gets, and return its body. */
async function expectSignInPage(response: Response): Promise<string> {
  const body = await response.text();
  expect(response.status, body.slice(0, 500)).toBe(400);
  expect(response.headers.get('content-type') ?? '').toMatch(HTML_CONTENT_TYPE);
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect(response.headers.get('referrer-policy')).toBe('no-referrer');
  expect(response.headers.get('location')).toBeNull();
  expect(response.headers.get('set-cookie')).toBeNull();
  expect(body).toContain('Sign in to approve');
  return body;
}

describe('[GET /approvals/{realmId}/{approvalId}] ADR-019 Decision 7 — a link opened with no session', () => {
  it('asks a browser with no session to sign in, and starts nothing', async () => {
    await expectSignInPage(await openLink(randomUUID(), randomUUID()));
  });

  it('answers a malformed id, an unknown one and the path template alike', async () => {
    const unknown = await expectSignInPage(
      await openLink(randomUUID(), randomUUID())
    );
    const malformed = await expectSignInPage(
      await openLink('not-a-realm', 'not-an-approval')
    );
    const template = await expectSignInPage(
      await call('GET /approvals/{realmId}/{approvalId}')
    );
    expect(malformed).toBe(unknown);
    expect(template).toBe(unknown);
    expect(unknown).not.toContain('not-an-approval');
  });
});

describe('[GET /approvals/status] ADR-019 Decision 7 — the page an approval ends on', () => {
  /** The page for `result`, as a browser sent to it opens it. */
  async function statusPage(
    result?: string,
    more: Readonly<Record<string, string>> = {}
  ): Promise<string> {
    const response = await call(
      'GET /approvals/status',
      result === undefined ? {} : { query: { result, ...more } }
    );
    const body = await response.text();
    expect(response.status, body.slice(0, 500)).toBe(200);
    expect(response.headers.get('content-type') ?? '').toMatch(
      HTML_CONTENT_TYPE
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('set-cookie')).toBeNull();
    return body;
  }

  it('tells each ending its own page', async () => {
    expect(await statusPage('approved')).toContain('Your approval is recorded');
    expect(await statusPage('denied')).toContain('The request is declined');
    expect(await statusPage('cancelled')).toContain('Nothing was decided');
    expect(await statusPage('refused')).toContain(
      'This approval link cannot be used'
    );
  });

  it('reads a value that is not an ending, or none, as refused', async () => {
    const refused = await statusPage('refused');
    expect(await statusPage()).toBe(refused);
    expect(await statusPage('APPROVED')).toBe(refused);
  });

  it('speaks of the person’s own account with operation_of=account, and of what it lacks for a refusal (#1665)', async () => {
    const account = (result: string, more: Record<string, string> = {}) =>
      statusPage(result, { operation_of: 'account', ...more });
    const refused = await account('refused');
    for (const [page, title] of [
      [await account('approved'), 'Your approval is recorded'],
      [await account('denied'), 'The change is declined'],
      [await account('cancelled'), 'Nothing was decided'],
      [refused, 'This approval link cannot be used'],
      [
        await account('refused', { reason: 'passkey_required' }),
        'You need a passkey to approve this',
      ],
      [
        await account('refused', { reason: 'account_not_verified' }),
        'Your account is not verified',
      ],
    ] as const) {
      expect(page).toContain(title);
      expect(page).not.toMatch(/admin/i);
    }
    // A reason that is none of the two says nothing, and is never repeated.
    expect(await account('refused', { reason: '<b>paid</b>' })).toBe(refused);
    // Another value of operation_of is an admin's page, as none is.
    expect(await statusPage('denied', { operation_of: 'other' })).toBe(
      await statusPage('denied')
    );
  });
});
