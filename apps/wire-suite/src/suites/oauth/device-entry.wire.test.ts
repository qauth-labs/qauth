import { describe, expect, it } from 'vitest';

import { wireConfig } from '../../config';
import { basicAuthorization, confidentialClient } from '../../fixtures/clients';
import { call } from '../../helpers/operations';

/**
 * The code-entry page of the device authorization grant (#660; RFC 8628
 * §3.3, §5.4, ADR-020 §3). The suite has no browser session, so these tests
 * check what every caller reaches: `{issuer}/device` sends a browser with no
 * session to a sign-in, whose ceremony URL carries the interaction id alone,
 * never a user code; and the page a code entry ends on. The steps after the
 * sign-in run in `apps/auth-server/src/app/device-grant.integration.test.ts`.
 */

const { baseUrl } = wireConfig();

/** `text/html`, with or without parameters. */
const HTML_CONTENT_TYPE = /^text\/html\b/i;

/** The ceremony page an interaction is read at. */
const CEREMONY_PAGE = /^\/ui\/interaction\/[A-Za-z0-9_-]{43}$/;

/** A device authorization of the seeded client, which `seed/clients.json` gives the grant. */
async function startDeviceAuthorization(): Promise<{
  user_code: string;
  verification_uri_complete: string;
}> {
  const response = await call('POST /oauth/device_authorization', {
    headers: { authorization: basicAuthorization(confidentialClient()) },
    form: { scope: 'openid' },
  });
  const text = await response.text();
  expect(response.status, text).toBe(200);
  return JSON.parse(text) as {
    user_code: string;
    verification_uri_complete: string;
  };
}

/** Assert a redirect to a ceremony page with nothing but the interaction id, and return its URL. */
function expectCeremonyRedirect(response: Response): URL {
  expect(response.status).toBe(303);
  const location = new URL(response.headers.get('location') ?? '', baseUrl);
  expect(location.pathname, location.href).toMatch(CEREMONY_PAGE);
  expect(location.search, location.href).toBe('');
  expect(location.hash, location.href).toBe('');
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect(response.headers.get('referrer-policy')).toBe('no-referrer');
  expect(response.headers.get('set-cookie') ?? '').toContain(
    '__Host-qauth_flow='
  );
  return location;
}

describe('[GET /device] RFC 8628 §3.3 — the verification URI, opened with no session', () => {
  it('starts a sign-in first, and sends the browser to its ceremony page with the interaction id alone', async () => {
    expectCeremonyRedirect(await call('GET /device'));
  });

  it('moves the user code of verification_uri_complete into the interaction: no ceremony URL carries it (§5.4)', async () => {
    const started = await startDeviceAuthorization();
    const complete = new URL(started.verification_uri_complete);
    expect(complete.searchParams.get('user_code')).toBe(started.user_code);
    const response = await call('GET /device', {
      query: complete.searchParams,
    });
    const location = expectCeremonyRedirect(response);
    expect(location.href).not.toContain(started.user_code);
    expect(location.href).not.toContain(started.user_code.replace('-', ''));
  });

  it('answers a malformed user code as it answers none', async () => {
    expectCeremonyRedirect(
      await call('GET /device', { query: { user_code: 'x'.repeat(200) } })
    );
  });
});

describe('[GET /device/status] RFC 8628 §3.3 — the page a code entry ends on', () => {
  /** The page for `result`, as a browser sent to it opens it. */
  async function statusPage(result?: string): Promise<string> {
    const response = await call(
      'GET /device/status',
      result === undefined ? {} : { query: { result } }
    );
    const body = await response.text();
    expect(response.status, body.slice(0, 500)).toBe(200);
    expect(response.headers.get('content-type') ?? '').toMatch(
      HTML_CONTENT_TYPE
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('referrer-policy')).toBe('no-referrer');
    expect(response.headers.get('set-cookie')).toBeNull();
    return body;
  }

  it('tells each ending its own page, and the person to return to the device after an approval', async () => {
    expect(await statusPage('approved')).toContain('Return to your device');
    expect(await statusPage('denied')).toContain('The request is denied');
    expect(await statusPage('cancelled')).toContain('Nothing was decided');
    expect(await statusPage('expired')).toContain(
      'This code can no longer be used'
    );
    expect(await statusPage('refused')).toContain(
      'This request cannot be approved'
    );
  });

  it('reads a value that is not an ending, or none, as expired', async () => {
    const expired = await statusPage('expired');
    expect(await statusPage()).toBe(expired);
    expect(await statusPage('APPROVED')).toBe(expired);
  });
});
