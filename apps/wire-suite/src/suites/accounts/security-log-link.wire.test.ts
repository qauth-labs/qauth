import { describe, expect, it } from 'vitest';

import { call } from '../../helpers/operations';

/**
 * Where the links of the security notices lead (#693, #1688; ADR-020 §3
 * "Emails"), to the security log and to the agents with access to the
 * account: the account console the realm names, and nowhere the request says.
 * The suite's realm names no console, so each link opens the one page of such
 * a realm, whatever the caller adds to it. It is never stored, sends no
 * referrer and sets no cookie.
 */
describe.each(['GET /auth/security-log', 'GET /auth/agents'] as const)(
  '[%s] the notice link of a realm with no account console',
  (operation) => {
    it.each([
      ['the link as mailed', {}],
      [
        'a link somebody added a target to',
        { consoleUrl: 'https://evil.example', next: '//evil' },
      ],
    ])(
      'answers %s with one page, and redirects nowhere',
      async (_name, query) => {
        const response = await call(operation, { query });
        const body = await response.text();

        expect(response.status, body.slice(0, 500)).toBe(404);
        expect(response.headers.get('content-type') ?? '').toMatch(
          /^text\/html\b/i
        );
        expect(response.headers.get('cache-control')).toBe('no-store');
        expect(response.headers.get('referrer-policy')).toBe('no-referrer');
        expect(response.headers.get('location')).toBeNull();
        expect(response.headers.get('set-cookie')).toBeNull();
        expect(body).toContain('There is no account page here');
        expect(body).not.toContain('evil');
      }
    );
  }
);
