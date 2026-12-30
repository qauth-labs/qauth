import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';

/**
 * The page an interaction ends on when its authorization request ends in an
 * error and no operator provisioned the client. The server gives each error a
 * random address, so any caller who makes one up meets a sign-in that is over:
 * a page that sets no cookie, is not cached and leads nowhere. A default
 * deployment names no ceremony error page, so the auth server draws it itself.
 */

describe('[GET /interaction/v1-rc.0/authorization-error/{errorId}] RFC 9700 §4.11.2 — the page of an authorization error', () => {
  it.each(['a'.repeat(43), 'not-an-id'])(
    'answers %s, which names no error, as a sign-in that is over',
    async (errorId) => {
      const response = await fetch(
        serverPath(
          wireConfig().baseUrl,
          `/interaction/v1-rc.0/authorization-error/${errorId}`
        ),
        { redirect: 'manual' }
      );
      const body = await response.text();
      expect(response.status, body.slice(0, 500)).toBe(400);
      expect(response.headers.get('content-type') ?? '').toMatch(
        /^text\/html\b/i
      );
      expect(response.headers.get('cache-control')).toBe('no-store');
      expect(response.headers.get('location')).toBeNull();
      expect(response.headers.get('set-cookie')).toBeNull();
      expect(body).not.toContain('Sign-in not completed');
    }
  );
});
