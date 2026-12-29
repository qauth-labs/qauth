import { expect } from 'vitest';

/**
 * TEST SUPPORT — the page a form answer of the Interaction API leaves the
 * realm origin from (#619, `app/helpers/leave-page.ts`).
 *
 * A form-encoded answer or cancel whose result is a redirect to another
 * origin (the client's `redirect_uri` with the code or an error, an upstream
 * provider, a post-logout URI) gets `200 text/html` with a page of the realm
 * origin instead of a `303`; a redirect that stays on the realm origin (the
 * next ceremony page) is still a `303`. A JSON answer is unchanged.
 */

/** A response as `inject` (`statusCode`) or a plain HTTP client (`status`) gives it. */
export interface LeavePageResponse {
  readonly statusCode?: number;
  readonly status?: number;
  readonly headers: Readonly<Record<string, unknown>>;
  readonly body: string;
}

/** An attribute value as the browser reads it, for the escapes `esc` writes. */
function unescapeAttribute(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

/**
 * Assert that `response` is the leave page, and answer where it leads: a
 * `200` HTML page with `Cache-Control: no-store`, `Referrer-Policy:
 * no-referrer`, no `Location`, no script and no style, whose refresh and link
 * name the same URL.
 */
export function leavePageTarget(response: LeavePageResponse): string {
  expect(response.statusCode ?? response.status, response.body).toBe(200);
  expect(response.headers['content-type']).toBe('text/html; charset=utf-8');
  expect(response.headers['cache-control']).toBe('no-store');
  expect(response.headers['referrer-policy']).toBe('no-referrer');
  expect(response.headers['location']).toBeUndefined();
  expect(response.body).not.toMatch(/<script|<style|style=/i);
  const refresh =
    /<meta http-equiv="refresh" content="0; url=([^"]*)" \/>/.exec(
      response.body
    );
  const link = /<a href="([^"]*)" rel="noreferrer">Continue<\/a>/.exec(
    response.body
  );
  expect(refresh?.[1], response.body).toBeDefined();
  expect(link?.[1]).toBe(refresh?.[1]);
  return unescapeAttribute(String(refresh?.[1]));
}

/**
 * Where a form answer leads, whichever way it leads there: the `Location` of
 * a `303` (a redirect on the realm origin), or the URL of the leave page
 * (one that leaves it). For a helper that follows a flow to its end and does
 * not care which; a test of the answer itself asserts the one it expects.
 */
export function formAnswerTarget(response: LeavePageResponse): string {
  const status = response.statusCode ?? response.status;
  if (status === 303) return String(response.headers['location']);
  return leavePageTarget(response);
}
