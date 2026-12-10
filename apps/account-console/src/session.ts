/**
 * Whether the browser is signed in to the console.
 *
 * The console keeps its session on its own server (ADR-019 Decision 3): the
 * browser is to hold a cookie with an opaque session id, and the tokens stay
 * with the server. Sign-in and that session store come with the sessions area
 * and the API families. Until they do, no request has a session: this answers
 * `false` on the server and in the browser alike, so every protected route
 * sends the browser to the signed-out page, and a fault can only keep a page
 * closed. It reads no cookie. The developer portal's cookie, which carries the
 * access and refresh tokens themselves
 * (`apps/developer-portal/src/server/session-cookie.ts`), is the design
 * ADR-019 Decision 3 replaces, and is not copied here.
 */
export function hasSession(): boolean {
  return false;
}
