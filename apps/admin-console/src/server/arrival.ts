/**
 * HOW A BROWSER ARRIVES AT A SIGNED-IN PAGE. Each such page calls the admin API as the admin, which
 * takes a fixed number of calls a minute from one account. So a page that another site opened
 * (`Sec-Fetch-Site: cross-site`, or `same-site`) is not made at once: the console answers a page with a link to it
 * (`arrivalResponse`), which calls nothing, and the admin goes on from
 * there. An address typed, a bookmark and the console's own links are not another site's.
 *
 * The sign-in's own return is one too, by the browser's word: the realm sends the browser back, and
 * the callback's redirect keeps `cross-site`. The callback therefore gives the browser a cookie that
 * lets the next page through, once. A sign-in that another site starts for a browser with a session
 * is led on from the same page, so that no other site gets that cookie for it.
 */

/** The cookie's name: `__Host-` where the console is on `https`, which no other host can set. */
const nameOf = (secure: boolean) =>
  secure ? '__Host-qauth-arrival' : 'qauth-arrival';

/** The `Set-Cookie` of a finished sign-in, for the page it returns to: a minute, and one page. */
export function arrivalCookie(secure: boolean): string {
  return attributesOf(`${nameOf(secure)}=1; Max-Age=60`, secure);
}

/** The `Set-Cookie` that takes it back, once a page was let through. */
export function clearArrivalCookie(secure: boolean): string {
  return attributesOf(`${nameOf(secure)}=; Max-Age=0`, secure);
}

const attributesOf = (cookie: string, secure: boolean) =>
  `${cookie}; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;

/** Whether `request` carries the cookie of a sign-in that finished just now. */
export function followsSignIn(request: Request, secure: boolean): boolean {
  const cookies = (request.headers.get('cookie') ?? '').split(';');
  return cookies.some((cookie) => cookie.trim() === `${nameOf(secure)}=1`);
}

/** The query parameter of the link on that page: it says another site chose the address. */
const OPENED_BY = 'opened-by';
const ANOTHER_SITE = 'another-site';

/** The address the page's link leads to: `address`, marked as another site's choice. */
export function onwardAddress(address: string): string {
  const url = new URL(address);
  url.searchParams.set(OPENED_BY, ANOTHER_SITE);
  return url.href;
}

/**
 * Who opened `request`'s page, as the pages read it: its `Sec-Fetch-Site`, and `cross-site` for one
 * reached through the link of the page above, which the browser calls the console's own. A page that
 * acts on its address only for a form of its own (`realm-file.ts`) so tells the two apart.
 */
export function openedBy(request: Request): string | null {
  return new URL(request.url).searchParams.get(OPENED_BY) === ANOTHER_SITE
    ? 'cross-site'
    : request.headers.get('sec-fetch-site');
}

/**
 * Whether another site opened `request`'s page, a sibling host of the console's included. A browser
 * that sends no `Sec-Fetch-Site` says not.
 */
export function comesFromAnotherSite(request: Request): boolean {
  const site = request.headers.get('sec-fetch-site');
  return site === 'cross-site' || site === 'same-site';
}
