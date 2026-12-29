/**
 * An address a component may put in a link: an `http` or `https` URL on any host, or a relative
 * address, which may name another host too (`//host/path`). A `javascript:` or `data:` URL, or
 * anything that does not parse, is refused, so data a component is handed can never make a link
 * run a script. It does not keep a link on the page's origin: an address built from what a
 * request says is the screen's to check.
 */
export function safeHref(
  href: string,
  { httpsOnly = false } = {}
): string | undefined {
  let url: URL;
  try {
    url = new URL(href, 'https://same-origin.invalid');
  } catch {
    return undefined;
  }
  if (url.protocol === 'https:') return href;
  return url.protocol === 'http:' && !httpsOnly ? href : undefined;
}
