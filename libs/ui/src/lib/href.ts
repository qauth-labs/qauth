/**
 * An address a component may put in a link: an `http` or `https` URL, or a path on the page's own
 * origin. A `javascript:` or `data:` URL, or anything that does not parse, is refused, so data a
 * component is handed can never make a link run a script.
 */
export function safeHref(href: string, { httpsOnly = false } = {}): string | undefined {
  let url: URL;
  try {
    url = new URL(href, 'https://same-origin.invalid');
  } catch {
    return undefined;
  }
  if (url.protocol === 'https:') return href;
  return url.protocol === 'http:' && !httpsOnly ? href : undefined;
}
