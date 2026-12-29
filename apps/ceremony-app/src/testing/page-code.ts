/**
 * What a server-rendered page would run and load, read as a browser reads it
 * (parse5, the WHATWG HTML parser), so a script after `</html>` is found too.
 * Taken from the stack spike's harness (`apps/ceremony-spike/harness/
 * inline-code.mts`), with the URLs a page loads added.
 *
 * Inline code is what a nonce-less policy refuses (ADR-019 Decision 5):
 * - `script-src 'self'`: a `<script>` with code in it, an event-handler
 *   attribute (`onclick`, …), a `javascript:` URL, and a `<script src>` whose
 *   URL is `data:`, `blob:` or `javascript:`. A `<script>` whose type is a
 *   data block (`application/json`, …) is not script: no browser runs it.
 * - `style-src 'self'`: a `<style>` element and a `style` attribute.
 */
import { parse } from 'parse5';

/** One piece of inline code: where it is and the start of it. */
export interface InlineCode {
  readonly kind:
    | 'inline-script'
    | 'script-url'
    | 'event-handler'
    | 'javascript-url'
    | 'style-element'
    | 'style-attribute';
  /** The element, with the attribute for an attribute (`button[onclick]`). */
  readonly at: string;
  /** Its first 80 characters. */
  readonly snippet: string;
}

/** One URL in the page: where it is and what it says. */
export interface PageUrl {
  /** The element and attribute (`link[href]`). */
  readonly at: string;
  readonly url: string;
}

export interface PageCode {
  /** What `script-src 'self'` with no nonce refuses. */
  readonly scripts: readonly InlineCode[];
  /** What `style-src 'self'` refuses. */
  readonly styles: readonly InlineCode[];
  /** Every URL an attribute of the page holds, in document order. */
  readonly urls: readonly PageUrl[];
}

/** The MIME types a `<script type>` runs as classic script (WHATWG HTML §4.12.1). */
const JAVASCRIPT_TYPES = new Set([
  'application/ecmascript',
  'application/javascript',
  'application/x-ecmascript',
  'application/x-javascript',
  'text/ecmascript',
  'text/javascript',
  'text/javascript1.0',
  'text/javascript1.1',
  'text/javascript1.2',
  'text/javascript1.3',
  'text/javascript1.4',
  'text/javascript1.5',
  'text/jscript',
  'text/livescript',
  'text/x-ecmascript',
  'text/x-javascript',
]);

/** Whether a `<script>` with this `type` runs: classic script, a module or an import map. */
function runs(type: string | undefined): boolean {
  if (type === undefined) return true;
  const value = type.trim().toLowerCase();
  return (
    value === '' ||
    value === 'module' ||
    value === 'importmap' ||
    JAVASCRIPT_TYPES.has(value)
  );
}

/** The attributes that hold one URL. */
const URL_ATTRIBUTES = new Set([
  'action',
  'background',
  'cite',
  'data',
  'formaction',
  'href',
  'manifest',
  'ping',
  'poster',
  'src',
  'xlink:href',
]);

/** The attributes that hold a list of image candidates (`url 2x, url 640w`). */
const SRCSET_ATTRIBUTES = new Set(['srcset', 'imagesrcset']);

const NOT_A_FILE = /^\s*(?:data|blob|javascript):/i;

interface Node {
  readonly nodeName: string;
  readonly tagName?: string;
  readonly attrs?: ReadonlyArray<{
    readonly name: string;
    readonly value: string;
  }>;
  readonly childNodes?: readonly Node[];
  readonly content?: Node;
  readonly value?: string;
}

const textOf = (node: Node): string =>
  (node.childNodes ?? [])
    .map((child) => (child.nodeName === '#text' ? (child.value ?? '') : ''))
    .join('');

const entry = (
  kind: InlineCode['kind'],
  at: string,
  code: string
): InlineCode => ({
  kind,
  at,
  snippet: code.slice(0, 80),
});

/** The inline code of `html`, and every URL its attributes hold. */
export function readPage(html: string): PageCode {
  const scripts: InlineCode[] = [];
  const styles: InlineCode[] = [];
  const urls: PageUrl[] = [];

  const visit = (node: Node): void => {
    const tag = node.tagName;
    if (tag !== undefined) {
      const attrs = node.attrs ?? [];
      const attr = (name: string) => attrs.find((a) => a.name === name)?.value;
      for (const { name, value } of attrs) {
        if (/^on/i.test(name))
          scripts.push(entry('event-handler', `${tag}[${name}]`, value));
        else if (name === 'style')
          styles.push(entry('style-attribute', `${tag}[style]`, value));
        if (URL_ATTRIBUTES.has(name)) {
          urls.push({ at: `${tag}[${name}]`, url: value });
          if (/^\s*javascript:/i.test(value)) {
            scripts.push(entry('javascript-url', `${tag}[${name}]`, value));
          }
        } else if (SRCSET_ATTRIBUTES.has(name)) {
          for (const candidate of value.split(',')) {
            const url = candidate.trim().split(/\s+/)[0];
            if (url) urls.push({ at: `${tag}[${name}]`, url });
          }
        }
      }
      // `<meta http-equiv="refresh" content="0; url=…">` loads its URL too.
      if (tag === 'meta' && attr('http-equiv')?.toLowerCase() === 'refresh') {
        const url = /url\s*=\s*['"]?([^'";]+)/i.exec(
          attr('content') ?? ''
        )?.[1];
        if (url) urls.push({ at: 'meta[http-equiv=refresh]', url: url.trim() });
      }
      if (tag === 'script' && runs(attr('type'))) {
        const src = attr('src');
        if (src === undefined)
          scripts.push(entry('inline-script', 'script', textOf(node)));
        else if (NOT_A_FILE.test(src))
          scripts.push(entry('script-url', 'script[src]', src));
      }
      if (tag === 'style')
        styles.push(entry('style-element', 'style', textOf(node)));
    }
    for (const child of node.childNodes ?? []) visit(child);
    if (node.content) visit(node.content);
  };

  visit(parse(html) as unknown as Node);
  return { scripts, styles, urls };
}

/**
 * The URLs of a page served at `pageUrl` that lead to another origin: every
 * URL that does not resolve to the page's own origin. A `data:` URL counts as
 * another origin here: the page has no use for one.
 */
export function otherOrigins(page: PageCode, pageUrl: string): PageUrl[] {
  const origin = new URL(pageUrl).origin;
  return page.urls.filter(({ url }) => {
    try {
      return new URL(url, pageUrl).origin !== origin;
    } catch {
      return true;
    }
  });
}
