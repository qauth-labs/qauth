/**
 * Lists the code in a server-rendered page that a nonce-less policy refuses:
 * every inline script, every script not served as a file, and every inline
 * style. The page is parsed as a browser parses it (parse5, the WHATWG HTML
 * parser), so a script after `</html>` is found too.
 *
 * What counts, and under which directive of ADR-019 Decision 5's policy:
 * - `script-src`: a `<script>` with code in it, an event-handler attribute
 *   (`onclick`, …) and a `javascript:` URL are inline script; a `<script src>`
 *   whose URL is `data:`, `blob:` or `javascript:` is not a file from 'self'.
 *   A `<script>` whose type is a data block (`application/json`, …) is not
 *   script: the browser never runs it, and no policy applies to it.
 * - `style-src`: a `<style>` element and a `style` attribute.
 */
import { parse } from 'parse5';

/** One piece of inline code: where it is and the start of it. */
export interface InlineCode {
  /** What it is: see the module comment. */
  readonly kind:
    | 'inline-script'
    | 'script-url'
    | 'event-handler'
    | 'javascript-url'
    | 'style-element'
    | 'style-attribute';
  /** The element, with the attribute for an attribute (`button[onclick]`). */
  readonly at: string;
  /** Its first 80 characters, for the record. */
  readonly snippet: string;
  /** Its length in characters. */
  readonly length: number;
}

export interface PageCode {
  /** What `script-src 'self'` with no nonce refuses. */
  readonly scripts: readonly InlineCode[];
  /** What `style-src 'self'` refuses. */
  readonly styles: readonly InlineCode[];
  /** `<script src>` files the page loads, in document order. */
  readonly scriptFiles: readonly string[];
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

const URL_ATTRIBUTES = new Set([
  'href',
  'src',
  'action',
  'formaction',
  'xlink:href',
]);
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

function entry(kind: InlineCode['kind'], at: string, code: string): InlineCode {
  return { kind, at, snippet: code.slice(0, 80), length: code.length };
}

/** Every inline script and style in `html`, and the script files it loads. */
export function listInlineCode(html: string): PageCode {
  const scripts: InlineCode[] = [];
  const styles: InlineCode[] = [];
  const scriptFiles: string[] = [];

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
        else if (URL_ATTRIBUTES.has(name) && /^\s*javascript:/i.test(value)) {
          scripts.push(entry('javascript-url', `${tag}[${name}]`, value));
        }
      }
      if (tag === 'script' && runs(attr('type'))) {
        const src = attr('src');
        if (src === undefined)
          scripts.push(entry('inline-script', 'script', textOf(node)));
        else if (NOT_A_FILE.test(src))
          scripts.push(entry('script-url', 'script[src]', src));
        else scriptFiles.push(src);
      }
      if (tag === 'style')
        styles.push(entry('style-element', 'style', textOf(node)));
    }
    for (const child of node.childNodes ?? []) visit(child);
    if (node.content) visit(node.content);
  };

  visit(parse(html) as unknown as Node);
  return { scripts, styles, scriptFiles };
}
