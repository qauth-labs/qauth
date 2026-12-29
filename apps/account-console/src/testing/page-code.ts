/**
 * What a server-rendered page runs and loads, read as a browser reads it
 * (parse5, the WHATWG HTML parser), so a script after `</html>` is found too.
 * The ceremony app's reader (`apps/ceremony-app/src/testing/page-code.ts`),
 * with the nonce each script carries.
 */
import { parse } from 'parse5';

/** One `<script>` that runs: its `src` (none for an inline one) and its nonce. */
export interface PageScript {
  readonly src?: string;
  readonly nonce?: string;
  /** Its first 80 characters, for an inline one. */
  readonly snippet: string;
}

export interface PageCode {
  readonly scripts: readonly PageScript[];
  /** Event-handler attributes and `javascript:` URLs: script no nonce can allow. */
  readonly scriptAttributes: readonly string[];
  /** `<style>` elements and `style` attributes, which `style-src 'self'` refuses. */
  readonly inlineStyles: readonly string[];
  /** Every URL an attribute of the page holds, in document order. */
  readonly urls: readonly string[];
  /** The `content` of `<meta property="csp-nonce">`, where Start leaves the nonce for the browser. */
  readonly metaNonce?: string;
}

/** Whether a `<script>` with this `type` runs: classic script, a module or an import map. */
function runs(type: string | undefined): boolean {
  if (type === undefined) return true;
  const value = type.trim().toLowerCase();
  return (
    value === '' ||
    value === 'module' ||
    value === 'importmap' ||
    value === 'text/javascript' ||
    value === 'application/javascript'
  );
}

const URL_ATTRIBUTES = new Set([
  'action',
  'formaction',
  'href',
  'src',
  'poster',
  'data',
]);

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

/** The words of `html`: its text with no script, style or tag, a space between two elements. */
export function wordsOf(html: string): string {
  const words = (node: Node): string => {
    if (node.nodeName === '#text') return node.value ?? '';
    if (node.tagName === 'script' || node.tagName === 'style') return '';
    return (node.childNodes ?? []).map(words).join(' ');
  };
  return words(parse(html) as unknown as Node);
}

/** The scripts, inline code and URLs of `html`. */
export function readPage(html: string): PageCode {
  const scripts: PageScript[] = [];
  const scriptAttributes: string[] = [];
  const inlineStyles: string[] = [];
  const urls: string[] = [];
  let metaNonce: string | undefined;

  const visit = (node: Node): void => {
    const tag = node.tagName;
    if (tag !== undefined) {
      const attrs = node.attrs ?? [];
      const attr = (name: string) => attrs.find((a) => a.name === name)?.value;
      for (const { name, value } of attrs) {
        if (/^on/i.test(name)) scriptAttributes.push(`${tag}[${name}]`);
        if (name === 'style') inlineStyles.push(`${tag}[style]`);
        if (URL_ATTRIBUTES.has(name)) {
          urls.push(value);
          if (/^\s*javascript:/i.test(value))
            scriptAttributes.push(`${tag}[${name}]`);
        }
      }
      if (tag === 'meta' && attr('property') === 'csp-nonce')
        metaNonce = attr('content');
      if (tag === 'style') inlineStyles.push('style');
      if (tag === 'script' && runs(attr('type'))) {
        const src = attr('src');
        const nonce = attr('nonce');
        scripts.push({
          ...(src === undefined ? {} : { src }),
          ...(nonce === undefined ? {} : { nonce }),
          snippet: src === undefined ? textOf(node).slice(0, 80) : '',
        });
      }
    }
    for (const child of node.childNodes ?? []) visit(child);
    if (node.content) visit(node.content);
  };

  visit(parse(html) as unknown as Node);
  return {
    scripts,
    scriptAttributes,
    inlineStyles,
    urls,
    ...(metaNonce === undefined ? {} : { metaNonce }),
  };
}
