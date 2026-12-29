import { describe, expect, it } from 'vitest';

import { listInlineCode } from './inline-code.mts';

const page = (head: string, body = '') =>
  `<!DOCTYPE html><html lang="en"><head>${head}</head><body>${body}</body></html>`;

describe('listInlineCode', () => {
  it('finds nothing in a page that loads its script as a file', () => {
    const code = listInlineCode(
      page(
        '<script type="module" src="/ui/assets/personal-D8YbvrmN.js"></script>',
        '<p>Hi</p>'
      )
    );
    expect(code.scripts).toEqual([]);
    expect(code.styles).toEqual([]);
    expect(code.scriptFiles).toEqual(['/ui/assets/personal-D8YbvrmN.js']);
  });

  it('finds an inline script, classic or module', () => {
    const code = listInlineCode(
      page(
        '<script>self.$_TSR={}</script>',
        '<script type="module">import("/x.js")</script>'
      )
    );
    expect(code.scripts.map((s) => [s.kind, s.snippet])).toEqual([
      ['inline-script', 'self.$_TSR={}'],
      ['inline-script', 'import("/x.js")'],
    ]);
  });

  it('finds a script written after </html>, where the parser still runs it', () => {
    const html = `${page('')}<script>(self.$R=self.$R||{})["tsr"]=[]</script>`;
    expect(listInlineCode(html).scripts).toHaveLength(1);
  });

  it('counts a script URL that is not a file from the origin', () => {
    const code = listInlineCode(
      page('<script src="data:text/javascript;base64,Ly8="></script>')
    );
    expect(code.scripts).toEqual([
      expect.objectContaining({ kind: 'script-url', at: 'script[src]' }),
    ]);
    expect(code.scriptFiles).toEqual([]);
  });

  it('counts event handlers and javascript: URLs as inline script', () => {
    const code = listInlineCode(
      page(
        '',
        '<button onclick="go()">Go</button><a href=" JavaScript:go()">Go</a>'
      )
    );
    expect(code.scripts.map((s) => [s.kind, s.at])).toEqual([
      ['event-handler', 'button[onclick]'],
      ['javascript-url', 'a[href]'],
    ]);
  });

  it('does not count a data block, which never runs', () => {
    const code = listInlineCode(
      page(
        '<script type="application/json" id="d">{"a":1}</script><script type="text/plain">x</script>'
      )
    );
    expect(code.scripts).toEqual([]);
  });

  it('counts type values that run as script, whatever their case', () => {
    const code = listInlineCode(
      page(
        '<script type="TEXT/JavaScript">a()</script><script type="importmap">{}</script>'
      )
    );
    expect(code.scripts).toHaveLength(2);
  });

  it('lists inline styles apart from scripts', () => {
    const code = listInlineCode(
      page('<style>p{}</style>', '<span style="position:absolute">x</span>')
    );
    expect(code.scripts).toEqual([]);
    expect(code.styles.map((s) => [s.kind, s.at, s.snippet])).toEqual([
      ['style-element', 'style', 'p{}'],
      ['style-attribute', 'span[style]', 'position:absolute'],
    ]);
  });

  it('looks inside a template', () => {
    const code = listInlineCode(
      page('', '<template><script>a()</script></template>')
    );
    expect(code.scripts).toHaveLength(1);
  });
});
