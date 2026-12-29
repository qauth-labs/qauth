import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';

import STYLESHEET from '../styles/interactive.css?raw';
import { Checkbox } from './checkbox';
import { Select } from './select';
import { Switch } from './switch';

/**
 * The server's HTML as the browser keeps it under the proxy's policy: `style-src` has no
 * 'unsafe-inline', so every inline `style` attribute React Aria writes is dropped.
 */
function underThePolicy(html: string): string {
  return html.replace(/ style="[^"]*"/g, '');
}

/**
 * The HTML in a document of its own, in a frame: the test page carries the whole app stylesheet,
 * `interactive.css` included, and the frame's document has only what is given to it here.
 */
function mount(html: string, withStylesheet: boolean): HTMLElement {
  const frame = document.createElement('iframe');
  document.body.append(frame);
  const page = frame.contentDocument as Document;
  if (withStylesheet) {
    const style = page.createElement('style');
    style.textContent = STYLESHEET;
    page.head.append(style);
  }
  const root = page.createElement('div');
  root.innerHTML = underThePolicy(html);
  page.body.append(root);
  return root;
}

/** Hidden the way `sr-only` hides: 1×1, clipped, still rendered and in the layout. */
function isSrOnly(element: Element): boolean {
  const style = (element.ownerDocument.defaultView as Window).getComputedStyle(
    element
  );
  return (
    style.position === 'absolute' &&
    style.width === '1px' &&
    style.height === '1px' &&
    style.overflow === 'hidden' &&
    style.display !== 'none' &&
    style.visibility !== 'hidden'
  );
}

afterEach(() => {
  for (const frame of document.querySelectorAll('iframe')) frame.remove();
});

describe('interactive.css', () => {
  it('the policy drops the inline style that would hide the input (the control case)', () => {
    const html = renderToString(<Checkbox name="remember">Remember</Checkbox>);
    expect(html).toContain('style="');
    const root = mount(html, false);
    expect(isSrOnly(root.querySelector('input') as HTMLInputElement)).toBe(
      false
    );
  });

  it.each([
    ['Checkbox', Checkbox],
    ['Switch', Switch],
  ] as const)(
    "%s: the stylesheet hides React Aria's input, which stays focusable",
    (_, Toggle) => {
      const root = mount(
        renderToString(<Toggle name="remember">Remember</Toggle>),
        true
      );
      const input = root.querySelector('input') as HTMLInputElement;
      expect(isSrOnly(input)).toBe(true);
      expect(input.tabIndex).toBe(0);
      input.focus();
      expect(input.ownerDocument.activeElement).toBe(input);
    }
  );

  it("Select: the stylesheet hides React Aria's native select", () => {
    const root = mount(
      renderToString(
        <Select
          label="Language"
          name="locale"
          options={[{ value: 'en', label: 'English' }]}
        />
      ),
      true
    );
    const container = root.querySelector(
      '[data-react-aria-prevent-focus]'
    ) as HTMLElement;
    expect(container.querySelector('select')).toBeTruthy();
    expect(isSrOnly(container)).toBe(true);
  });

  it('never hides with display: none or visibility: hidden', () => {
    const rules = STYLESHEET.replace(/\/\*[\s\S]*?\*\//g, '');
    expect(rules).toContain('position: absolute');
    expect(rules).not.toMatch(/display:\s*none|visibility:\s*hidden/);
  });
});
