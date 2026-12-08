// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';

import { Checkbox } from './checkbox';
import { Select } from './select';
import { Switch } from './switch';

const STYLESHEET = readFileSync(join(__dirname, '../styles/interactive.css'), 'utf8');

/**
 * The server's HTML as the browser keeps it under the proxy's policy: `style-src` has no
 * 'unsafe-inline', so every inline `style` attribute React Aria writes is dropped.
 */
function underThePolicy(html: string): string {
  return html.replace(/ style="[^"]*"/g, '');
}

function mount(html: string, withStylesheet: boolean): HTMLElement {
  if (withStylesheet) {
    const style = document.createElement('style');
    style.textContent = STYLESHEET;
    document.head.append(style);
  }
  const root = document.createElement('div');
  root.innerHTML = underThePolicy(html);
  document.body.append(root);
  return root;
}

/** Hidden the way `sr-only` hides: 1×1, clipped, still rendered and in the layout. */
function isSrOnly(element: Element): boolean {
  const style = getComputedStyle(element);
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
  document.head.innerHTML = '';
  document.body.innerHTML = '';
});

describe('interactive.css', () => {
  it('the policy drops the inline style that would hide the input (the control case)', () => {
    const html = renderToString(<Checkbox name="remember">Remember</Checkbox>);
    expect(html).toContain('style="');
    const root = mount(html, false);
    expect(isSrOnly(root.querySelector('input') as HTMLInputElement)).toBe(false);
  });

  it.each([
    ['Checkbox', Checkbox],
    ['Switch', Switch],
  ] as const)("%s: the stylesheet hides React Aria's input, which stays focusable", (_, Toggle) => {
    const root = mount(renderToString(<Toggle name="remember">Remember</Toggle>), true);
    const input = root.querySelector('input') as HTMLInputElement;
    expect(isSrOnly(input)).toBe(true);
    expect(input.tabIndex).toBe(0);
    input.focus();
    expect(document.activeElement).toBe(input);
  });

  it("Select: the stylesheet hides React Aria's native select", () => {
    const root = mount(
      renderToString(
        <Select label="Language" name="locale" options={[{ value: 'en', label: 'English' }]} />
      ),
      true
    );
    const container = root.querySelector('[data-react-aria-prevent-focus]') as HTMLElement;
    expect(container.querySelector('select')).toBeTruthy();
    expect(isSrOnly(container)).toBe(true);
  });

  it('never hides with display: none or visibility: hidden', () => {
    const rules = STYLESHEET.replace(/\/\*[\s\S]*?\*\//g, '');
    expect(rules).toContain('position: absolute');
    expect(rules).not.toMatch(/display:\s*none|visibility:\s*hidden/);
  });
});
