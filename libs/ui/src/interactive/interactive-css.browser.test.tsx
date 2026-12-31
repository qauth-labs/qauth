import type { ReactElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import STYLESHEET from '../styles/interactive.css?raw';
import { Checkbox } from './checkbox';
import { Dialog } from './dialog';
import { Select } from './select';
import { Switch } from './switch';

/** The name of the frame that holds the server's HTML. */
const FRAME = 'The page the server sent';

/**
 * The server's HTML as the browser keeps it under the proxy's policy: `style-src` has no
 * 'unsafe-inline', so every inline `style` attribute React Aria writes is dropped.
 */
function underThePolicy(html: string): string {
  return html.replace(/ style="[^"]*"/g, '');
}

/** What the test page loads: the whole stylesheet of an app, `interactive.css` included. */
function appStylesheet(): string {
  return [...document.querySelectorAll('style')]
    .map((style) => style.textContent)
    .join('\n');
}

/**
 * The HTML in a document of its own, in a frame, which has the stylesheet given to it here and
 * nothing else of the test page.
 */
function mount(html: string, stylesheet: string): HTMLElement {
  const frame = document.createElement('iframe');
  frame.title = FRAME;
  document.body.append(frame);
  const framed = frame.contentDocument as Document;
  const style = framed.createElement('style');
  style.textContent = stylesheet;
  framed.head.append(style);
  const root = framed.createElement('div');
  root.innerHTML = underThePolicy(html);
  framed.body.append(root);
  return root;
}

/**
 * The two ways a control reaches a page: the server's HTML, with no script and none of React
 * Aria's inline styles, and a component React renders in the browser, which keeps them.
 */
const WAYS = [
  [
    "in the server's HTML, with JavaScript off",
    async (control: ReactElement) => {
      mount(renderToString(control), appStylesheet());
      return page.frameLocator(page.getByTitle(FRAME));
    },
  ],
  [
    'rendered in the browser, in a dialog',
    async (control: ReactElement) => {
      await render(
        <Dialog title="Settings" onClose={() => undefined}>
          {control}
        </Dialog>
      );
      return page.getByRole('dialog');
    },
  ],
] as const;

const TOGGLES = [
  ['Checkbox', Checkbox, 'checkbox'],
  ['Switch', Switch, 'switch'],
] as const;

function labelOf(input: HTMLInputElement): HTMLLabelElement {
  return input.closest('label') as HTMLLabelElement;
}

/** Every point of the label, 4 pixels apart, that a press would not give to the input. */
function uncovered(input: HTMLInputElement): string[] {
  const { left, top, right, bottom } = labelOf(input).getBoundingClientRect();
  const missed: string[] = [];
  for (let x = left + 1; x < right; x += 4)
    for (let y = top + 1; y < bottom; y += 4)
      if (input.ownerDocument.elementFromPoint(x, y) !== input)
        missed.push(`${x - left},${y - top}`);
  return missed;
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
    const root = mount(html, '');
    expect(isSrOnly(root.querySelector('input') as HTMLInputElement)).toBe(
      false
    );
  });

  it("Select: the stylesheet hides React Aria's native select", () => {
    const root = mount(
      renderToString(
        <Select
          label="Language"
          name="locale"
          options={[{ value: 'en', label: 'English' }]}
        />
      ),
      STYLESHEET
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

describe.each(WAYS)('a real input %s', (_, open) => {
  it.each(TOGGLES)(
    '%s: covers its whole label, unseen, and stays focusable',
    async (_name, Toggle, role) => {
      const shown = await open(<Toggle defaultChecked>Remember</Toggle>);
      const input = shown.getByRole(role).element() as HTMLInputElement;
      const label = labelOf(input);
      // As JSON: a DOMRect has no properties of its own, so any two are equal to `toEqual`.
      expect(input.getBoundingClientRect().toJSON()).toEqual(
        label.getBoundingClientRect().toJSON()
      );
      expect(uncovered(input)).toEqual([]);
      const style = getComputedStyle(input);
      expect(style.opacity).toBe('0');
      expect(style.cursor).toBe(getComputedStyle(label).cursor);
      expect(input.tabIndex).toBe(0);
      input.focus();
      expect(input.ownerDocument.activeElement).toBe(input);
    }
  );

  it.each(TOGGLES)(
    '%s: a click on it turns it on, and a second one off',
    async (_name, Toggle, role) => {
      const shown = await open(<Toggle>Remember</Toggle>);
      const input = shown.getByRole(role);
      await userEvent.click(input);
      await expect.element(input).toBeChecked();
      await userEvent.click(input);
      await expect.element(input).not.toBeChecked();
    }
  );

  it.each(TOGGLES)(
    '%s: a click on a disabled one changes nothing',
    async (_name, Toggle, role) => {
      const shown = await open(
        <>
          <Toggle disabled>Off</Toggle>
          <Toggle disabled defaultChecked>
            On
          </Toggle>
        </>
      );
      const off = shown.getByRole(role, { name: 'Off' });
      const on = shown.getByRole(role, { name: 'On' });
      // `force`: Playwright would wait for the input to be enabled.
      await userEvent.click(off, { force: true });
      await userEvent.click(on, { force: true });
      await expect.element(off).not.toBeChecked();
      await expect.element(on).toBeChecked();
    }
  );

  it.each(TOGGLES)(
    '%s: leaves an input in the description as it is',
    async (_name, Toggle) => {
      const shown = await open(
        <Toggle description={<input aria-label="Days" />}>Remember</Toggle>
      );
      const days = shown.getByRole('textbox', { name: 'Days' }).element();
      const { position, opacity } = getComputedStyle(days);
      expect({ position, opacity }).toEqual({
        position: 'static',
        opacity: '1',
      });
    }
  );
});
