/// <reference types="@vitest/browser-playwright" />
import { afterEach, describe, expect, it } from 'vitest';
import { cdp } from 'vitest/browser';

import { themeCss } from './theme-css';

/** What the person's system asks for, as the browser answers `@media (prefers-…)` itself. */
async function systemPrefers(
  name: 'color-scheme' | 'reduced-motion',
  value: string
) {
  await cdp().send('Emulation.setEmulatedMedia', {
    features: [{ name: `prefers-${name}`, value }],
  });
}

/** Turns the page's own stylesheets (they hold a theme too) off or back on. */
function setPageStyles(disabled: boolean) {
  for (const sheet of document.styleSheets) sheet.disabled = disabled;
}

const style = document.createElement('style');

/** Makes `css` the page's one stylesheet, and reads the root's custom properties under it. */
function mount(css: string, attribute?: 'light' | 'dark') {
  setPageStyles(true);
  style.textContent = css;
  document.head.append(style);
  // A new text is a new sheet, but the element keeps the state it was given.
  if (style.sheet) style.sheet.disabled = false;
  if (attribute) document.documentElement.setAttribute('data-theme', attribute);
  else document.documentElement.removeAttribute('data-theme');
  const root = getComputedStyle(document.documentElement);
  return (name: string) => root.getPropertyValue(name).trim();
}

const LIGHT_BG = 'oklch(1 0 0)';
const DARK_BG = 'oklch(0.113 0.004 260)';

afterEach(async () => {
  style.remove();
  setPageStyles(false);
  document.documentElement.removeAttribute('data-theme');
  await cdp().send('Emulation.setEmulatedMedia', { features: [] });
});

describe('dark mode', () => {
  it('is light with no attribute and no system preference', async () => {
    await systemPrefers('color-scheme', 'light');
    const v = mount(themeCss());
    expect(v('--background')).toBe(LIGHT_BG);
    expect(v('color-scheme')).toBe('light');
  });

  it('switches with data-theme="dark"', async () => {
    await systemPrefers('color-scheme', 'light');
    const v = mount(themeCss(), 'dark');
    expect(v('--background')).toBe(DARK_BG);
    expect(v('--muted-foreground')).toBe('oklch(0.62 0.008 90)');
  });

  it('follows a system that prefers dark when there is no attribute', async () => {
    await systemPrefers('color-scheme', 'dark');
    const v = mount(themeCss());
    expect(v('--background')).toBe(DARK_BG);
  });

  it('stays light under a dark system when the root says data-theme="light"', async () => {
    await systemPrefers('color-scheme', 'dark');
    const v = mount(themeCss(), 'light');
    expect(v('--background')).toBe(LIGHT_BG);
  });

  it('fixes a subtree to one mode', async () => {
    await systemPrefers('color-scheme', 'dark');
    mount(themeCss());
    const section = document.createElement('section');
    section.setAttribute('data-theme', 'light');
    const p = document.createElement('p');
    section.append(p);
    document.body.append(section);
    try {
      expect(getComputedStyle(p).getPropertyValue('--background').trim()).toBe(
        LIGHT_BG
      );
    } finally {
      section.remove();
    }
  });

  it('has no dark set with darkMode: false, whatever the system or the attribute says', async () => {
    await systemPrefers('color-scheme', 'dark');
    const css = themeCss({ darkMode: false });
    expect(mount(css)('--background')).toBe(LIGHT_BG);
    expect(mount(css, 'dark')('--background')).toBe(LIGHT_BG);
  });
});

describe('reduced motion', () => {
  it('stops motion under prefers-reduced-motion', async () => {
    await systemPrefers('reduced-motion', 'no-preference');
    const v = mount(themeCss());
    expect([v('--duration-fast'), v('--duration-normal')]).toEqual([
      '120ms',
      '200ms',
    ]);
    await systemPrefers('reduced-motion', 'reduce');
    expect([v('--duration-fast'), v('--duration-normal')]).toEqual([
      '0ms',
      '0ms',
    ]);
  });
});
