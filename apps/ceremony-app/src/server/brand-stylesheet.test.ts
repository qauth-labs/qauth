import { describe, expect, it } from 'vitest';

import { brandStylesheet } from './brand-stylesheet';

/** The `--primary` value of each block of a stylesheet: light, dark by system, dark by hand. */
const primaries = (css: string) =>
  [...css.matchAll(/--primary: ([^;]+);/g)].map((match) => match[1]);

/** The app's own primary, as libs/ui's tokens write it. */
const APP_PRIMARY = 'oklch(0.54 0.15 38)';

describe('the stylesheet of a realm’s brand colours', () => {
  it('sets the primary of both modes under the theme’s selectors, each led by html', () => {
    const css = brandStylesheet('/ui/brand/1d4ed8-2563eb.css') ?? '';
    expect(css).toContain(":root,\nhtml[data-theme='light'] {\n  --primary-text: #1d4ed8;");
    expect(css.startsWith('html:root,')).toBe(true);
    expect(css).toContain(
      "@media (prefers-color-scheme: dark) {\n  html:root:not([data-theme='light']) {"
    );
    expect(css).toContain("\nhtml[data-theme='dark'] {\n  --primary-text: #487cee;");
    expect(primaries(css)).toEqual(['#1d4ed8', '#2563eb', '#2563eb']);
    expect(css).not.toMatch(/--primary-foreground|--background|url\(/);
  });

  it('gives a mode the realm left out the app’s own values', () => {
    // So a page switched to dark by hand does not keep the light brand colour.
    expect(primaries(brandStylesheet('/ui/brand/0f766e-default.css') ?? '')).toEqual([
      '#0f766e',
      APP_PRIMARY,
      APP_PRIMARY,
    ]);
    expect(primaries(brandStylesheet('/ui/brand/default-1d4ed8.css') ?? '')).toEqual([
      APP_PRIMARY,
      '#1d4ed8',
      '#1d4ed8',
    ]);
  });

  it('shades the link colour to keep its contrast on the page', () => {
    // #1d4ed8 is too dark for text on the dark page: links take a lighter shade of it.
    const css = brandStylesheet('/ui/brand/default-1d4ed8.css') ?? '';
    expect(css).toContain('--primary-text: #587ce2;');
  });

  it('keeps the app’s own primary in a mode whose colour fails contrast', () => {
    // Yellow under the light text of a button, and pale blue under it in dark mode.
    expect(brandStylesheet('/ui/brand/ffff00-default.css')).toBe('');
    expect(primaries(brandStylesheet('/ui/brand/1d4ed8-93c5fd.css') ?? '')).toEqual([
      '#1d4ed8',
      APP_PRIMARY,
      APP_PRIMARY,
    ]);
  });

  it('answers only a path of two colours, each six lower-case hex digits or default', () => {
    for (const path of [
      '/ui/brand/1d4ed8.css',
      '/ui/brand/1D4ED8-default.css',
      '/ui/brand/1d4ed8-default.css/',
      '/ui/brand/1d4ed8-default.css?x',
      '/ui/brand/1d4ed80-default.css',
      '/ui/brand/1d4ed8-default.js',
      '/ui/brand/%31d4ed8-default.css',
      '/ui/brand/1d4ed8-default.css;x{}',
      '/ui/brand/../assets/app.css',
      '/ui/brand/',
    ]) {
      expect(brandStylesheet(path), path).toBeUndefined();
    }
  });

  it('gives the same file for the same path', () => {
    const path = '/ui/brand/0f766e-1d4ed8.css';
    expect(brandStylesheet(path)).toBe(brandStylesheet(path));
  });
});
