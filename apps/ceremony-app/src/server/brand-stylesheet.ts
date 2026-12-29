import {
  applyBrand,
  BrandError,
  COLOR_TOKENS,
  type ColorMode,
  oklchToRgb,
} from '@qauth-labs/ui';

import { BRAND_STYLESHEET_PATTERN } from '../brand';

/**
 * The realm's brand colours as a stylesheet of the realm origin (ADR-019
 * Decision 5's theme tier; the contract's `Brand.colors`).
 *
 * The proxy's policy allows no inline style (`style-src 'self'`, no nonce), so
 * a page cannot carry the realm's colours itself. It links this stylesheet
 * instead, at a path that holds the colours (`brandStylesheetPath` of
 * `brand.ts`): the brand primary of light mode and of dark mode, each
 * `#rrggbb` without the `#`, or `default` to keep the app's own. The handler
 * answers it from the path alone, so no step read is made for it, and the
 * same colours always give the same file.
 *
 * It sets the design system's primary tokens to the brand primary, as
 * `applyBrand` of libs/ui makes them: buttons take the colour, and links and
 * text buttons take it, or the nearest shade of it that keeps WCAG 2.2 AA
 * contrast on the page. A mode whose primary cannot keep the contrast of its
 * tokens keeps the app's own. The brand's page background is not applied
 * yet.
 *
 * Its selectors are the theme's own with `html` before each, so they win over
 * the theme's whichever of the two stylesheets the page loads first, and it
 * sets both modes, the app's own values in a mode the realm left out: a page
 * switched to dark by hand (`data-theme="dark"`) never keeps a light brand
 * colour. The cost is that an element below `<html>` that fixes its subtree
 * to one mode with `data-theme` shows the app's primary there; the ceremony
 * pages have none.
 */

const toHexByte = (channel: number) =>
  Math.round(Math.min(1, Math.max(0, channel)) * 255)
    .toString(16)
    .padStart(2, '0');

/** The app's own primary in a mode, `#rrggbb`, which `applyBrand` takes as input. */
function defaultPrimary(mode: ColorMode): string {
  const primary = COLOR_TOKENS.find((token) => token.cssVar === '--primary');
  if (primary === undefined) throw new Error('libs/ui has no --primary token');
  const { r, g, b } = oklchToRgb(primary[mode]);
  return `#${toHexByte(r)}${toHexByte(g)}${toHexByte(b)}`;
}

/** The declarations a brand primary sets: the fill, its hover and the link colour. */
const PRIMARY_DECLARATION = /^\s*(--primary(?:-hover|-text)?): ([^;\n]+);$/gm;

/** The `--primary*` declarations of a mode in a theme stylesheet of `applyBrand`. */
function primaryDeclarations(theme: string, mode: ColorMode): string[] {
  // The light set opens the theme; the dark set ends it, after the media query's copy.
  const selector =
    mode === 'light' ? "[data-theme='light'] {" : "\n[data-theme='dark'] {";
  const start = theme.indexOf(selector);
  if (start === -1) throw new Error(`applyBrand's theme has no ${mode} set`);
  const block = theme.slice(start, theme.indexOf('}', start));
  return [...block.matchAll(PRIMARY_DECLARATION)].map(
    ([, name, value]) => `${name}: ${value};`
  );
}

/** The app's own `--primary*` declarations of each mode: the token values themselves. */
let defaults: Record<ColorMode, string[]> | undefined;
function defaultDeclarations(mode: ColorMode): string[] {
  if (defaults === undefined) {
    const theme = applyBrand({});
    defaults = {
      light: primaryDeclarations(theme, 'light'),
      dark: primaryDeclarations(theme, 'dark'),
    };
  }
  return defaults[mode];
}

/**
 * The `--primary*` declarations of `mode` for a brand primary, or none when
 * `applyBrand` refuses it. The other mode is given the app's own primary, so
 * each mode is checked, and kept or refused, on its own.
 */
function brandDeclarations(
  primary: string,
  mode: ColorMode
): string[] | undefined {
  const other: ColorMode = mode === 'light' ? 'dark' : 'light';
  try {
    const theme = applyBrand({
      primary: { [mode]: primary, [other]: defaultPrimary(other) },
    });
    return primaryDeclarations(theme, mode);
  } catch (error) {
    if (error instanceof BrandError) return undefined;
    throw error;
  }
}

const rule = (selector: string, declarations: readonly string[], indent = '') =>
  `${indent}${selector} {\n${declarations.map((line) => `${indent}  ${line}\n`).join('')}${indent}}\n`;

/** How many stylesheets the server keeps made; the oldest goes first. */
const CACHE_SIZE = 64;

const made = new Map<string, string>();

/**
 * The stylesheet at `pathname`, or none when the path is not a brand
 * stylesheet's. It is empty when neither mode has a brand colour that keeps
 * its contrast: the page keeps the app's theme.
 */
export function brandStylesheet(pathname: string): string | undefined {
  const match = BRAND_STYLESHEET_PATTERN.exec(pathname);
  if (match === null) return undefined;
  const cached = made.get(pathname);
  if (cached !== undefined) return cached;

  const [, lightSegment = 'default', darkSegment = 'default'] = match;
  const mode = (segment: string, colorMode: ColorMode) =>
    segment === 'default'
      ? undefined
      : brandDeclarations(`#${segment}`, colorMode);
  const light = mode(lightSegment, 'light');
  const dark = mode(darkSegment, 'dark');

  let css = '';
  if (light !== undefined || dark !== undefined) {
    const lightSet = light ?? defaultDeclarations('light');
    const darkSet = dark ?? defaultDeclarations('dark');
    css = [
      rule("html:root,\nhtml[data-theme='light']", lightSet),
      `@media (prefers-color-scheme: dark) {\n${rule("html:root:not([data-theme='light'])", darkSet, '  ')}}\n`,
      rule("html[data-theme='dark']", darkSet),
    ].join('\n');
  }
  if (made.size >= CACHE_SIZE) {
    const oldest = made.keys().next().value;
    if (oldest !== undefined) made.delete(oldest);
  }
  made.set(pathname, css);
  return css;
}
