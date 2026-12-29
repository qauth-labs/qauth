import { describe, expect, it } from 'vitest';

import { tailwindThemeCss, themeCss } from './theme-css';

describe('the generated stylesheets', () => {
  it('match the checked-in files', async () => {
    await expect(themeCss()).toMatchFileSnapshot('../styles/theme.css');
    await expect(tailwindThemeCss()).toMatchFileSnapshot(
      '../styles/tailwind-theme.css'
    );
  });
});

describe('dark mode', () => {
  it('has no dark set in the text with darkMode: false', () => {
    const css = themeCss({ darkMode: false });
    expect(css).not.toContain('prefers-color-scheme');
    expect(css).not.toContain('oklch(0.113 0.004 260)');
  });
});
