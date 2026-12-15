import themeScript from './theme.js?url';

/**
 * The URL of the script that applies the person's dark mode choice before
 * the first paint (`theme.js`), under `/assets/` with a hash of its content.
 * The document's head loads it, blocking, from the console's own origin, which
 * the policy's `script-src 'self'` allows; it reads the browser's
 * localStorage under `qauth-ui-theme`, the key the ceremony app's switch uses,
 * and sets `data-theme` on the root. Without a choice, or without
 * JavaScript, the pages follow the system (`prefers-color-scheme`); the
 * switch itself is `components/theme-switch.tsx`.
 */
export const THEME_SCRIPT_URL: string = themeScript;

/** Where the choice is kept: the browser's localStorage, never a cookie. */
export const THEME_STORAGE_KEY = 'qauth-ui-theme';
