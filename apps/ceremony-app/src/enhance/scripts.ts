import themeScript from './theme.js?url';

/**
 * The URL of the dark mode switch's script (`theme.js`), under `/ui/assets/`
 * with a hash of its content in its name: a file of the realm origin, which
 * the proxy's `script-src 'self'` runs with no nonce. Every page names it in
 * its head, the router's and the request handler's error pages alike, so a
 * stored choice applies before the page is drawn.
 *
 * What it does (ADR-020 §5 criterion 10): the page follows the system's
 * colour scheme, and the switch lets the person change it by hand. It acts
 * only on a page whose root carries `data-theme-switch`, which a realm that
 * turned dark mode off never gets (its pages carry `data-theme="light"`). It
 * shows the switch, a `<button data-theme-toggle hidden>` of the page shell,
 * with `aria-pressed` saying whether dark mode is on. The choice stays in this
 * browser's localStorage under `qauth-ui-theme`, never in a cookie; choosing
 * the system's own scheme forgets it, so the page follows the system again.
 * Without JavaScript, or without storage, the switch stays hidden or holds
 * for the one page, and the page follows the system.
 *
 * Vite copies a `?url` file as it is written, without minifying it, and the
 * page's script budget (apps/ui-checks/size-budget.json) counts it: the file
 * is kept small, and this comment holds its documentation.
 *
 * Client script on a ceremony page only enhances it, and the page works
 * without it (ADR-020 §6, "Spike result"); a passkey or wallet screen names
 * its own file the same way.
 */
export const THEME_SCRIPT_URL: string = themeScript;
