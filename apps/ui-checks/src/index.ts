/**
 * The UI checks (#557, ADR-020 §5 criteria 6, 7 and 8), for a suite that drives a page into a
 * state `pages.json` cannot reach by URL. Every registered page already runs them through the
 * suites in `e2e/`.
 */
export { checkPage, type CheckPageOptions, runAxe, WCAG_TAGS } from './axe.js';
export { checkKeyboard, type CheckKeyboardOptions } from './keyboard.js';
export { COLOR_SCHEMES, type ColorScheme, openPage, settle } from './page.js';
export { checkPhone, type CheckPhoneOptions, PHONE_WIDTHS } from './phone.js';
export {
  type AllowlistEntry,
  loadAllowlist,
  loadPages,
  type PageTarget,
  type RegisteredApp,
  selectApps,
  targetsOf,
} from './registry.js';
