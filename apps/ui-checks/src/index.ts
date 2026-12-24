/**
 * The UI checks (#557, #572; ADR-020 §5 criteria 5, 6, 7 and 8), for a suite that drives a page
 * into a state `pages.json` cannot reach by URL. Every registered page already runs them through
 * the suites in `e2e/`.
 */
export { checkPage, type CheckPageOptions, runAxe, WCAG_TAGS } from './axe.js';
export {
  type Budget,
  type Flow,
  type FormContract,
  type FormStart,
  loadBudgets,
  loadFlows,
  loadFormContract,
  overBudget,
} from './ceremony.js';
export { checkKeyboard, type CheckKeyboardOptions } from './keyboard.js';
export { checkMirror, type CheckMirrorOptions } from './mirror.js';
export { NoJs, test as noJsTest } from './no-js.js';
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
export { checkSize, type CheckSizeOptions, type PageSize } from './size.js';
