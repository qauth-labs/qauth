import { test } from '@playwright/test';

import {
  budgetProblems,
  ceremonyPlan,
  flowProblems,
  loadBudgets,
  loadFlows,
} from '../src/ceremony.js';
import {
  loadPages,
  type PageTarget,
  selectApps,
  targetsOf,
} from '../src/registry.js';

export const PAGES = loadPages();

/** The apps this run checks (`UI_CHECKS_APP`; see playwright.config.ts). */
export const APPS = selectApps(PAGES, process.env['UI_CHECKS_APP']);

/** Every registered page and state of those apps. */
export const TARGETS: readonly PageTarget[] = APPS.flatMap(targetsOf);

/** The size budgets; a ceremony page without one, or a budget for no such page, throws. */
export const BUDGETS = loadBudgets();

const FLOWS = loadFlows();

const problems = [
  ...budgetProblems(BUDGETS, PAGES),
  ...flowProblems(FLOWS, PAGES),
];
if (problems.length > 0) throw new Error(problems.join('\n'));

/** What the `no-js` and `size` suites run on: the ceremony pages and flows of those apps. */
export const CEREMONY = ceremonyPlan(APPS, FLOWS);

/**
 * Declares the tests `body` declares in a group whose browser context asks for the target's
 * language: the context's own locale, which the browser sends as `Accept-Language` and shows as
 * `navigator.language`. A target with none keeps the run's (`en-US`, playwright.config.ts). A
 * header set on the page instead loses to the context's locale, so a page asked for so is shown
 * in English.
 */
export function inLocaleOf(target: PageTarget, body: () => void): void {
  test.describe(() => {
    if (target.locale !== undefined) test.use({ locale: target.locale });
    body();
  });
}

/** The widths of the visual check: a phone and a desktop. */
export const VISUAL_WIDTHS = [360, 1280] as const;

/** The baseline's path under snapshots/: `<app>/<page>[--<state>]-<scheme>-<width>.png`. */
export function baselineName(
  target: PageTarget,
  scheme: string,
  width: number
): string[] {
  const state = target.state === 'default' ? '' : `--${target.state}`;
  return [target.app, `${target.page}${state}-${scheme}-${width}.png`];
}
