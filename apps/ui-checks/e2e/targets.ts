import type { Page } from '@playwright/test';

import { loadPages, type PageTarget, selectApps, targetsOf } from '../src/registry.js';

/** The apps this run checks (`UI_CHECKS_APP`; see playwright.config.ts). */
export const APPS = selectApps(loadPages(), process.env['UI_CHECKS_APP']);

/** Every registered page and state of those apps. */
export const TARGETS: readonly PageTarget[] = APPS.flatMap(targetsOf);

/**
 * Asks for the target's language on every request the page makes from now on, as the browser's
 * `Accept-Language`; a target with none gets the browser's own back.
 */
export async function askForLocale(page: Page, target: PageTarget): Promise<void> {
  await page.setExtraHTTPHeaders(
    target.locale === undefined ? {} : { 'accept-language': target.locale }
  );
}

/** The widths of the visual check: a phone and a desktop. */
export const VISUAL_WIDTHS = [360, 1280] as const;

/** The baseline's path under snapshots/: `<app>/<page>[--<state>]-<scheme>-<width>.png`. */
export function baselineName(target: PageTarget, scheme: string, width: number): string[] {
  const state = target.state === 'default' ? '' : `--${target.state}`;
  return [target.app, `${target.page}${state}-${scheme}-${width}.png`];
}
