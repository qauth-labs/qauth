import type { Page, Response } from '@playwright/test';

import { answersAsRegistered, loadPages } from './registry.js';

export const COLOR_SCHEMES = ['light', 'dark'] as const;
export type ColorScheme = (typeof COLOR_SCHEMES)[number];

/**
 * Opens a page and waits until it is still: loaded, no request in flight, its fonts in, two
 * frames painted, and the consent page's Allow button past its wait. Motion is reduced first, so
 * a transition cannot be caught half-way.
 */
export async function openPage(
  page: Page,
  url: string,
  scheme: ColorScheme = 'light'
): Promise<void> {
  await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
  // A URL with a fragment from a page at the same path is a jump within the document, with no
  // answer: a page script may have taken the fragment out of the address bar (#622). Leave first.
  if (new URL(url).hash !== '') await page.goto('about:blank');
  const response = await page.goto(url, { waitUntil: 'load' });
  requireAnswer(url, response);
  await page.waitForLoadState('networkidle');
  await allowReady(page);
  await settle(page);
}

/**
 * Waits until the consent page's Allow button works, and the device confirmation page's Continue:
 * their script (consent.js) marks it as disabled and dims it for a second, and a check made meanwhile would see one state or the other by chance.
 * Any other page passes at once.
 */
async function allowReady(page: Page): Promise<void> {
  await page.waitForFunction(
    () =>
      document.querySelector(
        'button[name="decision"]:is([value="allow"], [value="confirm"])[aria-disabled="true"]'
      ) === null
  );
}

/** Throws unless `url` answered as its page should: with 2xx, or with the status `pages.json` names. */
export function requireAnswer(
  url: string,
  response: Response | null
): asserts response is Response {
  if (
    response === null ||
    !answersAsRegistered(loadPages(), url, response.status())
  ) {
    throw new Error(
      `${url} answered ${response ? response.status() : 'nothing'}`
    );
  }
}

/** Waits for pending fonts and two painted frames. */
export async function settle(page: Page): Promise<void> {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await new Promise((resolve) =>
      requestAnimationFrame(() => requestAnimationFrame(resolve))
    );
  });
}

/** Throws one error that lists every problem, under a heading that names the page. */
export function fail(heading: string, problems: readonly string[]): void {
  if (problems.length === 0) return;
  throw new Error(
    `${heading}\n${problems.map((line) => `  - ${line}`).join('\n')}`
  );
}
