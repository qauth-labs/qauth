import { expect, test } from '@playwright/test';

import { openPage } from '../src/page.js';
import { targetsOf } from '../src/registry.js';
import { APPS, askForLocale } from './targets.js';

// A page the checks do not know is a page they never check. Every link on a registered page
// to the app's own origin must lead to a registered page or state: its path and query as
// pages.json lists them, or its path alone (the fragment aside). A new screen that is linked but
// not added to pages.json fails here. A link that downloads a file (`download`, such as a new
// set of recovery codes, #650) leads to no page, and is not one; nor is a link to a read of the
// Interaction API that a page without JavaScript opens (the TOTP set-up's key as text, #654).
const INTERACTION_API = '/interaction/';
for (const app of APPS) {
  test(`${app.project}: every linked page is in pages.json`, async ({ page }) => {
    const targets = targetsOf(app);
    const registered = new Set(
      targets.map((target) => {
        const url = new URL(target.url);
        return url.pathname + url.search;
      })
    );
    const origin = new URL(app.server.url).origin;
    const unregistered = new Map<string, string>();
    for (const target of targets) {
      await askForLocale(page, target);
      await openPage(page, target.url);
      const hrefs = await page.$$eval('a[href]:not([download])', (links) =>
        links.map((link) => (link as HTMLAnchorElement).href)
      );
      for (const href of hrefs) {
        const url = new URL(href);
        if (url.origin !== origin || url.pathname.startsWith(INTERACTION_API)) continue;
        const path = url.pathname + url.search;
        if (registered.has(path) || registered.has(url.pathname)) continue;
        if (!unregistered.has(path)) unregistered.set(path, target.id);
      }
    }
    expect(
      [...unregistered].map(([path, from]) => `${path} (linked from ${from})`),
      'linked pages missing from pages.json'
    ).toEqual([]);
  });
}
