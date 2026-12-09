import { expect, test } from '@playwright/test';

import { openPage } from '../src/page.js';
import { targetsOf } from '../src/registry.js';
import { APPS } from './targets.js';

// A page the checks do not know is a page they never check. Every link on a registered page
// to the app's own origin must lead to a registered page or state (the query and the fragment
// aside), so a new screen that is linked but not added to pages.json fails here.
for (const app of APPS) {
  test(`${app.project}: every linked page is in pages.json`, async ({ page }) => {
    const targets = targetsOf(app);
    const registered = new Set(targets.map((target) => target.path));
    const origin = new URL(app.server.url).origin;
    const unregistered = new Map<string, string>();
    for (const target of targets) {
      await openPage(page, target.url);
      const hrefs = await page.$$eval('a[href]', (links) =>
        links.map((link) => (link as HTMLAnchorElement).href)
      );
      for (const href of hrefs) {
        const url = new URL(href);
        if (url.origin !== origin) continue;
        if (!registered.has(url.pathname) && !unregistered.has(url.pathname)) {
          unregistered.set(url.pathname, target.id);
        }
      }
    }
    expect(
      [...unregistered].map(([path, from]) => `${path} (linked from ${from})`),
      'linked pages missing from pages.json'
    ).toEqual([]);
  });
}
