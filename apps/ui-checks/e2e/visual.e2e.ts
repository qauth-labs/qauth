import { expect, test } from '@playwright/test';

import { COLOR_SCHEMES, openPage } from '../src/page.js';
import { hasBaseline } from '../src/registry.js';
import { baselineName, TARGETS, VISUAL_WIDTHS } from './targets.js';

// One full-page screenshot per page and state of libs/ui's component gallery, in light and dark, at 360 and 1280 px, compared
// with the baseline in snapshots/. Any changed pixel fails: a token, a component or a library
// update that moves the rendering shows here until the baselines are updated in the same pull
// request (`nx run ui-checks:update-snapshots`, README). The apps' own pages have
// none, and neither has a state in another language (`hasBaseline`). A trace id (`[data-trace-id]`, libs/ui's ErrorPage) is new on each request: it
// is masked, a box of its own size, so the page around it is still compared.
for (const target of TARGETS.filter(hasBaseline)) {
  for (const scheme of COLOR_SCHEMES) {
    for (const width of VISUAL_WIDTHS) {
      test(`${target.id} (${target.path}) ${scheme} at ${width} px`, async ({
        page,
      }) => {
        await page.setViewportSize({ width, height: 800 });
        await openPage(page, target.url, scheme);
        await expect(page).toHaveScreenshot(
          baselineName(target, scheme, width),
          {
            fullPage: true,
            mask: [page.locator('[data-trace-id]')],
          }
        );
      });
    }
  }
}
