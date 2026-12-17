import { test } from '@playwright/test';

import { checkPhone, PHONE_WIDTHS } from '../src/phone.js';
import { inLocaleOf, TARGETS } from './targets.js';

// No sideways scroll, 24 by 24 targets and nothing cut off at 200% text, at 360 and 320 px.
for (const target of TARGETS) {
  inLocaleOf(target, () => {
    for (const width of PHONE_WIDTHS) {
      test(`${target.id} (${target.path}) at ${width} px`, async ({ page }) => {
        await checkPhone(page, target.url, width, { id: target.id });
      });
    }
  });
}
