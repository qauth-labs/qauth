import { test } from '@playwright/test';

import { budgetOf } from '../src/ceremony.js';
import { checkSize } from '../src/size.js';
import { BUDGETS, CEREMONY } from './targets.js';

// ADR-020 §5 criterion 5: each ceremony page has a size budget (size-budget.json). Every ceremony
// page and state, a page that needs JavaScript included, is loaded with JavaScript on and a cold
// cache, and its requests, bytes and bytes of script are held to its page's budget. It must also
// request nothing from another origin and hold no inline script (ADR-019 Decision 5), with the
// page's policy bypassed so that such a request is made and seen.
test.use({ bypassCSP: true });

for (const target of CEREMONY.size) {
  test.describe(() => {
    // The context's own locale: a page's Accept-Language header loses to it.
    if (target.locale !== undefined) test.use({ locale: target.locale });
    test(`${target.id} (${target.path})`, async ({ page }, testInfo) => {
      const budget = budgetOf(BUDGETS, target);
      if (!budget)
        throw new Error(`${target.app}/${target.page} has no budget in size-budget.json`);
      await checkSize(page, target.url, {
        id: target.id,
        budget,
        measured: (size) =>
          testInfo.attach('size', {
            body: JSON.stringify({ budget, ...size }, null, 2),
            contentType: 'application/json',
          }),
      });
    });
  });
}
