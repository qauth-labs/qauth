import { test } from '@playwright/test';

import { checkMirror } from '../src/mirror.js';
import { TARGETS } from './targets.js';

// Each page laid out right to left is the mirror image of itself, at the desktop width, where the
// `sm:` to `lg:` classes apply too. A state in the test locale is left out: it is the same page,
// and each of its messages stands in brackets, which move to the other end of the line.
for (const target of TARGETS.filter(({ locale }) => locale === undefined)) {
  test(`${target.id} (${target.path})`, async ({ page }) => {
    await checkMirror(page, target.url, { id: target.id });
  });
}
