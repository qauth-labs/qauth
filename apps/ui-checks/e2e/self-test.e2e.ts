import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { expect, test } from '@playwright/test';

import { checkPage } from '../src/axe.js';
import { checkKeyboard } from '../src/keyboard.js';
import { checkMirror } from '../src/mirror.js';
import { checkPhone, PHONE_WIDTHS } from '../src/phone.js';
import { type AllowlistEntry, UI_CHECKS_ROOT } from '../src/registry.js';

/**
 * The checks' own tests, on the pages in fixtures/: a check that never fails proves nothing, so
 * each one is shown to fail on the defect it is for, and to pass a page without it. The pages
 * are served from a made-up origin by the browser's request routing, with no server.
 */
const ORIGIN = 'http://ui-checks.test';
const FIXTURES = join(UI_CHECKS_ROOT, 'fixtures');
const url = (name: string) => `${ORIGIN}/${name}.html`;

/** An empty allowlist, so the repository's entries never decide a self-test. */
const NONE: AllowlistEntry[] = [];

test.beforeEach(async ({ page }) => {
  await page.route(`${ORIGIN}/**`, async (route) => {
    const name = new URL(route.request().url()).pathname.slice(1);
    if (!/^[a-z0-9-]+\.html$/.test(name)) return route.fulfill({ status: 404 });
    await route.fulfill({
      status: 200,
      contentType: 'text/html; charset=utf-8',
      body: readFileSync(join(FIXTURES, name)),
    });
  });
});

/** The message a check fails with; fails the test when the check passes. */
async function failureOf(check: Promise<void>): Promise<string> {
  try {
    await check;
  } catch (error) {
    return (error as Error).message;
  }
  throw new Error('the check passed, and it should have failed');
}

test('a page with none of the defects passes every check', async ({ page }) => {
  await checkPage(page, url('good'), { allowlist: NONE });
  await checkKeyboard(page, url('good'));
  await checkMirror(page, url('good'));
  for (const width of PHONE_WIDTHS)
    await checkPhone(page, url('good'), width, { allowlist: NONE });
});

test.describe('the accessibility scan', () => {
  test('fails a field with no label and text at 2 to 1', async ({ page }) => {
    const message = await failureOf(
      checkPage(page, url('unlabelled-low-contrast'), { allowlist: NONE })
    );
    expect(message).toContain('[light] label (critical)');
    expect(message).toContain('[light] color-contrast (serious)');
    expect(message).toContain('2.07');
  });

  test('scans in dark too: contrast that fails only in dark fails', async ({
    page,
  }) => {
    const message = await failureOf(
      checkPage(page, url('dark-contrast'), { allowlist: NONE })
    );
    expect(message).toContain('[dark] color-contrast');
    expect(message).not.toContain('[light]');
  });

  test('passes what the allowlist lists for the page', async ({ page }) => {
    const reason = 'A fixture: the self-test of the allowlist itself.';
    await checkPage(page, url('unlabelled-low-contrast'), {
      id: 'fixture/bad',
      allowlist: [
        { page: 'fixture/bad', rule: 'label', reason },
        { page: 'fixture/bad', rule: 'color-contrast', target: 'p', reason },
      ],
    });
  });

  test('fails an allowlist entry that covers nothing', async ({ page }) => {
    const message = await failureOf(
      checkPage(page, url('good'), {
        id: 'fixture/good',
        allowlist: [
          {
            page: 'fixture/good',
            rule: 'image-alt',
            reason: 'Stale: the page has no image.',
          },
        ],
      })
    );
    expect(message).toContain('allows image-alt, which no longer fails here');
  });
});

test.describe('the phone check', () => {
  for (const width of PHONE_WIDTHS) {
    test(`fails a fixed 400 pixel element at ${width} px`, async ({ page }) => {
      const message = await failureOf(
        checkPhone(page, url('wide-element'), width, { allowlist: NONE })
      );
      expect(message).toContain(
        `the page scrolls sideways: it is 416 px wide at ${width} px`
      );
      expect(message).toContain(`past the ${width} px viewport`);
    });
  }

  test('fails targets smaller than 24 by 24 pixels', async ({ page }) => {
    const message = await failureOf(
      checkPhone(page, url('small-target'), 360, { allowlist: NONE })
    );
    expect(message).toContain('target-size');
  });

  test('fails text that a box of fixed height cuts off at 200% text', async ({
    page,
  }) => {
    const message = await failureOf(
      checkPhone(page, url('clipped-text'), 360, { allowlist: NONE })
    );
    expect(message).toContain(
      'at 200% text, <span> "Verified account" is cut off below'
    );
  });

  test('fails text that does not follow the browser text size', async ({
    page,
  }) => {
    const message = await failureOf(
      checkPhone(page, url('fixed-text'), 360, { allowlist: NONE })
    );
    expect(message).toContain(
      "the text does not follow the browser's text size"
    );
  });
});

test('the mirror check fails what a style puts on the left or the right', async ({
  page,
}) => {
  const message = await failureOf(checkMirror(page, url('physical-side')));
  expect(message).toContain('- <li> "A list item" spans');
  expect(message).toContain('- a line of <p> "A note." spans');
  expect(message).toContain('- <div> "A corner" spans');
  expect(message.split('\n')).toHaveLength(4);
});

test.describe('the keyboard check', () => {
  test('fails a field that keeps focus', async ({ page }) => {
    const message = await failureOf(checkKeyboard(page, url('keyboard-trap')));
    expect(message).toContain('focus is trapped: Tab leaves it on <input>');
  });

  test('takes the parts of a native date field for stops of its own, not for a trap', async ({
    page,
  }) => {
    await checkKeyboard(page, url('date-field'));
    // One that never gives the focus up is a trap all the same.
    const message = await failureOf(checkKeyboard(page, url('date-trap')));
    expect(message).toContain('focus is trapped: Tab leaves it on <input>');
    expect(message).toContain('<button> "Continue" cannot be reached with Tab');
  });

  test('fails focus that does not show', async ({ page }) => {
    const message = await failureOf(checkKeyboard(page, url('hidden-focus')));
    expect(message).toContain('focus is not visible on <button> "First"');
    expect(message).toContain('focus is not visible on <button> "Second"');
  });

  test('fails a button that Tab cannot reach', async ({ page }) => {
    const message = await failureOf(checkKeyboard(page, url('unreachable')));
    expect(message).toContain(
      '<div role="button"> "Save" cannot be reached with Tab'
    );
    expect(message).toContain('<button> "Delete" cannot be reached with Tab');
  });

  test('passes a modal dialog that keeps focus inside it', async ({ page }) => {
    await checkKeyboard(page, url('modal'));
  });

  test('judges the control a page focuses first against how it looks without focus', async ({
    page,
  }) => {
    // Focus starts on Cancel and comes round to it again: its ring is not mistaken for its look.
    await checkKeyboard(page, url('focus-wrap'));
    // Focus starts on Cancel and never comes back to it: its focus is judged all the same.
    const message = await failureOf(
      checkKeyboard(page, url('focus-start-hidden'))
    );
    expect(message).toContain('focus is not visible on <button> "Cancel"');
    // Focus starts on the last control: Tab goes on from the end to the controls above it.
    await checkKeyboard(page, url('focus-last'));
    // Focus starts on a region out of the tab order, below controls: the same.
    await checkKeyboard(page, url('focus-region'));
  });
});
