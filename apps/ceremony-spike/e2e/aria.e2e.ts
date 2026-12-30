/**
 * One React Aria `Checkbox` and `Select` under the proxy's policy, JavaScript
 * off and on (#471, ADR-020 §6). The library hides its real inputs with an
 * inline `style`, which `style-src 'self'` refuses; `root.css` hides them
 * with `sr-only` instead.
 */
import { expect, type Locator, type Page, test } from '@playwright/test';

import { ORIGINS, PORTS, record, type Setup, violationsOf } from './support';

/** Whether an element is hidden the way `sr-only` hides it: 1×1, clipped, still in the layout. */
async function isSrOnly(locator: Locator): Promise<boolean> {
  return locator.evaluate((element) => {
    const style = getComputedStyle(element);
    return (
      style.position === 'absolute' &&
      style.width === '1px' &&
      style.height === '1px' &&
      style.overflow === 'hidden' &&
      style.display !== 'none' &&
      style.visibility !== 'hidden'
    );
  });
}

async function openAria(page: Page, setup: Setup) {
  await page.goto(`${ORIGINS[setup]}/ui/aria`);
  return {
    checkbox: page.locator('.spike-checkbox input[type="checkbox"]'),
    hiddenSelect: page.locator('.spike-select select'),
  };
}

for (const javaScriptEnabled of [false, true]) {
  test.describe(`static, JavaScript ${javaScriptEnabled ? 'on' : 'off'}`, () => {
    test.use({ javaScriptEnabled });

    test('the inline styles are refused and the stylesheet hides the inputs', async ({
      page,
    }, testInfo) => {
      const violations = violationsOf(page, 'static');
      await violations.start();
      const { checkbox, hiddenSelect } = await openAria(page, 'static');
      await expect(checkbox).toHaveCount(1);
      expect(await isSrOnly(checkbox)).toBe(true);
      const selectRendered = (await hiddenSelect.count()) === 1;
      if (selectRendered) {
        expect(
          await isSrOnly(
            page.locator('.spike-select [data-react-aria-prevent-focus]')
          )
        ).toBe(true);
      }
      const seen = await violations.read();
      await record(testInfo, 'violations', seen);
      await record(testInfo, 'native select rendered', selectRendered);
      expect(seen.length).toBeGreaterThan(0);
      expect(seen.every((v) => v.directive.startsWith('style-src'))).toBe(true);
      expect(seen.some((v) => v.directive === 'style-src-attr')).toBe(true);
    });

    test('a click on the label ticks the box, the box takes focus, the form submits it', async ({
      page,
    }) => {
      const { checkbox } = await openAria(page, 'static');
      await page.getByText('Remember this device').click();
      await expect(checkbox).toBeChecked();
      await page.keyboard.press('Shift+Tab');
      await page.keyboard.press('Tab');
      await expect(checkbox).toBeFocused();
      await page.getByRole('button', { name: 'Save' }).click();
      await expect(page.locator('body')).toContainText('"remember":"yes"');
    });
  });
}

test.describe('static, JavaScript off', () => {
  test.use({ javaScriptEnabled: false });

  test('the select cannot open; only its default value is posted', async ({
    page,
  }, testInfo) => {
    await openAria(page, 'static');
    const trigger = page.locator('.spike-select button');
    await trigger.click();
    await expect(page.getByRole('listbox')).toHaveCount(0);
    await page.getByRole('button', { name: 'Save' }).click();
    const posted = await page.locator('body').innerText();
    await record(testInfo, 'posted', posted);
  });
});

test.describe('JavaScript on: where the select opens', () => {
  test('server-only: it never opens, the page does not hydrate', async ({
    page,
  }) => {
    await openAria(page, 'static');
    await page.locator('.spike-select button').click();
    await expect(page.getByRole('listbox')).toHaveCount(0);
  });

  test('hydrate, under the policy: the client throws and the controls are gone', async ({
    page,
  }, testInfo) => {
    const violations = violationsOf(page, 'hydrate');
    await violations.start();
    await openAria(page, 'hydrate');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('form')).toHaveCount(0);
    const seen = await violations.read();
    await record(testInfo, 'violations', seen);
    expect(seen.some((v) => v.directive === 'style-src-attr')).toBe(true);
    expect(seen.some((v) => v.directive === 'script-src-elem')).toBe(true);
  });

  test('hydrate, without the policy: it opens', async ({ page }) => {
    await page.goto(`http://127.0.0.1:${PORTS.hydrateApp}/ui/aria`);
    await expect(page.locator('html')).toHaveAttribute('data-hydrated', 'true');
    await page.locator('.spike-select button').click();
    await expect(page.getByRole('listbox')).toBeVisible();
  });
});
