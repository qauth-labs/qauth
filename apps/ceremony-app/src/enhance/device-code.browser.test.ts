/// <reference types="@vitest/browser-playwright" />
import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';
import { cdp, userEvent } from 'vitest/browser';

import { DeviceCodeScreen } from '../screens/device/code-screen';
import SOURCE from './device-code.js?raw';

/** The device code page's script (`device-code.js`), run on the page the code screen renders. */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const DEVICE_CODE = 'urn:qauth:ia:device_code:v1-rc.0';

const READ: Interaction = {
  step: DEVICE_CODE,
  alternatives: [],
  params: { [DEVICE_CODE]: { length: 8 } },
  csrf: 'csrf-1',
  brand: { font: 'inter', darkMode: 'disabled' },
  expiresAt: '2030-01-01T10:04:30Z',
};

const field = () =>
  document.querySelector('input[name="user_code"]') as HTMLInputElement;

/** The page with the script run on it, its field focused, holding `value` when the script starts. */
async function run(value = ''): Promise<HTMLInputElement> {
  document.body.innerHTML = renderToString(
    createElement(I18nProvider, {
      locale: 'en',
      children: createElement(DeviceCodeScreen, {
        interactionId: ID,
        interaction: READ,
      }),
    })
  );
  if (value !== '') await userEvent.fill(field(), value);
  new Function(SOURCE)();
  field().focus();
  return field();
}

/** Type `text` at the caret of the focused field, a key at a time. */
const type = (text: string) => userEvent.keyboard(text);
/** Press Backspace. */
const erase = () => userEvent.keyboard('{Backspace}');

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the device code script (#661)', () => {
  it.each([
    'wdjbmjht',
    'WDJBMJHT',
    'wdjb-mjht',
    'Wdjb mJht',
    'w d j b - m j h t',
  ])('writes %j as the device shows it', async (typed) => {
    const input = await run();
    await type(typed);
    expect(input.value).toBe('WDJB-MJHT');
    expect(input.selectionStart).toBe(9);
  });

  it('puts the dash in once the second group starts, and takes it out again', async () => {
    const input = await run();
    await type('wdjb');
    expect(input.value).toBe('WDJB');
    await type('m');
    expect(input.value).toBe('WDJB-M');
    await erase();
    expect(input.value).toBe('WDJB');
    await erase();
    expect(input.value).toBe('WDJ');
  });

  it('keeps the caret where the person corrects a letter', async () => {
    const input = await run();
    await type('wxjbmjht');
    await userEvent.keyboard('{Home}{ArrowRight}{ArrowRight}');
    expect(input.selectionStart).toBe(2);
    await erase();
    expect(input.value).toBe('WJBM-JHT');
    expect(input.selectionStart).toBe(1);
    await type('d');
    expect(input.value).toBe('WDJB-MJHT');
    expect(input.selectionStart).toBe(2);
  });

  it('groups a pasted code, and one the browser had kept in the field', async () => {
    const input = await run();
    // All of it in one input event, as a paste is.
    await userEvent.fill(input, 'wdjbmjht');
    expect(input.value).toBe('WDJB-MJHT');
    expect((await run('wdjb mjht')).value).toBe('WDJB-MJHT');
  });

  it('leaves what is no code as it was typed, for the field’s own rules to refuse', async () => {
    const input = await run();
    await type('wdj8');
    expect(input.value).toBe('WDJ8');
    expect(input.checkValidity()).toBe(false);
    const long = await run();
    await type('wdjbmjhtt');
    expect(long.value).toBe('WDJB-MJHTt');
    expect(long.checkValidity()).toBe(false);
  });

  // A browser holds `minlength` against typing alone, never against a value a script wrote.
  it.each(['wdjb', 'wdjbmjh', '--------'])(
    'leaves %j refused: too few letters',
    async (typed) => {
      const input = await run();
      await type(typed);
      expect(input.checkValidity()).toBe(false);
      await type('wdjbmjht'.slice(input.value.replaceAll('-', '').length));
      expect(input.checkValidity()).toBe(true);
    }
  );

  it('waits for an input method to finish composing, then groups what it wrote', async () => {
    const input = await run();
    // An input method's text, as a browser composes it: the DevTools protocol drives it.
    await cdp().send('Input.imeSetComposition', {
      text: 'wdjbmjht',
      selectionStart: 8,
      selectionEnd: 8,
    });
    expect(input.value).toBe('wdjbmjht');
    await cdp().send('Input.insertText', { text: 'wdjbmjht' });
    await expect.poll(() => input.value).toBe('WDJB-MJHT');
  });
});
