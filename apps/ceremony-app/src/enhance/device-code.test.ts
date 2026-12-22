// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';

import { DeviceCodeScreen } from '../screens/device/code-screen';

/** The device code page's script (`device-code.js`), run on the page the code screen renders. */

const SOURCE = readFileSync(join(import.meta.dirname, 'device-code.js'), 'utf8');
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

const field = () => document.querySelector('input[name="user_code"]') as HTMLInputElement;

/** The page with the script run on it, its field focused, holding `value` when the script starts. */
function run(value = ''): HTMLInputElement {
  document.body.innerHTML = renderToString(
    createElement(I18nProvider, {
      locale: 'en',
      children: createElement(DeviceCodeScreen, { interactionId: ID, interaction: READ }),
    })
  );
  field().value = value;
  new Function(SOURCE)();
  field().focus();
  return field();
}

/** Type `text` in place of the selection of `input`, as a browser does: a character at a time. */
function type(input: HTMLInputElement, text: string): void {
  for (const character of text) {
    input.setRangeText(character, input.selectionStart ?? 0, input.selectionEnd ?? 0, 'end');
    input.dispatchEvent(new Event('input', { bubbles: true }));
  }
}

/** Press Backspace at the caret of `input`. */
function erase(input: HTMLInputElement): void {
  const at = input.selectionStart ?? 0;
  input.setRangeText('', Math.max(0, at - 1), at, 'end');
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the device code script (#661)', () => {
  it.each(['wdjbmjht', 'WDJBMJHT', 'wdjb-mjht', 'Wdjb mJht', 'w d j b - m j h t'])(
    'writes %j as the device shows it',
    (typed) => {
      const input = run();
      type(input, typed);
      expect(input.value).toBe('WDJB-MJHT');
      expect(input.selectionStart).toBe(9);
    }
  );

  it('puts the dash in once the second group starts, and takes it out again', () => {
    const input = run();
    type(input, 'wdjb');
    expect(input.value).toBe('WDJB');
    type(input, 'm');
    expect(input.value).toBe('WDJB-M');
    erase(input);
    expect(input.value).toBe('WDJB');
    erase(input);
    expect(input.value).toBe('WDJ');
  });

  it('keeps the caret where the person corrects a letter', () => {
    const input = run();
    type(input, 'wxjbmjht');
    input.setSelectionRange(2, 2);
    erase(input);
    expect(input.value).toBe('WJBM-JHT');
    expect(input.selectionStart).toBe(1);
    type(input, 'd');
    expect(input.value).toBe('WDJB-MJHT');
    expect(input.selectionStart).toBe(2);
  });

  it('groups a pasted code, and one the browser had kept in the field', () => {
    const input = run();
    input.setRangeText('wdjbmjht', 0, 0, 'end');
    input.dispatchEvent(new Event('input', { bubbles: true }));
    expect(input.value).toBe('WDJB-MJHT');
    expect(run('wdjb mjht').value).toBe('WDJB-MJHT');
  });

  it('leaves what is no code as it was typed, for the field’s own rules to refuse', () => {
    const input = run();
    type(input, 'wdj8');
    expect(input.value).toBe('WDJ8');
    expect(input.checkValidity()).toBe(false);
    const long = run();
    type(long, 'wdjbmjhtt');
    expect(long.value).toBe('WDJB-MJHTt');
    expect(long.checkValidity()).toBe(false);
  });

  // A browser holds `minlength` against typing alone, never against a value a script wrote.
  it.each(['wdjb', 'wdjbmjh', '--------'])('leaves %j refused: too few letters', (typed) => {
    const input = run();
    type(input, typed);
    expect(input.checkValidity()).toBe(false);
    type(input, 'wdjbmjht'.slice(input.value.replaceAll('-', '').length));
    expect(input.checkValidity()).toBe(true);
  });

  it('waits for an input method to finish composing, then groups what it wrote', () => {
    const input = run();
    input.value = 'wdjbmjht';
    const composing = new Event('input', { bubbles: true });
    Object.defineProperty(composing, 'isComposing', { value: true });
    input.dispatchEvent(composing);
    expect(input.value).toBe('wdjbmjht');
    input.dispatchEvent(new Event('compositionend', { bubbles: true }));
    expect(input.value).toBe('WDJB-MJHT');
  });
});
