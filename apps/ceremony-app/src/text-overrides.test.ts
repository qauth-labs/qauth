import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { describe, expect, it } from 'vitest';

import { pageTextOverrides } from './text-overrides';

const step = (name: string) =>
  `urn:qauth:ia:${name}:v1-rc.0` as Interaction['step'];
const EN = { 'ceremony.sign-in.identifier.submit': 'Next' };
const TR = { 'ceremony.sign-in.identifier.submit': 'İleri' };

const read = (name: string, textOverrides: unknown) =>
  ({ step: step(name), textOverrides }) as Pick<
    Interaction,
    'step' | 'textOverrides'
  >;

describe('the realm’s texts for a page', () => {
  it('are those of the page’s locale alone, whatever the case of its tag', () => {
    const overrides = { en: EN, 'TR-tr': TR };
    expect(pageTextOverrides(read('identifier', overrides), 'en')).toBe(EN);
    expect(pageTextOverrides(read('identifier', overrides), 'tr-TR')).toBe(TR);
    // Another locale of the language is another catalog: its texts are not shown.
    expect(
      pageTextOverrides(read('identifier', overrides), 'tr')
    ).toBeUndefined();
    expect(
      pageTextOverrides(read('identifier', overrides), 'de')
    ).toBeUndefined();
  });

  it('are none for a read with none, or with something that is none', () => {
    for (const value of [
      undefined,
      null,
      'en',
      [EN],
      { en: 'text' },
      { en: [EN] },
    ]) {
      expect(
        pageTextOverrides(read('identifier', value), 'en'),
        JSON.stringify(value)
      ).toBe(undefined);
    }
  });

  it.each(['consent', 'logout_confirm', 'approval', 'device_confirm'])(
    'are none on the %s step, whatever its read carries',
    (name) => {
      expect(pageTextOverrides(read(name, { en: EN }), 'en')).toBeUndefined();
    }
  );
});
